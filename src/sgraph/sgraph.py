"""

Example how to use this to parse and handle model files with this tool.

 import sys

 from sgraph.sgraph import parse_deps
 egm = parse_deps('file.txt') #see above line comment
 print 'Nodes',egm.rootNode.getNodeCount()

"""
from __future__ import annotations

import codecs
from collections import deque
from collections.abc import Sequence
import hashlib
import io
import os
import re
import sys
import uuid
import xml.sax.handler
import zipfile
from copy import copy, deepcopy
from typing import Callable, Optional, TextIO
from xml.sax import parseString
from xml.sax.xmlreader import AttributesImpl

from .selement import SElement
from .selementassociation import SElementAssociation
from .sgraph_utils import ParsingIntentionallyAborted, add_ea, find_assocs_between


def _hash_id(path: str, attempt: int) -> int:
    """Hash *path* to an id. Other readers of the format store ids as signed 32-bit integers."""
    text = f'{path}\0{attempt}' if attempt else path
    digest = hashlib.sha256(text.encode('utf-8', 'replace')).digest()
    return int.from_bytes(digest[:4], 'big') & 0x7FFFFFFF


def _assign_element_ids(root: SElement) -> dict[SElement, str]:
    """Give a unique id to each element that is the target of an association.

    Ids depend on the element paths only, not on the traversal order. When paths hash to the same
    id, the first path in alphabetical order keeps it. The others get a new id only after all
    elements have had their first choice, so a collision does not take the id of a third element.
    """
    targets: dict[SElement, None] = {}
    stack = [root]
    while stack:
        elem = stack.pop()
        if elem.incoming:
            targets[elem] = None
        # Not a set: SElement hashes by memory address, so its order varies between runs.
        for association in elem.outgoing:
            targets[association.toElement] = None
        stack.extend(reversed(elem.children))

    owners: dict[int, tuple[str, SElement]] = {}
    collided: list[tuple[str, SElement]] = []
    for elem in targets:
        path = elem.getPath()
        num = _hash_id(path, 0)
        owner = owners.get(num)
        if owner is None:
            owners[num] = (path, elem)
        elif path < owner[0]:
            owners[num] = (path, elem)
            collided.append(owner)
        else:
            collided.append((path, elem))

    for path, elem in sorted(collided, key=lambda item: item[0]):
        attempt = 1
        while (num := _hash_id(path, attempt)) in owners:
            attempt += 1
        owners[num] = (path, elem)

    return {elem: str(num) for num, (_, elem) in owners.items()}


def _bounded_descendant_count(root: SElement, limit: int) -> tuple[int, bool]:
    """Count strict descendants of *root*, stopping at *limit*.

    Used by SGraph.__repr__ to keep repr() bounded on huge models.
    Returns ``(count, hit_limit)`` where ``hit_limit`` is True iff the walk
    was truncated.
    """
    count = 0
    stack: list[SElement] = list(root.children)
    while stack:
        node = stack.pop()
        count += 1
        if count >= limit:
            return count, True
        stack.extend(node.children)
    return count, False


class SGraph:
    rootNode: SElement
    # modelAttrs: dict[str, str] | dict[str, dict[str, str]]
    modelAttrs: dict[str, str | dict[str, str]]
    metaAttrs: dict[str, dict[str, str]]
    propagateActions: list[tuple[str, str]]
    totalModel: "SGraph | None"

    def __init__(self, root_node: SElement | None = None):
        self.rootNode = root_node if root_node is not None else SElement(None, '')
        self.modelAttrs = {}
        self.metaAttrs = {}
        self.propagateActions = []
        self.totalModel = None

    # repr() can be triggered by debuggers, exception formatters and any
    # logger.debug('%r', graph) call. A full O(N) tree walk on multi-million
    # node models would stall those code paths, so we cap the count.
    _REPR_COUNT_LIMIT = 10000

    def __repr__(self) -> str:
        try:
            children = self.rootNode.children
            identity = hex(id(self))
            element_count, hit_limit = _bounded_descendant_count(
                self.rootNode, self._REPR_COUNT_LIMIT)
            count_str = f'{element_count}+' if hit_limit else str(element_count)

            if not children:
                return f'<SGraph empty elements=0 id={identity}>'
            if len(children) == 1:
                root_name = children[0].name or '?'
                return (f'<SGraph root=/{root_name} '
                        f'elements={count_str} id={identity}>')
            names = ','.join((c.name or '?') for c in children[:3])
            if len(children) > 3:
                names += ',...'
                size_part = f' count={len(children)}'
            else:
                size_part = ''
            return (f'<SGraph roots=[{names}]{size_part} '
                    f'elements={count_str} id={identity}>')
        except Exception as exc:  # never let repr crash a logger
            return f'<SGraph repr-failed={type(exc).__name__} id={hex(id(self))}>'

    def addPropagateAction(self, a: str, v: str):
        self.propagateActions.append((a, v))

    def createOrGetElementFromPath(self, path: str):
        """
        Create or get existing element based on element path.
        """
        if path.startswith('/'):
            path = path[1:]
        if '/' not in path:
            child = self.rootNode.getChildByName(path)
            if child is not None:
                return child
            e = SElement(self.rootNode, path)
            return e
        elif len(path) > 0:
            e = self.rootNode.createOrGetElement(path)
            return e
        return self.rootNode

    def findElementFromPath(self, path: str):
        """
        Get an element from the model by path (str)
        """
        if path.startswith('/'):
            path = path[1:]
        if '/' not in path:
            return self.rootNode.getChildByName(path)
        elif len(path) > 0:
            return self.rootNode.findElement(path)
        return self.rootNode

    def setMetaAttrs(self, m: dict[str, dict[str, str]]):
        self.metaAttrs = m

    def setModelAttrs(self, m: dict[str, str | dict[str, str]]):
        self.modelAttrs = m

    def save(self, fn: str):
        if fn.endswith('.xml'):
            self.to_xml(fn)
        elif fn.endswith('.plantuml') or fn.endswith('.pu'):
            self.to_plantuml(fn)
        else:
            self.to_deps(fn)

    def verify(self, i: int):
        elems: set[SElement] = set()
        for e in self.rootNode.children:
            if e in elems:
                raise Exception('Error with element already root')
            else:
                elems.add(e)

            i += 1
            e.verify(elems, i)
        deptype_counts_or_none: dict[str, int] = {}
        self.rootNode.getEATypeCounts(deptype_counts_or_none)

    def traverse(self, traverser: Callable[[SElement], None]):
        for e in self.rootNode.children:
            traverser(e)

    # C0 control characters that XML 1.0 forbids in any content (see
    # https://www.w3.org/TR/xml/#charsets). TAB (0x09), LF (0x0A) and CR (0x0D)
    # are allowed and handled explicitly during escaping.
    _XML_INVALID_CONTROL_RE = re.compile('[\x00-\x08\x0b\x0c\x0e-\x1f]')

    def to_xml(self, fname: str | None, stdout: bool = True) -> str | None:
        """Write the model as XML. Equal graphs give equal output.

        The element ids are derived from the element paths, so adding or removing an element does
        not change the ids of the others. This keeps diffs small for models that are kept in
        version control.

        Args:
            fname: Output file, or ``None`` to write to stdout or return a string.
            stdout: With ``fname=None``, write to stdout instead of returning a string.

        Returns:
            The XML when ``fname`` is ``None`` and ``stdout`` is ``False``, otherwise ``None``.
        """
        rootNode = self.rootNode
        elem_to_num = _assign_element_ids(rootNode)

        if fname is not None:
            f = codecs.open(fname, 'w', encoding='utf-8')
        elif stdout:
            f = sys.stdout
        else:
            f = io.StringIO()

        f.write('<?xml version="1.0" encoding="UTF-8" standalone="no"?>\n'
                '<model version="2.1">\n  <elements>\n')

        def enc_xml_a_n(n: str) -> str:
            if n[0].isdigit():
                return "_" + n
            return n

        def enc_xml_a_v(v: int | float | set[str] | dict[object, object] | list[str] | str) -> str:
            if isinstance(v, int) or isinstance(v, float):
                v = str(v)
            elif isinstance(v, set):
                v = ';'.join(sorted(map(lambda x: str(x), v)))
            elif isinstance(v, dict):
                # Dictionaries may be used only during analysis, so those are discarded from the
                # outputs.
                v = ''
            elif isinstance(v, list):
                v = ';'.join(sorted(map(lambda x: str(x), v)))
            else:
                v = str(v)
            if v:
                # https://www.w3.org/TR/xml/#NT-AttValue
                # Forbidden chars are: naked ampersand, left angle bracket, double quote
                # single quote is fine as we are using double quotes in XML for attributes
                v = v.encode('utf-8', 'replace').decode()
                v = SGraph._XML_INVALID_CONTROL_RE.sub('', v)
                return v.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;').replace(
                    '\n', '&' + '#' + '10;').replace('"', '&quot;')
            return ''

        def dump_node(c: SElement, elem_to_num: dict[SElement, str], reclevel: int, fail_if_nonstr_data: bool = False):
            sorted_attrs = sorted(
                filter(lambda x: not x[0].startswith('_tmp_attr_'), c.attrs.items()))
            # noinspection PyUnusedLocal
            current_indent = '  '.join(['' for _unused in range(0, reclevel)])
            try:
                nattrs = ' '.join([
                    enc_xml_a_n(x[0]) + '="' + enc_xml_a_v(x[1]) + '"' for x in sorted_attrs
                    if x[0] != 'type'
                ])
            except TypeError as te:
                msg = f'Failed to encode attribute value to string: {te} {c.getPath()} {sorted_attrs}'
                if fail_if_nonstr_data:
                    raise Exception(msg)
                else:
                    sys.stderr.write(msg + '\n')
                    nattrs = ''

            if c.incoming and c not in elem_to_num:
                sys.stderr.write('Error, Producing erroneous model with references to ' +
                                 c.getPath() + '\n')
            if c.getType() != '':
                nattrs = ' t="' + c.getType() + '"\n' + current_indent + '  ' + nattrs
            else:
                if nattrs != '':
                    nattrs = '\n' + current_indent + '  ' + nattrs

            x = ''
            if c in elem_to_num:
                x = ' i="' + elem_to_num[c] + '" '
            f.write(current_indent)
            written_elem_tag = False
            written_attrs = False
            try:
                f.write('<e ' + x + ' n="' + enc_xml_a_v(c.name) + '" ')
                written_elem_tag = True
                f.write(nattrs)
                written_attrs = True
                f.write('>\n')
                groups = SGraph.groupea(c.outgoing)
                for ealist, deptype, ea_attrs in groups:
                    elem_numbers: list[str] = []
                    for association in ealist:
                        if association.toElement in elem_to_num:
                            elem_numbers.append(elem_to_num[association.toElement])
                        else:
                            sys.stderr.write(f'No numeric id for '
                                             f'{association.toElement.getPath()} dep '
                                             f'from {association.fromElement.name}\n')
                    idrefs = ','.join(sorted(set(elem_numbers)))
                    if idrefs:
                        # idrefs = ','.join(map(lambda x: str(x.toElement.num), g))
                        sorted_attrs = sorted(ea_attrs.items())
                        try:
                            ea_attrs_str = ' '.join([
                                enc_xml_a_n(x[0]) + '="' + enc_xml_a_v(x[1]) + '"' for x in sorted_attrs
                            ])
                        except TypeError as te:
                            msg = f'Failed to encode assoc attribute value to string: {deptype} {te} {c.getPath()} {sorted_attrs}'
                            if fail_if_nonstr_data:
                                raise Exception(msg)
                            else:
                                sys.stderr.write(msg + '\n')
                                ea_attrs_str = ''

                        f.write('  <r r="' + idrefs + '" t="' + deptype + '" ' + ea_attrs_str +
                                '/>\n')

                for cc in sorted(c.children, key=lambda x: x.name):
                    dump_node(cc, elem_to_num, reclevel + 1)

                f.write(current_indent)
                f.write('</e>\n')

            except UnicodeEncodeError:
                if not written_elem_tag:
                    sys.stderr.write(
                        f'UnicodeEncodeError when writing elem name for some child of '
                        f'{c.parent.getPath() if c.parent else "unknown"}, skipping element\n')
                    variable_part = str(uuid.uuid4())[:8]
                    f.write(f'<e {x} n="MALFORMED_NAME__{variable_part}"/>\n')
                elif not written_attrs:
                    sys.stderr.write(
                        f'UnicodeEncodeError when writing attributes of '
                        f'{c.parent.getPath() if c.parent else "unknown"}, skipping attributes and contents\n'
                    )
                    f.write(' />\n')
                else:
                    raise Exception(
                        f'UnicodeEncodeError with {c.parent.getPath() if c.parent else "unknown"}, had to abort.'
                    )

        for c in rootNode.children:
            dump_node(c, elem_to_num, 2)
        f.write('\n</elements>\n</model>\n')
        f.flush()
        if fname is not None:
            f.close()
            return None
        elif stdout:
            return None
        else:
            # We can ignore the type because out of the possible types only TextIO doesn't have
            # getvalue and it is handled above by checking if stdout is True
            return f.getvalue()  # type: ignore

    def to_deps(self, fname: str | None):
        if fname is not None:
            f = open(fname, 'w', encoding='utf-8')
        else:
            f = sys.stdout
        withDependencies = True
        withDepDetails = True
        withAttributes = True
        printedNodes: dict[SElement, int] = {}

        autogeneratedAttributeNames = ['user_count', 'used_count', 'coupling', 'childcount']

        def encodeForDeps(s: str | int | list[str]):
            if isinstance(s, str):
                return s.replace('\r\n', '<NEWLINE>').replace('\r', '<NEWLINE>').replace(
                    '\n', '<NEWLINE>')
            return str(s)

        if withAttributes:

            def handleElem(x: SElement):
                if self.totalModel is not None and self.totalModel != self:
                    tme = self.totalModel.getElement(x)
                    if tme is not None:
                        x = tme
                m = x.attrs
                p = None

                sorted_attrs = sorted(list(m.items()))

                did_something = False
                for attrname, attrval in sorted_attrs:
                    if attrname == 'type':
                        continue
                    if attrname in autogeneratedAttributeNames:
                        continue
                    if p is None:
                        p = x.getPath()
                    f.write('@' + p + ':' + attrname + ':' + encodeForDeps(attrval) + '\n')
                    did_something = True
                if did_something:
                    printedNodes[x] = 1
                if x.getType() != '':
                    if p is None:
                        p = x.getPath()
                    if len(p) > 1:
                        f.write('@' + p + ':type:' + encodeForDeps(x.getType()) + '\n')
                    printedNodes[x] = 1

            self.rootNode.traverseElements(handleElem)

        if withDependencies:

            def handleDeps(elem: SElement):
                for x in elem.outgoing:
                    from_ = x.getFromPath()
                    to = x.getToPath()
                    f.write(from_)
                    printedNodes[x.fromElement] = 1
                    f.write(':' + to)
                    printedNodes[x.toElement] = 1

                    if withDepDetails:
                        t = x.getType()
                        if t != '':
                            f.write(':' + t + '\n')
                        else:
                            f.write(':\n')
                        m = x.getAttributes()

                        for depattr, depattrval in list(m.items()):
                            if not depattr == 'type':
                                f.write('@@' + depattr + ':' + str(depattrval) + '\n')
                    else:
                        f.write('\n')

            self.rootNode.traverseElements(handleDeps)

        def handleRemaining(elem: SElement):
            if elem not in printedNodes:
                path = elem.getPath()
                if path != '':
                    f.write(elem.getPath() + '\n')

        self.rootNode.traverseElements(handleRemaining)

        for k, v in list(self.metaAttrs.items()):
            f.write(f"@@@@{k}:{v}\n")
        for k, mmap in list(self.modelAttrs.items()):
            if isinstance(mmap, dict):
                for a, v in list(mmap.items()):
                    f.write(f"@@@{k}:{a}:{v}\n")
            else:
                f.write(f"@@@{k}: {mmap}\n")
        f.flush()
        if f != sys.stdout:
            f.close()

    def produce_deps_tuples(self):
        withDependencies = True
        withAttributes = True
        printedNodes: dict[SElement, int] = {}

        autogeneratedAttributeNames = ['user_count', 'used_count', 'coupling', 'childcount']
        attrs: list[tuple[str, str, str | int | list[str]]] = []
        deps: list[tuple[str, str, str, dict[str, str | int | list[str]]]] = []

        if withAttributes:

            def handleElem(x: SElement):
                if self.totalModel is not None and self.totalModel != self:
                    tme = self.totalModel.getElement(x)
                    if tme is not None:
                        x = tme
                m = x.attrs
                p = None
                sorted_attrs = sorted(list(m.items()))

                did_something = False
                for k, v in sorted_attrs:
                    if k in autogeneratedAttributeNames:
                        continue
                    if p is None:
                        p = x.getPath()
                    attrs.append((p, k, v))
                    did_something = True
                if did_something:
                    printedNodes[x] = 1

            self.rootNode.traverseElements(handleElem)

        if withDependencies:

            def handleDeps(elem: SElement):
                for x in elem.outgoing:
                    from_ = x.getFromPath()
                    to = x.getToPath()
                    printedNodes[x.fromElement] = 1
                    printedNodes[x.toElement] = 1
                    deps.append((from_, to, x.getType(), x.getAttributes()))
                    """ not impl/tested
                    if withDepDetails:
                        t = x.getType()
                        if t != None and not type == '':
                            f.write(':'+t+'\n')
                        else:
                            f.write(':\n')
                        m = x.getAttributes()

                        if m != None:
                            for k,v in list(m.items()):
                                if not k == 'type':
                                    f.write('@@'+k+':'+v+'\n')
                    else:
                        f.write('\n')
                    """

            self.rootNode.traverseElements(handleDeps)

        orphan: list[str] = []

        def handleRemaining(elem: SElement):
            if elem not in printedNodes:
                path = elem.getPath()
                if path != '':
                    orphan.append(path)

        self.rootNode.traverseElements(handleRemaining)
        return deps, attrs, orphan

    def calculate_model_stats(self):
        dependenciesCount = self.rootNode.getEACount()
        nodesCount = self.rootNode.getNodeCount()
        depTypeCounts: dict[str, int] = {}
        self.rootNode.getEATypeCounts(depTypeCounts)
        depToElemRatio = round(dependenciesCount / nodesCount, 2)
        return dependenciesCount, nodesCount, depTypeCounts, depToElemRatio

    def getElement(self, elem: SElement) -> SElement | None:
        """
        Get element matching this element based on its structure (name and hierarchy of the elements).
        The element itself is not used, only its name and parent hierarchy, and the element typically
        exists in a different SGraph thay may be derived from this SGraph.

        :param elem: the element to search
        :return: matched element or None
        """
        if elem.parent is not None and elem.parent.parent is None:
            return self.rootNode.getChildByName(elem.name)
        elif elem.parent is None:
            return self.rootNode

        # noinspection PyTypeChecker
        parentMatch = self.getElement(elem.parent)

        if parentMatch is None:
            return None
        else:
            return parentMatch.getChildByName(elem.name)

    def createOrGetElement(self, elem: SElement):
        elems = elem.get_ancestor_names_list()

        p = self.rootNode
        for i in range(len(elems)):
            s = elems[i]
            child = p.getChildByName(s)
            if child is not None:
                p = child
            else:
                return p.createElements(elems, i)
        return p

    def create_or_get_element(self, elem: SElement) -> tuple[SElement, bool]:
        """
        Create or get element matching this element, yielding also boolean to indicate if new was
        created.
        :param elem:
        :return: tuple of the matched element and boolean describing if new element was created.
        """
        elems = elem.get_ancestor_names_list()

        p = self.rootNode
        for i in range(len(elems)):
            s = elems[i]
            child = p.getChildByName(s)
            if child is not None:
                p = child
            else:
                return p.createElements(elems, i), True
        return p, False

    @staticmethod
    def calculate_model_stats_delta(
        prev: tuple[int, int, dict[str, int], int] | None,
        stats: tuple[int, int, dict[str, int], int],
    ) -> tuple[int, int, dict[str, int], int] | None:
        delta = None
        if prev is not None:
            deptype_counts_delta: dict[str, int] = {}
            a = prev[2]
            b = stats[2]
            for k in a:
                if k not in b:
                    deptype_counts_delta[k] = -a[k]
                else:
                    deptype_counts_delta[k] = b[k] - a[k]
            for k in b:
                if k not in a:
                    deptype_counts_delta[k] = b[k]

            delta = (stats[0] - prev[0], stats[1] - prev[1], deptype_counts_delta,
                     stats[3] - prev[3])
        return delta

    @staticmethod
    def __parse_xml(
        filename_or_stream: str | io.TextIOWrapper,
        type_rules: list[str] | None = None,
        elem_attribute_filters: list[str] | None = None,
        only_root: bool = False,
        parse_string: bool = False,
        assoc_attribute_filters: list[str] | None = None
    ):
        class SGraphXMLParser(xml.sax.handler.ContentHandler):
            node: int
            property: int
            link: int
            idstack: list[str]
            elemStack: list[SElement]
            currentElementPath: str | None
            currentElement: SElement | None
            id_to_elem_map: dict[str, SElement]
            rootNode: SElement
            currentRelation: dict[str, str | int | list[str]] | None
            currentElementOutgoingDeps: list[SElementAssociation] | None
            buffer: str
            acceptableAssocTypes: set[str] | None
            ignoreAssocTypes: set[str] | None
            ignored_attributes: list[str]
            only_root: bool

            def __init__(self):
                super().__init__()
                self.node = 0
                self.property = 0
                self.link = 0
                self.idstack = []
                self.elemStack = []
                self.currentElementPath = None
                self.currentElement = None
                self.id_to_elem_map = {}  # int to elem
                self.rootNode = SElement(None, '')
                self.currentRelation = None  # map string string
                self.currentElementOutgoingDeps = []  # elem assoc objs
                self.buffer = ''

                self.acceptableAssocTypes = None
                self.ignoreAssocTypes = None

                self.ignore_all_associations = False
                self.only_root = only_root

                self.whitelisted_elem_attributes: set[str] = set()
                self.blacklisted_elem_attributes: set[str] = set()
                self.ignore_all_elem_attributes = False

                self.whitelisted_assoc_attributes: set[str] = set()
                self.blacklisted_assoc_attributes: set[str] = set()
                self.ignore_all_assoc_attributes = False

                # Attribute names, attribute values, element types and dependency types
                # repeat heavily across a model, but expat hands out a fresh str object per
                # occurrence. A measured 250k-element model carries 2.4M attribute
                # occurrences drawn from 181 distinct names and ~90k distinct values, so its
                # attribute names and values alone retained 2.83M string objects where 90k
                # suffice. Pooling collapses those onto one object each: ~80% off the
                # model's attribute-string bytes and 15-20% off its total footprint, at a
                # parse cost inside run-to-run noise. The saving is a property of the data,
                # not a guarantee: a synthetic model in which no name and no value repeats
                # gains nothing and pays ~5% more RSS growth during the parse for a pool it
                # cannot use. Real models never look like that - the analyzers draw
                # attribute names from a fixed vocabulary - so names pool even when values
                # do not.
                # sys.intern() would collapse the same strings just as well: measured over
                # this model it retains the identical 54.6 MB, and across two models loaded
                # at once it shares only 0.2 MB more than this pool does. It is not used
                # because it mutates interpreter-global state from a hot parsing loop for no
                # measured gain, and because it raises TypeError on the None that an
                # attribute written as <a n="x"/> legitimately produces. A dict on the
                # parser instance keeps both the mechanism and the strings' lifetime local
                # to the reader: the pool is discarded when parsing finishes, leaving the
                # pooled strings reachable only through the model itself.
                self._string_pool: dict[str | None, str | None] = {}

            def _shared(self, value: str | None) -> str | None:
                """Return the pool's canonical object for an equal string.

                An attribute written as <a n="x"/> carries no value at all, so None
                reaches this too and passes straight through, as it did before pooling.
                """
                return self._string_pool.setdefault(value, value)

            def set_type_rules(self, the_type_rules: Optional[list[str]]):
                if the_type_rules is None:
                    self.acceptableAssocTypes = None
                    self.ignoreAssocTypes = None
                else:
                    for type_rule in the_type_rules:
                        type_rule = type_rule.strip()
                        if type_rule.strip().startswith('IGNORE '):
                            if self.ignoreAssocTypes is None:
                                self.ignoreAssocTypes = set()

                            t = type_rule[7:].strip()
                            if t == '*':
                                self.ignore_all_associations = True
                            else:
                                self.ignoreAssocTypes.add(t)
                        else:
                            if self.acceptableAssocTypes is None:
                                self.acceptableAssocTypes = set()
                            self.acceptableAssocTypes.add(type_rule)

            def set_attribute_rules(self, the_elem_attribute_filters: Optional[list[str]],
                                    the_assoc_attribute_filters: Optional[list[str]]):
                if the_elem_attribute_filters is not None:
                    for attr_rule in the_elem_attribute_filters:
                        a = attr_rule.strip()
                        if a.strip().startswith('IGNORE '):
                            t = a[7:].strip()
                            if t == '*':
                                self.ignore_all_elem_attributes = True
                            else:
                                self.blacklisted_elem_attributes.add(t)
                        else:
                            if a != '*':
                                self.whitelisted_elem_attributes.add(a)
                if the_assoc_attribute_filters is not None:
                    for attr_rule in the_assoc_attribute_filters:
                        a = attr_rule.strip()
                        if a.strip().startswith('IGNORE '):
                            t = a[7:].strip()
                            if t == '*':
                                self.ignore_all_assoc_attributes = True
                            else:
                                self.blacklisted_assoc_attributes.add(t)
                        else:
                            if a != '*':
                                self.whitelisted_assoc_attributes.add(a)

            def startElement(self, tag_name: str, attrs: AttributesImpl):

                # if self.node % 5000 == 0 and self.node > 0:
                # print(('parsing.. currently '+str(self.node)))
                #    self.buffer = ''

                if tag_name == 'a':
                    if self.ignore_all_elem_attributes and self.ignore_all_assoc_attributes:
                        return
                    name = attrs.get('n')

                    if self.currentRelation is not None:
                        if self.ignore_all_assoc_attributes:
                            return
                        if name in self.blacklisted_assoc_attributes:
                            return
                        if self.whitelisted_assoc_attributes:
                            if name not in self.whitelisted_assoc_attributes:
                                return

                        value = attrs.get('v')
                        self.currentRelation[self._shared(name)] = self._shared(value)
                    else:
                        if self.currentElement is not None and len(self.currentElementPath) > 0:
                            if self.ignore_all_elem_attributes:
                                return
                            if name in self.blacklisted_elem_attributes:
                                return
                            if self.whitelisted_elem_attributes:
                                if name not in self.whitelisted_elem_attributes:
                                    return

                            self.property += 1
                            value = attrs.get('v')
                            self.currentElement.addAttribute(self._shared(name),
                                                             self._shared(value))
                        else:
                            val = attrs.get('v')
                            sys.stderr.write(f' discarding {name} {val} attrs, no element to assign the data\n')

                elif tag_name == 'e':
                    element_name: str = attrs.get('n')  # type: ignore

                    if len(self.idstack) == 0:
                        e = SElement(self.rootNode, element_name)
                    else:
                        parent = self.elemStack[-1]
                        e = SElement(parent, element_name)
                    self.currentElement = e
                    self.idstack.append(element_name)
                    self.currentElementPath = '/' + '/'.join(self.idstack)
                    self.node += 1
                    self.elemStack.append(self.currentElement)

                    for aname, avalue in list(attrs.items()):
                        if aname == 't' or aname == 'type':
                            e.setType(self._shared(avalue))
                            self.property += 1
                        elif aname == 'i':
                            self.id_to_elem_map[avalue] = e
                        elif aname != 'n':
                            if not self.ignore_all_elem_attributes:
                                if aname not in self.blacklisted_elem_attributes:
                                    if self.whitelisted_elem_attributes:
                                        if aname in self.whitelisted_elem_attributes:
                                            e.addAttribute(self._shared(aname),
                                                           self._shared(avalue))
                                    else:
                                        e.addAttribute(self._shared(aname),
                                                       self._shared(avalue))

                    if self.only_root:
                        raise ParsingIntentionallyAborted('Aborted intentionally')

                elif tag_name == 'r':
                    self.currentRelation = {}
                    referred = attrs.get('r')
                    t = attrs.get('t')
                    if t is not None:
                        t = self._shared(t)
                    redirectEnabled = False
                    if not redirectEnabled:
                        self.link += 1
                        if referred and ',' in referred:
                            for referred_ in [x for x in referred.split(',') if len(x) > 0]:
                                self.createReference(referred_, t)
                        elif referred is not None:
                            self.createReference(referred, t)
                    elif referred is not None:
                        self.createReference(referred, t)

                    # 'r' and 't' carry the reference and the dependency type, not user
                    # attributes, and are excluded by the length test. The rest are
                    # association attributes and obey the same filters as <a> children do.
                    for aname, avalue in list(attrs.items()):
                        if len(aname) > 1:
                            if not self.ignore_all_assoc_attributes:
                                if aname not in self.blacklisted_assoc_attributes:
                                    if self.whitelisted_assoc_attributes:
                                        if aname in self.whitelisted_assoc_attributes:
                                            self.currentRelation[self._shared(aname)] = \
                                                self._shared(avalue)
                                    else:
                                        self.currentRelation[self._shared(aname)] = \
                                            self._shared(avalue)

            def endElement(self, name: str):
                if name == 'e':
                    self.idstack.pop()
                    self.elemStack.pop()
                    if self.elemStack:
                        self.currentElement = self.elemStack[-1]
                        path = '/' + '/'.join(self.idstack)
                        self.currentElementPath = path

                elif name == 'r':
                    if self.currentElementOutgoingDeps is not None:
                        if self.currentRelation:
                            for a in self.currentElementOutgoingDeps:
                                a.setAttrMap(self.currentRelation)
                        for x in self.currentElementOutgoingDeps:
                            if not self.currentElement:
                                raise Exception('Current element is None')
                            self.currentElement.outgoing.append(x)
                        self.currentElementOutgoingDeps = None
                    self.currentRelation = None

            def createReference(self, i: str, t: str | None):
                if self.ignore_all_associations:
                    return
                elif self.acceptableAssocTypes is None and self.ignoreAssocTypes is not None:
                    if t in self.ignoreAssocTypes:
                        return
                elif self.acceptableAssocTypes is None:
                    pass  # all is fine
                elif t and t in self.acceptableAssocTypes:
                    pass  # ok
                elif len(self.acceptableAssocTypes) == 0:
                    # do not accept any deps
                    return
                else:
                    # no match
                    return

                if self.currentElementOutgoingDeps is None:
                    self.currentElementOutgoingDeps = []
                if self.currentElement is None:
                    raise Exception('Current element is None')

                # The referred element may not exist yet, so the association holds its id until
                # translateReferences.
                ea = SElementAssociation(self.currentElement, i, t or '')  # type: ignore
                self.currentElementOutgoingDeps.append(ea)

            def translateReferences(self):
                stack = deque([self.rootNode])
                while stack:
                    elem = stack.popleft()
                    for association in elem.outgoing:
                        element_id = association.toElement
                        if element_id in self.id_to_elem_map:
                            association.toElement = self.id_to_elem_map[element_id]
                            association.toElement.incoming.append(association)
                        else:
                            sys.stderr.write(f'Error: unknown id {element_id} n={elem.name}\n')
                            raise Exception(f'Error: unknown id in input data: {element_id}')

                    for child in elem.children:
                        stack.append(child)

        parser = xml.sax.make_parser()
        a = SGraphXMLParser()
        a.set_type_rules(type_rules)
        a.set_attribute_rules(elem_attribute_filters, assoc_attribute_filters)
        parser.setContentHandler(a)
        if isinstance(filename_or_stream, str) and not parse_string:
            filepath: str = filename_or_stream
            if os.path.exists(filepath):
                try:
                    parser.parse(filepath)  # type: ignore
                except ParsingIntentionallyAborted:
                    pass
            else:
                raise Exception('Cannot find file {}'.format(filepath))
        elif isinstance(filename_or_stream, str) and parse_string:
            parseString(filename_or_stream, a)
        else:
            try:
                parser.parse(filename_or_stream)  # type: ignore
            except ParsingIntentionallyAborted:
                pass

        a.translateReferences()
        graph = SGraph(a.rootNode)
        if len(graph.rootNode.children) == 0:
            sys.stderr.write('Warning: Parsing the model file did not yield any elements.')

        return graph

    @staticmethod
    def parse_xml_or_zipped_xml(
                model_file_path: str | TextIO,
                type_rules: Optional[list[str]]=None,
                elem_attribute_filters: Optional[list[str]]=None,
                only_root: bool=False,
                assoc_attribute_filters: Optional[list[str]]=None
    ):
        if isinstance(model_file_path, str) and '.xml.zip' in model_file_path:
            with open(model_file_path, 'rb') as filehandle:
                zfile = zipfile.ZipFile(filehandle)
                data = zfile.open(zfile.namelist()[0], 'r')
                data = io.TextIOWrapper(data)
                zfile.close()
                m = SGraph.parse_xml_file_or_stream(data, type_rules,
                                       elem_attribute_filters, only_root,
                                       assoc_attribute_filters)
                m.set_model_path(model_file_path)
        else:
            m = SGraph.__parse_xml(model_file_path,
                                                type_rules,  elem_attribute_filters,
                                                only_root,  False, assoc_attribute_filters)
            m.set_model_path(model_file_path)
        return m

    @staticmethod
    def parse_xml_file_or_stream(filename_or_stream: io.TextIOWrapper | str,
                                 type_rules: Optional[list[str]]=None,
                                 elem_attribute_filters: Optional[list[str]]=None,
                                 only_root: bool=False,
                                 assoc_attribute_filters: Optional[list[str]]=None):
        return SGraph.__parse_xml(filename_or_stream, type_rules,
                                  elem_attribute_filters, only_root, False,
                                  assoc_attribute_filters)

    @staticmethod
    def parse_xml_string(xml_string: str,
                         type_rules: list[str] | None = None,
                         elem_attribute_filters: list[str] | None = None,
                         only_root: bool = False,
                         assoc_attribute_filters: list[str] | None=None):
        return SGraph.__parse_xml(xml_string, type_rules,
                                elem_attribute_filters,
                                only_root, True,
                                assoc_attribute_filters)

    @staticmethod
    def parse_deps(filename: str):
        with open(filename, errors='ignore') as f:
            return SGraph.parse_deps_lines(f.read().splitlines())

    @staticmethod
    def parse_deps_lines(content: Sequence[str]):
        TAGLEN = len('<NEWLINE>')
        modelAttrs: dict[str, str | dict[str, str]] = {}
        metaAttrs: dict[str, dict[str, str]] = {}
        lastEA: SElementAssociation | None = None
        rootNode: SElement = SElement(None, '')
        egm: SGraph = SGraph(rootNode)
        ignore: list[str] = []
        lines: int = 0

        def correctId(i: str) -> str | None:
            if i.endswith('/'):
                i = i[0:-1]
            if len(i) < 2:
                return None
            return i

        for line in content:
            if line.endswith('\r'):
                line = line[:-1]
            line = line.strip()
            lines += 1
            if len(line) > 3 and line[0:4] == '@@@@':
                splitted = line.split(':')
                if len(splitted) >= 2 and len(splitted[0]) > 3:
                    attr = splitted[0][4:]
                    modelAttrs[attr] = splitted[1]
            elif len(line) > 2 and line[0:3] == '@@@':
                firstPos = line.find(':', 3)
                if firstPos != -1:
                    secondPos = line.find(':', firstPos + 1)
                    if secondPos != -1:
                        attribute = line[3:firstPos]
                        metaattrname = line[firstPos + 1:secondPos]
                        value = line[secondPos + 1:]
                        p = value.find('<NEWLINE>')
                        while p != -1:
                            value = value[0:p] + '\n' + value[p + TAGLEN:]
                            p = value.find('<NEWLINE>')
                        if attribute not in metaAttrs:
                            metaAttrs[attribute] = {}
                        metaAttrs[attribute][metaattrname] = value
            elif len(line) > 1 and line[0:2] == '@@':
                r = line[2:]
                if ':' in r:
                    pos = r.find(':')
                    key = r[0:pos]
                    if len(r) > pos + 1:
                        rest = r[pos + 1:]
                        if lastEA is not None:
                            lastEA.attrs[key] = rest
                        else:
                            sys.stderr.write(
                                'Data format handling error: dep attr not handled properly. line=' +
                                line + '\n')

            elif len(line) > 0 and line[0] == '@':
                firstPos = line.find(':', 1)
                if firstPos != -1:
                    secondPos = line.find(':', firstPos + 1)
                    if secondPos != -1:
                        i = line[1:firstPos]
                        attrName = line[firstPos + 1:secondPos]
                        value = line[secondPos + 1:]
                        # TODO p = value.find('<NEWLINE">')
                        if i == '/':
                            sys.stderr.write('ID /\n')
                            continue
                        elif i == '/ATTRIBUTE_PROPAGATE_FOR_MODEL':
                            egm.addPropagateAction(attrName, value)
                            continue
                        e = egm.createOrGetElementFromPath(i)
                        if attrName == 'type':
                            e.setType(value)
                        else:
                            if len(value) > 0:
                                e.addAttribute(attrName, value)
                            else:
                                ignore.append(attrName)
            elif ':' in line:
                firstPos = line.find(':')
                t = None
                info = None
                if firstPos != -1:
                    secondPos = line.find(':', firstPos + 1)
                    if secondPos != -1:
                        id2 = line[firstPos + 1:secondPos]
                        thirdPos = line.find(':', secondPos + 1)
                        if thirdPos != -1:
                            t = line[secondPos + 1:thirdPos]
                            info = line[thirdPos + 1:]
                        else:
                            t = line[secondPos + 1:]
                    else:
                        id2 = line[firstPos + 1:]
                    id1 = correctId(line[0:firstPos])
                    if id1 is None:
                        continue

                    if '//' in id2:
                        id2 = id2.replace('//', '/')
                    if t is None:
                        t = ''
                    ea = add_ea(t, info, id1, id2, egm)
                    lastEA = ea
            else:
                if line.strip() != '':
                    egm.createOrGetElementFromPath(line)

        sys.stderr.write('Processed: ' + str(lines) + ' lines.\n')
        egm.setModelAttrs(modelAttrs)
        egm.setMetaAttrs(metaAttrs)
        return egm

    @staticmethod
    def groupea(eas: list[SElementAssociation]):
        tuples: list[tuple[list[SElementAssociation], str, dict[str,
                                                                str | int | list[str]], ], ] = []
        easmap: dict[str, list[SElementAssociation]] = {}
        for association in eas:
            k = str(association.attrs) + association.deptype
            if k in easmap:
                easmap[k].append(association)
            else:
                easmap[k] = [association]

        for k, v in list(easmap.items()):
            tuples.append((v, v[0].deptype, v[0].attrs))

        return tuples

    def to_plantuml(self, fname: str | None):
        if fname is not None:
            f = open(fname, 'w', encoding='utf-8')
        else:
            f = sys.stdout

        def plantuml_id(e: SElement) -> str:
            return e.getPath().replace('.', '_')[1:].replace('/', '.')

        def plantuml_deptype(assoc: SElementAssociation) -> tuple[str, str | None]:
            if assoc.getType() == 'inherits':
                return '<!--', None
            elif assoc.getType() == 'implements':
                return '<!..', None
            # TODO Support also other types if needed?
            return '<--', assoc.getType()

        def plantuml_element_type(e: SElement) -> str:
            # TODO Check the rest of types
            if e.getType() == 'file' or e.getType() == 'class' or e.getType() == 'package':
                return e.getType()
            return 'component'

        def traverse_to_plantuml(e: SElement, level: int):
            # noinspection PyUnusedLocal
            indent = ''.join([' ' for _unused in range(level)])
            is_leaf = False
            if len(e.children) == 0:
                is_leaf = True
            else:
                f.write(indent + 'namespace ' + plantuml_id(e) + ' {\n')

            e_name = e.name.replace('.', '_')
            if is_leaf:
                f.write(indent + plantuml_element_type(e) + ' ' + e_name)
            for assoc in e.outgoing:
                d1, d2 = plantuml_deptype(assoc)
                postfix = ''
                if d2 is not None:
                    postfix = ' : ' + d2
                used = plantuml_id(assoc.toElement)
                f.write(indent + ' ' + used + ' ' + d1 + ' ' + e_name + postfix + '\n')

            if not is_leaf:
                for c in e.children:
                    traverse_to_plantuml(c, level + 1)

                f.write(indent + '}\n')

        f.write('@startuml\nallow_mixing\n\n')
        for elem in self.rootNode.children:
            traverse_to_plantuml(elem, 0)
        f.write('\n@enduml\n\n')
        f.flush()

    def getDepth(self):
        depth = 0
        for c in self.rootNode.children:
            depth = max(c.getMaxDepth(1), depth)
        return depth

    def copy_ea_attrs_from_other_models(
        self,
        primary_model: "SGraph",
        secondary_model: "SGraph",
    ):
        """Copy element assoc attributes from head model and base model so that head model is
        preferred as a primary data source and only if the corresponding assoc is not found from it,
        base model is also considered.

        This is usually useful when doing for a small subset graph (self) and large full graphs
        (head model, base model) in order to add information to the small graph.
        This is very slow if performed for a large graph because of the complexity of
        match_ea_from_other_sgraph function.
        :params primary_model: SGraph object
        :params secondary_model: SGraph object
        """
        def visit(
            a: SElement,
            elem_of_primary_model: SElement | None,
            elem_of_secondary_model: SElement | None,
        ):
            outgoing = list(a.outgoing)
            if elem_of_primary_model:
                for association in elem_of_primary_model.outgoing:
                    corresponding_ea = SElementAssociation.match_ea_from_other_sgraph(
                        association, outgoing)
                    if corresponding_ea:
                        outgoing.remove(corresponding_ea)
                        corresponding_ea.attrs.update(association.attrs)
            if elem_of_secondary_model:
                for association in elem_of_secondary_model.outgoing:
                    corresponding_ea = SElementAssociation.match_ea_from_other_sgraph(
                        association, outgoing)
                    if corresponding_ea:
                        outgoing.remove(corresponding_ea)
                        corresponding_ea.attrs.update(association.attrs)

        SGraph.recurse_three_models(self.rootNode, primary_model.rootNode, secondary_model.rootNode,
                                    visit)

    @staticmethod
    def recurse_three_models(
        elem_a: SElement,
        elem_b: SElement | None,
        elem_c: SElement | None,
        visitor_func: Callable[[SElement, SElement | None, SElement | None], None],
    ):
        visitor_func(elem_a, elem_b, elem_c)
        for child_a in elem_a.children:
            child_b = elem_b.getChildByName(child_a.name) if elem_b is not None else None
            child_c = elem_c.getChildByName(child_a.name) if elem_c is not None else None
            SGraph.recurse_three_models(child_a, child_b, child_c, visitor_func)

    def set_model_path(self, filepath: str):
        self.modelAttrs['model_path'] = filepath

    def __deepcopy__(self, memo):  # type: ignore # TODO: Add proper typing
        result = SGraph(SElement(None, ''))
        result.metaAttrs = copy(self.metaAttrs)
        result.modelAttrs = copy(self.modelAttrs)
        result.propagateActions = copy(self.propagateActions)

        if self.totalModel:
            if self.totalModel == self:
                result.totalModel = result
            else:
                result.totalModel = deepcopy(self.totalModel)

        stack = [self.rootNode]
        new_stack = [result.rootNode]
        old_to_new_map: dict[SElement, SElement] = {}
        while stack:
            elem = stack.pop()
            new_elem = new_stack.pop()
            old_to_new_map[elem] = new_elem
            for association in elem.outgoing:
                new_association = SElementAssociation(
                    new_elem,
                    association.toElement,
                    association.deptype,
                    association.attrs,
                )
                new_elem.outgoing.append(new_association)

            for child in elem.children:
                new_child = SElement(new_elem, child.name)
                new_child.attrs = copy(child.attrs)
                stack.append(child)
                new_stack.append(new_child)

        # All elements have been created, now fix the associations' toElement reference
        new_stack = [result.rootNode]
        while new_stack:
            new_elem = new_stack.pop()
            for association in new_elem.outgoing:
                association.toElement = old_to_new_map[association.toElement]
                association.toElement.incoming.append(association)
            for child in new_elem.children:
                new_stack.append(child)
        return result
