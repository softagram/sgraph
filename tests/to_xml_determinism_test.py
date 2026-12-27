"""to_xml() must be reproducible, and with stable_ids=True also diff-friendly."""
import io
import re

from sgraph import SGraph
from sgraph.selement import SElement
from sgraph.selementassociation import SElementAssociation


def _to_xml(graph: SGraph, **kwargs: bool) -> str:
    xml = graph.to_xml(None, stdout=False, **kwargs)
    assert xml is not None
    return xml


def _ids(xml: str) -> dict[str, str]:
    """name -> id, for elements that have an id."""
    return {m[2]: m[1] for m in re.finditer(r'<e  i="([^"]*)"  n="([^"]*)"', xml)}


def _deps(graph: SGraph) -> set[tuple[str, str, str]]:
    deps: set[tuple[str, str, str]] = set()
    stack = [graph.rootNode]
    while stack:
        elem = stack.pop()
        stack.extend(elem.children)
        deps.update((a.fromElement.getPath(), a.deptype, a.toElement.getPath())
                    for a in elem.outgoing)
    return deps


def _graph_with_targets(names: list[str]) -> SGraph:
    graph = SGraph()
    # The user is created first, so its targets get their ids via the associations.
    user = SElement(graph.rootNode, 'user')
    for name in names:
        SElementAssociation(user, SElement(graph.rootNode, name), 'uses').initElems()
    return graph


def test_ids_follow_association_order():
    # SElement hashes by memory address, so iterating a set of targets gave the ids
    # in an order that varied between runs, regardless of PYTHONHASHSEED.
    names = [f't{i}' for i in range(50)]
    ids = _ids(_to_xml(_graph_with_targets(names)))
    numbers = [int(ids[name]) for name in names]
    assert numbers == sorted(numbers)


def test_equal_graphs_give_equal_xml():
    names = [f't{i}' for i in range(50)]
    for stable_ids in (False, True):
        outputs = {_to_xml(_graph_with_targets(names), stable_ids=stable_ids) for _ in range(5)}
        assert len(outputs) == 1


def test_ids_are_sequential_numbers_by_default():
    ids = _ids(_to_xml(_graph_with_targets(['a', 'b', 'c'])))
    assert len(ids) == 3
    assert all(i.isdigit() for i in ids.values())


def test_stable_ids_do_not_depend_on_other_elements():
    names = [f't{i}' for i in range(20)]
    before = _ids(_to_xml(_graph_with_targets(names), stable_ids=True))
    after = _ids(_to_xml(_graph_with_targets(['new'] + names), stable_ids=True))
    assert {name: after[name] for name in names} == before


def test_stable_ids_roundtrip():
    graph = _graph_with_targets(['a', 'b', 'ä & "ö"'])
    xml = _to_xml(graph, stable_ids=True)
    parsed = SGraph.parse_xml_file_or_stream(io.StringIO(xml))
    assert _deps(parsed) == _deps(graph)
    assert _to_xml(parsed, stable_ids=True) == xml


def test_stable_ids_stay_unique_for_equal_paths():
    # Assigning elem.name directly bypasses the duplicate check of addChild().
    graph = _graph_with_targets(['a', 'b'])
    graph.rootNode.children[2].name = 'a'
    xml = _to_xml(graph, stable_ids=True)
    ids = re.findall(r' i="([^"]*)"', xml)
    assert len(ids) == 2
    assert len(set(ids)) == 2
