"""to_xml() must be reproducible and keep the ids of unrelated elements unchanged."""
import io
import re

import pytest

from sgraph import SGraph
from sgraph import sgraph as sgraph_module
from sgraph.selement import SElement
from sgraph.selementassociation import SElementAssociation


def _to_xml(graph: SGraph) -> str:
    xml = graph.to_xml(None, stdout=False)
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


NAMES = [f't{i}' for i in range(50)]


def test_equal_graphs_give_equal_xml():
    # SElement hashes by memory address, so iterating a set of targets gave the ids
    # in an order that varied between runs, regardless of PYTHONHASHSEED.
    assert len({_to_xml(_graph_with_targets(NAMES)) for _ in range(5)}) == 1


def test_ids_do_not_depend_on_other_elements_or_their_order():
    before = _ids(_to_xml(_graph_with_targets(NAMES)))
    after = _ids(_to_xml(_graph_with_targets(['new'] + NAMES[::-1])))
    assert {name: after[name] for name in NAMES} == before


def test_ids_are_unique_signed_32_bit_integers():
    numbers = [int(i) for i in _ids(_to_xml(_graph_with_targets(NAMES))).values()]
    assert len(set(numbers)) == len(NAMES)
    assert all(0 <= n <= 2**31 - 1 for n in numbers)


def test_roundtrip():
    graph = _graph_with_targets(['a', 'b', 'ä & "ö"'])
    xml = _to_xml(graph)
    parsed = SGraph.parse_xml_file_or_stream(io.StringIO(xml))
    assert _deps(parsed) == _deps(graph)
    assert _to_xml(parsed) == xml


def _collide(monkeypatch: pytest.MonkeyPatch) -> None:
    """a, b and c want id 1. The second choice of b is 2, which is the first choice of x."""
    ids = {('a', 0): 1, ('b', 0): 1, ('c', 0): 1, ('x', 0): 2,
           ('b', 1): 2, ('b', 2): 3, ('c', 1): 3, ('c', 2): 4}
    monkeypatch.setattr(sgraph_module, '_hash_id',
                        lambda path, attempt: ids[path.split('/')[-1], attempt])


@pytest.mark.parametrize('names', ['abcx', 'xcba', 'cxab'])
def test_collisions_are_resolved_independently_of_order(monkeypatch: pytest.MonkeyPatch,
                                                        names: str):
    _collide(monkeypatch)
    ids = _ids(_to_xml(_graph_with_targets(list(names))))
    assert ids == {'a': '1', 'b': '3', 'c': '4', 'x': '2'}


def test_references_are_right_after_collisions(monkeypatch: pytest.MonkeyPatch):
    _collide(monkeypatch)
    graph = _graph_with_targets(list('cbax'))
    parsed = SGraph.parse_xml_file_or_stream(io.StringIO(_to_xml(graph)))
    assert _deps(parsed) == _deps(graph)


def test_ids_stay_unique_for_equal_paths():
    # Assigning elem.name directly bypasses the duplicate check of addChild().
    graph = _graph_with_targets(['a', 'b'])
    graph.rootNode.children[2].name = 'a'
    ids = re.findall(r' i="([^"]*)"', _to_xml(graph))
    assert len(ids) == 2
    assert len(set(ids)) == 2
