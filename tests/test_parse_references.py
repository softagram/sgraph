import io

import pytest

import sgraph.sgraph
from sgraph import SElement, SElementAssociation, SGraph

MODEL = """<model version="2.1">
  <e n="repo">
    <e n="a.py" i="1">
      <e n="f" i="2"><r r="4" t="call" /></e>
      <r r="3,4" t="import"><a n="line" v="7" /></r>
    </e>
    <e n="b.py" i="3"><r r="1" t="import" /><r r="4" t="import" /></e>
    <e n="c.py" i="4" />
  </e>
</model>
"""


def parse(xml=MODEL):
    return SGraph.parse_xml_file_or_stream(io.StringIO(xml))


def edges(associations):
    return [(a.getFromPath(), a.deptype, a.getToPath(), a.attrs) for a in associations]


def test_parsing_creates_no_other_elements_than_those_of_the_model(monkeypatch):
    created = []

    class CountedElement(SElement):
        def __init__(self, parent, name):
            created.append(name)
            super().__init__(parent, name)

    monkeypatch.setattr(sgraph.sgraph, 'SElement', CountedElement)

    parse()

    assert created == ['', 'repo', 'a.py', 'f', 'b.py', 'c.py']


def test_references_are_resolved_in_both_directions():
    graph = parse()
    a, b, c = graph.rootNode.children[0].children

    assert edges(a.outgoing) == [('/repo/a.py', 'import', '/repo/b.py', {'line': '7'}),
                                 ('/repo/a.py', 'import', '/repo/c.py', {'line': '7'})]
    assert edges(a.incoming) == [('/repo/b.py', 'import', '/repo/a.py', {})]
    assert edges(c.incoming) == [('/repo/a.py', 'import', '/repo/c.py', {'line': '7'}),
                                 ('/repo/b.py', 'import', '/repo/c.py', {}),
                                 ('/repo/a.py/f', 'call', '/repo/c.py', {})]
    assert b.incoming == [a.outgoing[0]]


def test_unknown_reference_is_an_error():
    with pytest.raises(Exception, match='unknown id in input data: 9'):
        parse('<model version="2.1"><e n="a" i="1"><r r="9" t="import" /></e></model>')


def test_loaded_elements_have_no_duplicate_index_until_one_is_needed():
    graph = parse()
    a, b, c = graph.rootNode.children[0].children

    assert [e._incoming_index for e in (a, b, c)] == [None, None, None]

    b.incoming[0].remove()
    first, first_created = SElementAssociation.create_unique_element_association(b, a, 'call', {})
    second, second_created = SElementAssociation.create_unique_element_association(b, a, 'call', {})

    assert first is second
    assert (first_created, second_created) == (True, False)
    assert b.incoming == []
    assert [e._incoming_index is None for e in (a, b, c)] == [False, True, True]
