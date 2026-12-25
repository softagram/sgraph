"""Importing sgraph must not load pandas. Long-lived processes import the library without ever
reading an attribute file, and pandas costs each of them about 30 MB."""
import os
import subprocess
import sys

import sgraph
from sgraph.attributes import attributequeries

SOURCE_DIR = os.path.dirname(os.path.dirname(sgraph.__file__))


def test_importing_sgraph_does_not_load_pandas():
    modules = 'sgraph, sgraph.loader, sgraph.metricsapi, sgraph.attributes.attributequeries'
    code = f'import sys, {modules}; print("pandas" in sys.modules)'
    result = subprocess.run([sys.executable, '-c', code], capture_output=True, text=True,
                            check=True, env={**os.environ, 'PYTHONPATH': SOURCE_DIR})

    assert result.stdout.strip() == 'False'


def test_attribute_file_is_read(tmp_path):
    attribute_file = tmp_path / 'attr_loc.csv'
    attribute_file.write_text('id\tloc\n/a\t3\n/b\t4\n')

    columns, entries = attributequeries.read_attrs_generic(str(attribute_file))

    assert columns == ['loc']
    assert entries == [('/a', {'id': '/a', 'loc': 3}), ('/b', {'id': '/b', 'loc': 4})]


def test_csv_attribute_file_is_read_as_a_table(tmp_path):
    attribute_file = tmp_path / 'attr_loc.csv'
    attribute_file.write_text('id\tloc\n/a\t3\n')

    table = attributequeries.read_csv_attrs(str(attribute_file), zip_format=False)

    assert table.to_dict('records') == [{'id': '/a', 'loc': 3}]


def test_empty_attribute_file_has_no_entries(tmp_path):
    attribute_file = tmp_path / 'attr_loc.csv'
    attribute_file.write_text('')

    assert attributequeries.read_attrs_generic(str(attribute_file)) == ([], [])
