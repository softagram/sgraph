"""Development-only reachability in CycloneDX output."""
import pytest

from sgraph import SElement, SElementAssociation, SGraph
from sgraph.converters.sbom_cyclonedx_generator import (
    SUPPORTED_SPEC_VERSIONS, generate_for_element_from_sgraph, generate_from_sgraph,
    generate_multi_from_sgraph,
)
from .sbom_cyclonedx_generator_test import (
    declare, find_property, npm_package, nuget_package, sbom_of,
)


def link(source, target, deptype='packagelock'):
    SElementAssociation(source, target, deptype).initElems()


def scopes(document):
    return {c['name']: c['scope'] for c in document['components'] if 'scope' in c}


@pytest.mark.parametrize('spec_version', SUPPORTED_SPEC_VERSIONS)
@pytest.mark.parametrize('dev', ['dev_packagejson', 'dev_requirements', 'dev_pyproject'])
def test_direct_declarations_change_scope_without_changing_membership(spec_version, dev):
    model = SGraph(SElement(None, ''))
    app = model.createOrGetElementFromPath('/Org/app/manifest')
    link(app, npm_package(model, 'runtime', '1.0.0'), 'development')
    link(app, npm_package(model, 'tool', '1.0.0'), dev)
    expected = {'runtime': 'required', 'tool': 'optional'}

    assert scopes(generate_from_sgraph(model, spec_version=spec_version)) == expected
    docs = generate_multi_from_sgraph(model, level=2, spec_version=spec_version)
    assert scopes(sbom_of(docs, 'app')) == expected
    doc = generate_for_element_from_sgraph(model, '/Org/app', spec_version=spec_version)
    assert scopes(doc) == expected
    assert all(find_property(c, 'dependencyDepth') is None for c in doc['components'])
    assert set(doc['dependencies'][0]['dependsOn']) == {c['bom-ref'] for c in doc['components']}


def test_dev_edge_below_runtime_package_makes_its_whole_branch_optional():
    model = SGraph(SElement(None, ''))
    app = model.createOrGetElementFromPath('/Org/app/package.json')
    runtime, tool, helper = [npm_package(model, n, '1.0.0') for n in ('app', 'tool', 'helper')]
    link(app, runtime)
    link(runtime, tool, 'dev_packagelock')
    link(tool, helper)
    link(helper, tool)
    link(runtime, helper, 'inherits')  # Not a package dependency.
    npm_package(model, 'orphan', '1.0.0')

    expected = {'app': 'required', 'tool': 'optional', 'helper': 'optional'}
    doc = generate_for_element_from_sgraph(model, '/Org/app', transitive_externals=True)
    assert scopes(doc) == expected
    # The whole-model export also emits unreferenced versions. Missing data is not dev evidence.
    assert scopes(generate_from_sgraph(model)) == {**expected, 'orphan': 'required'}


@pytest.mark.parametrize('dev_first', [True, False])
def test_a_runtime_import_overrides_a_dev_declaration_of_the_same_element(dev_first):
    model = SGraph(SElement(None, ''))
    manifest = model.createOrGetElementFromPath('/Org/app/package.json')
    source = model.createOrGetElementFromPath('/Org/app/main.js')
    shared = npm_package(model, 'shared', '1.0.0')
    paths = [(manifest, 'dev_packagejson'), (source, 'import')]
    for origin, kind in paths if dev_first else reversed(paths):
        link(origin, shared, kind)
    link(manifest, npm_package(model, 'tool', '1.0.0'), 'dev_packagejson')
    link(manifest, npm_package(model, 'runtime', '1.0.0'))
    expected = {'shared': 'required', 'tool': 'optional', 'runtime': 'required'}
    assert scopes(generate_from_sgraph(model)) == expected
    assert scopes(generate_for_element_from_sgraph(model, '/Org/app')) == expected


@pytest.mark.parametrize('limit, leaf_scope', [(None, 'required'), (2, 'optional')])
def test_longer_runtime_path_promotes_descendants_only_within_the_depth_limit(limit, leaf_scope):
    model = SGraph(SElement(None, ''))
    app = model.createOrGetElementFromPath('/Org/app/package.json')
    runtime, shared, leaf = [npm_package(model, n, '1.0.0') for n in ('run', 'shared', 'leaf')]
    link(app, shared, 'dev_packagejson')
    link(app, runtime)
    link(runtime, shared)
    link(shared, leaf)
    link(leaf, shared)

    doc = generate_for_element_from_sgraph(
        model, '/Org/app', transitive_externals=True, max_depth=limit)
    assert scopes(doc) == {'run': 'required', 'shared': 'required', 'leaf': leaf_scope}
    depths = {c['name']: find_property(c, 'dependencyDepth') for c in doc['components']}
    assert depths == {'run': '1', 'shared': '1', 'leaf': '2'}


def test_unemitted_intermediate_and_sibling_lockfile_are_handled_like_the_closure():
    model = SGraph(SElement(None, ''))
    app = model.createOrGetElementFromPath('/Org/app/package.json')
    runtime = npm_package(model, 'runtime', '1.0.0')
    bridge = model.createOrGetElementFromPath('/Org/External/NPM/unversioned')
    leaf = npm_package(model, 'leaf', '1.0.0')
    link(app, runtime)
    link(app, bridge, 'dev_packagejson')
    link(bridge, leaf)
    declare(runtime, leaf, 'packagelock', '/Org/other')

    doc = generate_for_element_from_sgraph(model, '/Org/app', transitive_externals=True)
    assert scopes(doc) == {'runtime': 'required', 'leaf': 'optional'}


@pytest.mark.parametrize('dev_first', [True, False])
@pytest.mark.parametrize('same_repo', [True, False])
def test_required_wins_at_each_fold_without_leaking_into_another_document(dev_first, same_repo):
    model = SGraph(SElement(None, ''))
    a = model.createOrGetElementFromPath('/Org/a/one.csproj')
    b = model.createOrGetElementFromPath('/Org/a/two.csproj' if same_repo else '/Org/b/two.csproj')
    first, second = ('dev_package_reference', 'package_reference')
    if not dev_first:
        first, second = second, first
    link(a, nuget_package(model, 'NLog', '5.0.0'), first)
    link(b, nuget_package(model, 'nlog', '5.0.0'), second)
    link(a, nuget_package(model, 'Other', '1.0.0'), 'package_reference')
    link(a, nuget_package(model, 'Tests', '1.0.0'), 'dev_package_reference')
    if not same_repo:
        link(a, b, 'use')

    expected = {'NLog': 'required', 'Other': 'required', 'Tests': 'optional'}
    assert scopes(generate_from_sgraph(model)) == expected
    assert scopes(generate_for_element_from_sgraph(model, '/Org/a', transitive=True)) == expected
    docs = generate_multi_from_sgraph(model, level=2)
    if dev_first and not same_repo:
        expected['NLog'] = 'optional'
    assert scopes(sbom_of(docs, 'a')) == expected


def test_no_required_seed_retains_the_conservative_default_until_internal_merge():
    model = SGraph(SElement(None, ''))
    a = model.createOrGetElementFromPath('/Org/a/package.json')
    b = model.createOrGetElementFromPath('/Org/b/package.json')
    link(a, npm_package(model, 'tool', '1.0.0'), 'dev_packagejson')
    link(a, b, 'use')
    link(b, npm_package(model, 'app', '1.0.0'), 'packagejson')

    assert scopes(generate_for_element_from_sgraph(model, '/Org/a')) == {'tool': 'required'}
    merged = generate_for_element_from_sgraph(model, '/Org/a', transitive=True)
    assert scopes(merged) == {'tool': 'optional', 'app': 'required'}
