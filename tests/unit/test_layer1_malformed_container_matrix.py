"""Every malformed six-module container must produce a diagnostic, not crash."""
from copy import deepcopy

import pytest

from integration.test_layer1_registry_runtime import valid_case
from sylph_tr.requirements.layer1_source_repair import (
    build_repair_context, inspect_candidate,
)


def assert_controlled_repair_context(request, candidate, inspection):
    try:
        context = build_repair_context(request, {'fixture': True}, candidate,
                                       inspection, round_index=1)
    except ValueError:
        return
    assert context['context_sha256']


@pytest.mark.parametrize('container_path', [
    ('sections',),
    ('structure',),
    ('structure', 'objects'),
    ('structure', 'modules'),
    ('structure', 'relations'),
    ('structure', 'logic_groups'),
    ('structure', 'statements'),
    ('structure', 'modules', 'initial_trust'),
])
@pytest.mark.parametrize('replacement', [None, [], 'broken', 7, 'missing'])
def test_malformed_container_is_diagnosed_without_crashing(container_path, replacement):
    request, valid = valid_case()
    candidate = deepcopy(valid)
    owner = candidate
    for key in container_path[:-1]:
        owner = owner[key]
    if replacement == 'missing':
        del owner[container_path[-1]]
    else:
        owner[container_path[-1]] = replacement

    inspected = inspect_candidate(candidate, source_text=request['natural_language'])
    assert isinstance(inspected['schema_passed'], bool)
    if replacement != [] or container_path in {
            ('sections',), ('structure',), ('structure', 'modules'),
            ('structure', 'modules', 'initial_trust')}:
        assert inspected['schema_passed'] is False
        assert inspected['diagnostics']
    assert_controlled_repair_context(request, candidate, inspected)


@pytest.mark.parametrize('entity_path', [
    ('sections', 'participants'),
    ('structure', 'objects', 0),
    ('structure', 'modules', 'cryptography', 'facts', 0),
    ('structure', 'modules', 'cryptography', 'facts', 0, 'fields'),
    ('structure', 'modules', 'cryptography', 'facts', 0, 'source'),
    ('structure', 'relations', 0),
    ('structure', 'statements', 0),
    ('structure', 'logic_groups', 0),
])
@pytest.mark.parametrize('replacement', [None, [], 'broken', 7, 'missing'])
def test_malformed_entity_is_diagnosed_without_crashing(entity_path, replacement):
    request, valid = valid_case()
    candidate = deepcopy(valid)
    owner = candidate
    for key in entity_path[:-1]:
        owner = owner[key]
    if replacement == 'missing':
        if isinstance(owner, list):
            owner.pop(entity_path[-1])
        else:
            del owner[entity_path[-1]]
    else:
        owner[entity_path[-1]] = replacement

    inspected = inspect_candidate(candidate, source_text=request['natural_language'])
    assert isinstance(inspected['schema_passed'], bool)
    if replacement != 'missing':
        assert inspected['schema_passed'] is False
        assert inspected['diagnostics']
    assert_controlled_repair_context(request, candidate, inspected)
