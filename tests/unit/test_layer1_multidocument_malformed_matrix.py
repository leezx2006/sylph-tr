"""Malformed 2.4 containers are diagnosed before any repair context is offered."""

from copy import deepcopy

import pytest

from unit.test_layer1_multi_source_agreement import _case
from sylph_tr.requirements.layer1_multidocument_repair import (
    inspect_multidocument_candidate,
)
from sylph_tr.requirements.layer1_multidocument_shape_repair import (
    build_multidocument_shape_repair_context,
    multidocument_shape_repairable,
)


MISSING = object()


@pytest.mark.parametrize('path', [
    ('sections',),
    ('sections', 'participants'),
    ('structure',),
    ('structure', 'objects'),
    ('structure', 'objects', 0),
    ('structure', 'objects', 0, 'source'),
    ('structure', 'modules'),
    ('structure', 'modules', 'cryptography'),
    ('structure', 'modules', 'cryptography', 'facts'),
    ('structure', 'modules', 'cryptography', 'facts', 0),
    ('structure', 'modules', 'cryptography', 'facts', 0, 'fields'),
    ('structure', 'relations', 0),
    ('structure', 'logic_groups', 0),
    ('structure', 'statements', 0),
])
@pytest.mark.parametrize('replacement', [None, [], {}, 7, 'broken', MISSING],
                         ids=['null', 'list', 'object', 'number', 'string', 'missing'])
def test_multidocument_malformed_container_has_controlled_diagnostic_and_context(
        path, replacement):
    valid, source_version = _case()
    candidate = deepcopy(valid)
    owner = candidate
    for part in path[:-1]:
        owner = owner[part]
    if replacement is MISSING:
        if isinstance(owner, list):
            owner.pop(path[-1])
        else:
            del owner[path[-1]]
    else:
        owner[path[-1]] = replacement

    inspection = inspect_multidocument_candidate(candidate, source_version)
    assert isinstance(inspection['schema_passed'], bool)
    if inspection['schema_passed'] is False:
        assert inspection['diagnostics']
    if multidocument_shape_repairable(candidate, inspection):
        context = build_multidocument_shape_repair_context(
            candidate, source_version, {'frozen_response': True}, inspection,
            round_index=1, parent_attempt_sha256='a' * 64)
        assert context['allowed_shape_paths']
        assert context['diagnostics_sha256']
