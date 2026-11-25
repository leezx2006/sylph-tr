"""Explicit semantics at privileged standalone acceptance boundaries.

Compiler, hashes and reviewer signatures are real. The unit fixture replaces
only queue evidence validation; none of these rows are real proof results.
"""
from copy import deepcopy
import json

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sylph_tr.acceptance.host_contracts import HostContractStore, required_targets
from sylph_tr.acceptance.strict_verdict import (
    HostAcceptanceContext, evaluate_strict_verdict, finalize_result_acceptance, strict_review_binding,
)
from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.hashing import canonical_sha256
from sylph_tr.runtime.workflow.semantic_action_pipeline import (
    REQUIRED_SEMANTIC_FIDELITY_CHECKS, make_semantic_action_fidelity_evidence,
)
from current_requirements import current_import_fixture
from unit.test_canonical_strict_authority import strict_unit_fixture
from unit.test_semantic_action_plan import base_environment, base_plan


SOURCE = 'signed authentication requirement'
MISSING = ('threat_model', 'initialization', 'provenance', 'source_binding')


def environment_for(missing=None):
    environment = current_import_fixture(base_environment(), SOURCE)
    if missing == 'initialization':
        next(row for row in environment['keys'] if row['kind'] == 'signing_private').pop('initialization')
    elif missing == 'source_binding':
        environment['provenance']['natural_language_sha256'] = '0' * 64
    elif missing is not None:
        environment.pop(missing)
    return environment


def host_task(environment):
    projection = compile_semantic_action_plan(base_plan(), environment)
    return dict(natural_language=SOURCE, requirement_environment=environment,
        threat_model={'network': 'active_dolev_yao', 'compromise': 'none'},
        property_ast=projection['compiled_protocol']['property_ast'],
        review_scope=['requirements', 'threat_model'], interpretation_status='needs_review')


def historical_fixture(tmp_path, missing=None):
    """Build coherent evidence for the exact old environment, not hash tampering.

    A historical host can have signed incomplete v1 semantics. The independent
    current gate must refuse even with a valid allowlisted review of those bytes.
    No candidate receives the host key or reviewer key in production.
    """
    store, result, context = strict_unit_fixture(tmp_path)
    environment = environment_for(missing)
    projection = compile_semantic_action_plan(base_plan(), environment)
    compiled = projection['compiled_protocol']
    # Defaults and explicit repeatable/no-compromise generate identical model
    # bytes here; the reviewed Requirement AST identity is still different.
    assert compiled['model_spthy'].encode('utf-8') == context['model_root'].joinpath('candidate/model.spthy').read_bytes()
    contract = context['contract']
    contract.update(requirement_environment=environment, property_ast=deepcopy(compiled['property_ast']),
        required_lemmas=required_targets(compiled['property_ast']['properties']),
        property_ast_sha256=canonical_sha256(compiled['property_ast']['properties']))
    result.update(typed_action_ir=deepcopy(projection['typed_action_ir']), property_ast=deepcopy(compiled['property_ast']))
    result['proof_queue']['properties'] = deepcopy(compiled['property_ast']['properties'])
    result['proof_queue']['lemmas'] = [{**row, 'state': 'verified'} for row in contract['required_lemmas']]
    key = Ed25519PrivateKey.generate()
    private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    public = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    context['trusted_fidelity_evaluators'] = {'legacy-reviewer': public}
    review = strict_review_binding(contract, result)
    ir = result['typed_action_ir']
    binding = {name: ir[name] for name in ('requirement_sha256', 'semantic_action_plan_sha256', 'typed_action_ir_sha256')}
    binding['model_sha256'] = result['model_sha256']
    result.update(strict_fidelity_review=review,
        strict_fidelity_evidence=make_semantic_action_fidelity_evidence(binding,
            checks={name: True for name in REQUIRED_SEMANTIC_FIDELITY_CHECKS}, evaluator='legacy-reviewer',
            signing_private_key=private, evaluation_report_sha256=canonical_sha256(review)))
    result['result_sha256'] = canonical_sha256({key: value for key, value in result.items() if key != 'result_sha256'})
    # Test-only emulation of an already existing authenticated old envelope.
    envelope = {'contract': contract, 'authentication': store._tag(contract)}
    path = store.root / 'contracts/job.json'
    path.write_text(json.dumps(envelope), encoding='utf-8')
    return store, result, context, path


@pytest.mark.parametrize('missing', MISSING)
@pytest.mark.parametrize('boundary', ['freeze', 'resolve'])
def test_freeze_cannot_upgrade_incomplete_or_source_mismatched_environment(tmp_path, missing, boundary):
    task = host_task(environment_for(missing))
    store = HostContractStore(tmp_path, {'schema_version': 'sylph-tr.host-task-registry/1.0', 'tasks': {'task': task}})
    with pytest.raises(ValueError, match='explicit_semantics_required|source_binding'):
        store.freeze('job', 'task', task) if boundary == 'freeze' else store.resolve_input('task', task)
    assert not (tmp_path / 'contracts/job.json').exists()


@pytest.mark.parametrize('missing', MISSING)
def test_direct_strict_verdict_refuses_legacy_semantics_even_with_matching_review(tmp_path, missing):
    _, result, context, _ = historical_fixture(tmp_path, missing)
    answer = evaluate_strict_verdict(result, **context)
    assert answer['accepted'] is False
    assert answer['semantic_fidelity_passed'] is False
    assert 'explicit_semantics_required' in answer['reason'] or 'source_binding' in answer['reason']


@pytest.mark.parametrize('operation', ['inherit', 'receipt', 'finalize'])
def test_authenticated_legacy_contract_is_readable_but_cannot_issue_current_authority(tmp_path, operation):
    store, result, context, path = historical_fixture(tmp_path, 'initialization')
    raw = path.read_bytes()
    assert store.load('job') == context['contract']
    if operation == 'finalize':
        host = HostAcceptanceContext(store, 'job', context['queue'], context['model_root'], context['trusted_fidelity_evaluators'])
        answer = finalize_result_acceptance(result, host_context=host)
        assert answer['accepted'] is False and answer['strict_acceptance']['passed'] is False
    else:
        with pytest.raises(ValueError, match='explicit_semantics_required'):
            store.inherit('new-job', 'job') if operation == 'inherit' else store.execution_receipt('job', result)
    assert path.read_bytes() == raw
    assert not (store.root / 'contracts/new-job.json').exists()


def test_complete_explicit_host_environment_keeps_strict_unit_path(tmp_path):
    _, result, context, _ = historical_fixture(tmp_path)
    assert evaluate_strict_verdict(result, **context)['accepted'] is True
