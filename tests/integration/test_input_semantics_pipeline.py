"""Actual SignedChallenge compiler inputs through independent workflow gates.

Negative target mutations keep source/goal/plan intact and reach their specific
independent assertion. Forbidden tool doubles establish zero dispatch, never
proof authority. The separately marked positive uses real Lean and fake Tamarin.
"""
from copy import deepcopy
from http.client import HTTPConnection
import json
from pathlib import Path
import threading
import time

import pytest

from integration.test_review_provider_boundary_recovery import host  # noqa: F401
from integration.test_semantic_action_pipeline import adapter, _fixture_toolchain_identity  # noqa: F401
from unit.test_input_semantics_negatives import TARGET_MUTATIONS, public_input, mutated_projection
from sylph_tr.acceptance.strict_verdict import evaluate_strict_verdict
from sylph_tr.compiler.semantic_action_compilation import compile_semantic_action_plan
from sylph_tr.domain.candidate_evidence import build_candidate_evidence_manifest
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.protocol_document_contract import DOCUMENT_CONTRACT_VERSION
from sylph_tr.runtime.api.security import ApiSecurityPolicy
from sylph_tr.runtime.api.server import BenchmarkApiServer
from sylph_tr.runtime.workflow.semantic_action_pipeline import SemanticActionPipelineConfig, run_semantic_action_pipeline
from sylph_tr.verification.evidence_inventory import evidence_checker_identity, validate_current_candidate_evidence


EXPECTED = {
    'remove_challenge_producer': ('event', 'event_compilation.state_routes'),
    'remove_response': ('event', 'event_compilation.crypto_binding'),
    'extra_rule': ('canonical', 'source.extra_rule'),
    'unreachable_restriction': ('canonical', 'model.restriction'),
    'remove_equality': ('event', 'event_compilation.equality_restriction'),
    'weaken_authentication': ('canonical', 'property.formula'),
    'weaken_executability': ('canonical', 'property.formula'),
}


def forbid_tools(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail('an independently invalid candidate reached tool dispatch')
    for name in ('seal_compiled_protocol_rules', 'check_file', 'resolve_tamarin_binary'):
        monkeypatch.setattr('sylph_tr.runtime.workflow.semantic_action_pipeline.' + name, forbidden)
    monkeypatch.setattr('sylph_tr.verification.canonical_kernel_bridge.discover_canonical_kernel', forbidden)


def assert_target_rejection(result, mutation):
    layer, code = EXPECTED[mutation]
    assert result['tamarin_surface_check']['crosschecked'] is True
    assert result['accepted'] is False
    assert 'proof_queue' not in result and 'rule_seal_report' not in result
    # The failure is not missing confirmation, fidelity review or file identity.
    assert result['status'] not in {'document_contract_rejected', 'frozen_contract_rejected',
        'evidence_binding_rejected', 'awaiting_fidelity'}
    if layer == 'event':
        assert result['status'] == 'compilation_evidence_rejected', result
        assert result['diagnostic']['code'] == 'compiler.event_correspondence'
        assert [v['code'] for v in result['event_compilation_check']['violations']] == [code]
        assert 'canonical_kernel_check' not in result
    else:
        assert result['event_compilation_check']['passed'] is True
        assert result['status'] == 'canonical_kernel_rejected', result
        report = result['canonical_kernel_check']
        assert report['source_target']['passed'] is False
        assert [v['code'] for v in report['diagnostics']] == [code]
        assert report['proof_authority'] == 'none' and 'kernel_execution' not in report


@pytest.mark.parametrize('mutation', TARGET_MUTATIONS)
def test_actual_target_changes_fail_at_independent_layer_before_tools(tmp_path, monkeypatch, mutation):
    source, environment, plan = public_input()
    projection = mutated_projection(environment, plan, mutation)
    original = public_input()
    assert (source, environment, plan) == original
    monkeypatch.setattr('sylph_tr.runtime.workflow.semantic_action_pipeline.compile_semantic_action_plan',
        lambda *_args, **_kwargs: projection)
    forbid_tools(monkeypatch)
    result = run_semantic_action_pipeline(run_id=mutation, requirement_environment=environment,
        semantic_action_plan=plan, source_text=source,
        config=SemanticActionPipelineConfig(tamarin='must-not-run', artifact_dir=tmp_path/'results'))
    assert_target_rejection(result, mutation)
    assert (source, environment, plan) == original


@pytest.mark.parametrize('mutation,code,path', [
    ('passive_network', 'requirement_plan.threat_unsupported', 'threat_model'),
    ('missing_network', 'requirement_plan.threat_unsupported', 'threat_model'),
    ('deleted_goal', 'requirement_plan.behavior_conflict', 'behavior_constraints/BobAcceptance'),
])
def test_incomplete_or_weakened_source_cannot_reuse_original_plan(tmp_path, monkeypatch, mutation, code, path):
    source, environment, plan = public_input()
    if mutation == 'passive_network':
        environment['threat_model']['network'] = 'passive_only'
    elif mutation == 'missing_network':
        environment['threat_model'].pop('network')
    else:
        # The original acceptance constraint still binds its goal and state;
        # deleting the goal is inconsistent, not an authorized scope revision.
        environment['security_goals'] = []
    forbid_tools(monkeypatch)
    result = run_semantic_action_pipeline(run_id=mutation, requirement_environment=environment,
        semantic_action_plan=plan, source_text=source,
        config=SemanticActionPipelineConfig(tamarin='must-not-run', artifact_dir=tmp_path/'results'))
    assert result['status'] == 'semantic_action_rejected', result
    assert result['diagnostic']['code'] == code and result['diagnostic']['path'] == path
    assert not result['accepted'] and 'canonical_kernel_check' not in result
    assert 'proof_queue' not in result and 'rule_seal_report' not in result


@pytest.mark.real_lean
def test_unmodified_actual_input_remains_live_but_has_no_final_proof_authority(tmp_path):
    source, environment, plan = public_input()
    result = run_semantic_action_pipeline(run_id='public-input-positive', requirement_environment=environment,
        semantic_action_plan=plan, source_text=source,
        config=SemanticActionPipelineConfig(tamarin=str(adapter(tmp_path)), artifact_dir=tmp_path/'results'))
    assert result['canonical_kernel_check']['kernel_authority'] == 'lean_kernel'
    assert result['canonical_kernel_check']['source_target']['passed'] is True
    assert result['event_compilation_check']['passed'] is True
    assert validate_current_candidate_evidence(result, source_text=source,
        actual_model=Path(result['model_path']).read_bytes())
    inventory = result['source_stateful_v6_inventory']
    assert inventory['status'] == 'binding_checked' and inventory['proof_authority'] == 'none'
    assert inventory['authentication_profiles'][0]['status'] == 'closed_check_required'
    contract = inventory['source_contract_v7']
    assert contract['complete'] and contract['status'] == 'closed_check_required'
    assert len(contract['programs']) == 4
    assert contract['proof_authority'] == 'none' and not contract['raw_json_soundness_proved']
    surface = inventory['surface_contract']
    assert surface['status'] == 'complete_finite_surface_consumption'
    assert len(surface['declarations']) == 7
    assert surface['proof_authority'] == 'none' and not surface['official_parser_equivalence_proved']
    whole = inventory['full_theory']
    assert whole['complete'] and len(whole['theory']['declarations']) == 7
    assert whole['proof_authority'] == 'none' and not whole['discharged_blockers']
    assert not whole['official_parser_equivalence_proved']
    reference=inventory['reference_connection']
    assert reference['complete'] and reference['reference_files']
    assert reference['proof_authority']=='none' and not reference['official_parser_implementation_proved']
    intruder=inventory['intruder_connection']
    assert intruder['complete'] and len(intruder['witness_rule_indices'])==4
    assert intruder['proof_authority']=='none' and not intruder['official_MSR_adequacy_proved']
    assert not intruder['official_KU_KD_adequacy_proved'] and not intruder['reverse_core_deduction_proved']
    assert result['accepted'] is False
    assert 'typed_signature_key_identity.concrete_refinement_unproved' in result['certification_blockers']


@pytest.mark.parametrize('mutation', ['unreachable_restriction', 'remove_challenge_producer',
    pytest.param('rehashed_inventory', marks=pytest.mark.real_lean)])
def test_http_fixed_contract_reaches_independent_target_rejection(host, tmp_path, monkeypatch, mutation):
    runtime, provider = host
    source, environment, plan = public_input(http_text=True)
    environment['source_semantics']['task_mode'] = 'model_existing'
    original = compile_semantic_action_plan(plan, environment)
    projection = original if mutation == 'rehashed_inventory' else mutated_projection(environment, plan, mutation)
    task_id = 'offline-input-semantics-fixture'
    # Test-author fixed contract only: this does not confirm the user's draft.
    document = dict(schema_version=DOCUMENT_CONTRACT_VERSION, protocol_id='SignedChallenge',
        task_mode='model_existing', source=dict(id=task_id, revision='1', sha256=text_sha256(source)),
        obligations=[dict(id=name, category='cryptographic_structure',
            source_spans=[dict(start=0, end=len(source), quote=source)],
            target=dict(artifact=name, pointer=''), expected=deepcopy(value))
            for name, value in [('requirement_environment', environment), ('semantic_action_plan', plan)]],
        holes=[], ambiguities=[], unsupported_requirements=[], assumptions=[])
    runtime._contract_store.registry['tasks'][task_id] = dict(natural_language=source,
        requirement_environment=deepcopy(environment), task_mode='model_existing',
        document_contract=deepcopy(document), threat_model=deepcopy(environment['threat_model']),
        property_ast=original['compiled_protocol']['property_ast'], interpretation_status='needs_review',
        review_scope=['public test input', 'actual target semantics'], benchmark_mode=False)
    runtime._security = ApiSecurityPolicy.from_environment('input-semantics-test-token')
    # Readiness discovery is not the subject: all actual proof dispatch is forbidden.
    monkeypatch.setattr(runtime, '_require_capability', lambda _capability: None)
    monkeypatch.setattr('sylph_tr.runtime.workflow.semantic_action_pipeline.compile_semantic_action_plan',
        lambda *_args, **_kwargs: projection)
    if mutation == 'rehashed_inventory':
        runtime.tamarin = str(adapter(tmp_path))
    else:
        forbid_tools(monkeypatch)
    server = BenchmarkApiServer(('127.0.0.1', 0), runtime)
    thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': .01}, daemon=True)
    thread.start()

    def http(path, payload=None):
        connection = HTTPConnection('127.0.0.1', server.server_port, timeout=15)
        try:
            connection.request('POST' if payload is not None else 'GET', path,
                json.dumps(payload) if payload is not None else None,
                {'Content-Type': 'application/json', 'X-Sylph-TR-Client': 'benchmark-console',
                 'Authorization': 'Bearer input-semantics-test-token'})
            response = connection.getresponse()
            return response.status, json.loads(response.read())
        finally:
            connection.close()

    try:
        status, created = http('/api/generation-workflows', dict(workflow_kind='semantic_action',
            host_task_id=task_id, natural_language=source, requirement_environment=environment,
            fixed_semantic_action_plan=plan, document_contract=document, task_mode='model_existing',
            text_rag_enabled=False, executable_operator_mode=False, operator_cegis_enabled=False,
            proof_timeout_seconds=30, static_timeout_seconds=30, rule_seal_timeout_seconds=30,
            benchmark_mode=False))
        assert status == 202, created
        identity = created['workflow_id']
        deadline = time.monotonic() + 60
        while True:
            status, public = http('/api/generation-workflows/' + identity)
            assert status == 200
            if public['state'] not in {'queued', 'running', 'submitting'}:
                break
            assert time.monotonic() < deadline, public
            threading.Event().wait(.02)
        job = runtime.get_generation_workflow(identity)
        if mutation == 'rehashed_inventory':
            assert job.state == 'awaiting_fidelity', job.error or job.result
            assert job.result['canonical_kernel_check']['kernel_authority'] == 'lean_kernel'
            model = Path(job.result['model_path']).read_bytes()
            assert validate_current_candidate_evidence(job.result, source_text=source, actual_model=model)
            # A valid host receipt and recomputed hashes do not turn finite
            # inventories into source or official semantics proofs. Reach the
            # actual strict inventory gate before the pending fidelity review.
            for field in ('source_contract_v7', 'surface_contract', 'surface_syntax', 'rule_core', 'full_theory', 'reference_connection', 'intruder_connection'):
                forged = deepcopy(job.result)
                inventory = forged['source_stateful_v6_inventory']
                inventory[field]['proof_authority'] = 'lean_kernel'
                inventory['record_sha256'] = canonical_sha256({k:v for k,v in inventory.items() if k != 'record_sha256'})
                forged['candidate_evidence_manifest'] = build_candidate_evidence_manifest(forged,
                    source_text=source, checker_identity=evidence_checker_identity())
                forged['result_sha256'] = canonical_sha256({k:v for k,v in forged.items() if k != 'result_sha256'})
                assert not validate_current_candidate_evidence(forged, source_text=source, actual_model=model)
                receipt = runtime._contract_store.execution_receipt(identity, forged)
                receipt_valid = runtime._contract_store.validate_receipt(identity, forged, receipt)
                assert receipt_valid
                verdict = evaluate_strict_verdict(forged, contract=runtime._contract_store.load(identity),
                    receipt_valid=receipt_valid, queue=runtime._queue_for_job(job),
                    model_root=runtime.artifacts_root/'semantic-action-workflows',
                    trusted_fidelity_evaluators=runtime._semantic_fidelity_trust)
                assert verdict['accepted'] is False
                assert verdict['reason'] == 'needs_revalidation: candidate evidence dependency inventory is stale or inconsistent'
        else:
            assert_target_rejection(job.result, mutation)
        if mutation == 'rehashed_inventory' or EXPECTED[mutation][0] == 'canonical':
            assert job.result['document_contract_check']['constraints_satisfied'] is True
        else:
            # State-route rejection intentionally precedes document checking;
            # the HTTP fixed contract was admitted and persisted, and the
            # precise state assertion above was actually reached.
            assert 'document_contract_check' not in job.result
        assert runtime._contract_store.load(identity)['requirement_environment'] == environment
        assert not public['accepted'] and not public['semantic_fidelity_passed']
        assert provider.requests == []
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        assert not thread.is_alive()
