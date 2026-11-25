"""Actual public compilation and HTTP with a declared fake Tamarin transport.

These checks exercise certificate proposals and strict authority, not real
protocol verification. No external model or real Tamarin is executed. The
ordinary canonical gate still uses the installed real Lean implementation.
"""
from copy import deepcopy
from http.client import HTTPConnection
import json
from pathlib import Path
import threading
import time
from unittest.mock import patch

import pytest

from integration.test_review_provider_boundary_recovery import host  # noqa: F401
from integration.test_semantic_action_pipeline import adapter, _fixture_toolchain_identity  # noqa: F401
from sylph_tr.acceptance.strict_verdict import evaluate_strict_verdict, finalize_result_acceptance
from sylph_tr.compiler.semantic_action_compilation import compile_semantic_action_plan
from sylph_tr.compiler.tamarin_ast import render_tamarin_unit
from sylph_tr.domain.candidate_evidence import build_candidate_evidence_manifest
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.protocol_document_contract import DOCUMENT_CONTRACT_VERSION
from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan
from sylph_tr.runtime.api.security import ApiSecurityPolicy
from sylph_tr.runtime.api.server import BenchmarkApiServer
from sylph_tr.runtime.workflow.semantic_action_pipeline import SemanticActionPipelineConfig, run_semantic_action_pipeline
from sylph_tr.verification.evidence_inventory import evidence_checker_identity, validate_current_candidate_evidence


def public_case(*, http_text=False):
    request = json.loads((Path(__file__).resolve().parents[2] /
        'examples/lora-v7/request.json').read_text(encoding='utf-8'))
    source = request['source_text'].strip() if http_text else request['source_text']
    environment = elaborate_requirement_semantic_plan(request['requirement_semantic_plan'],
        source_text=source)['requirement_environment']
    return source, environment, request['semantic_action_plan']


def assert_proposal_only(result):
    inventory = result['source_stateful_v6_inventory']
    assert inventory['status'] == 'binding_checked', inventory
    assert inventory['proof_authority'] == 'none' and inventory['lean_invocations'] == 0
    assert not inventory['protocol_security_proved'] and not inventory['official_Tamarin_refinement_proved']
    assert inventory['discharged_blockers'] == []
    profiles = inventory['authentication_profiles']
    assert len(profiles) == 1 and profiles[0]['goal_id'] == 'InjectiveAgreement'
    assert profiles[0]['eligible'] and profiles[0]['status'] == 'closed_check_required'
    assert profiles[0]['proof_authority'] == 'none'
    contract = inventory['authentication_input_contract']
    assert len(contract['ordered_field_clauses']) == 24
    assert contract['proof_authority'] == 'none' and not contract['json_translation_soundness_proved']
    assert contract['unsupported_steps'] == []
    assert not result['accepted']
    assert 'typed_signature_key_identity.concrete_refinement_unproved' in result['certification_blockers']
    return inventory


@pytest.mark.real_lean
def test_public_pipeline_rebuilds_authentication_proposals_without_authority(tmp_path):
    source, environment, plan = public_case()
    result = run_semantic_action_pipeline(run_id='public-authentication-input',
        requirement_environment=environment, semantic_action_plan=plan, source_text=source,
        config=SemanticActionPipelineConfig(tamarin=str(adapter(tmp_path)), artifact_dir=tmp_path/'artifacts'))
    assert_proposal_only(result)
    model = Path(result['model_path']).read_bytes()
    assert validate_current_candidate_evidence(result, source_text=source, actual_model=model)
    assert result['canonical_kernel_check']['kernel_authority'] == 'lean_kernel'
    assert finalize_result_acceptance(result)['accepted'] is False

    # These are fabricated records solely for a negative regression. Rehashing
    # both the inner inventory and the explanatory manifest confers no proof.
    for mutation in ('authentication_flag', 'authentication_formula', 'input_fields', 'input_authority'):
        forged = deepcopy(result)
        record = forged['source_stateful_v6_inventory']
        if mutation == 'authentication_flag':
            record['authentication_profiles'][0].update(status='kernel_checked', proof_authority='lean_kernel')
        elif mutation == 'authentication_formula':
            record['authentication_profiles'][0]['actual_formula_sha256'] = '0' * 64
        elif mutation == 'input_fields':
            record['authentication_input_contract']['ordered_field_clauses'][0]['encoded'][0] += 1
        else:
            record['authentication_input_contract']['json_translation_soundness_proved'] = True
        record['record_sha256'] = canonical_sha256({k: v for k, v in record.items() if k != 'record_sha256'})
        forged['candidate_evidence_manifest'] = build_candidate_evidence_manifest(forged,
            source_text=source, checker_identity=evidence_checker_identity())
        forged['result_sha256'] = canonical_sha256({k: v for k, v in forged.items() if k != 'result_sha256'})
        assert not validate_current_candidate_evidence(forged, source_text=source, actual_model=model), mutation
        assert finalize_result_acceptance(forged)['accepted'] is False


@pytest.mark.parametrize('mutation', ['remove_running', 'persistent_state'])
def test_actual_target_drift_rejected_before_prover(tmp_path, monkeypatch, mutation):
    source, environment, plan = public_case()
    projection = compile_semantic_action_plan(plan, environment)
    compiled = projection['compiled_protocol']
    changed = 0
    for unit in compiled['codegen_units']:
        if unit.get('kind') != 'rule':
            continue
        old = render_tamarin_unit(unit)
        if mutation == 'remove_running' and unit['name'] == 'Step_AliceResponse':
            unit['actions'] = [f for f in unit['actions'] if f['name'] != 'Event_InjectiveAgreementRunning']
        elif mutation == 'persistent_state':
            for fact in unit['premises'] + unit['conclusions']:
                if fact['name'] == 'State_PendingChallenge':
                    fact['persistent'] = True
        new = render_tamarin_unit(unit)
        if new != old:
            assert old in compiled['model_spthy']
            compiled['model_spthy'] = compiled['model_spthy'].replace(old, new, 1)
            changed += 1
    assert changed == (1 if mutation == 'remove_running' else 2)
    compiled['model_sha256'] = text_sha256(compiled['model_spthy'])
    original_source, original_environment, original_plan = public_case()
    assert (source, environment, plan) == (original_source, original_environment, original_plan)

    def forbidden(*args, **kwargs):
        pytest.fail('independent rejection must precede any prover execution')

    monkeypatch.setattr('sylph_tr.runtime.workflow.semantic_action_pipeline.seal_compiled_protocol_rules', forbidden)
    monkeypatch.setattr('sylph_tr.runtime.workflow.semantic_action_pipeline.check_file', forbidden)
    with patch('sylph_tr.runtime.workflow.semantic_action_pipeline.compile_semantic_action_plan', return_value=projection):
        result = run_semantic_action_pipeline(run_id='actual-authentication-drift-' + mutation,
            requirement_environment=environment, semantic_action_plan=plan, source_text=source,
            config=SemanticActionPipelineConfig(tamarin=str(adapter(tmp_path)), artifact_dir=tmp_path/'artifacts'))
    assert not result['accepted']
    assert result['tamarin_surface_check']['crosschecked'] is True
    if mutation == 'remove_running':
        assert result['status'] == 'canonical_kernel_rejected', result
        assert result['canonical_kernel_check']['source_target']['passed'] is False
    else:
        assert result['status'] == 'compilation_evidence_rejected', result
        assert result['diagnostic']['code'] == 'compiler.event_correspondence'
        assert result['event_compilation_check']['violations'] == [{
            'code': 'event_compilation.state_routes', 'target': 'State_*',
            'message': 'actual state producers/consumers, owner, ordered fields or persistence differ from source'}]
    assert 'rule_seal_report' not in result and 'proof_queue' not in result


@pytest.mark.real_lean
def test_http_fixed_public_model_keeps_authentication_proposal_and_review_gate(host, tmp_path, monkeypatch):
    runtime, provider = host
    # HTTP admission trims surrounding transport whitespace. Freeze exactly the
    # text sent through that boundary, including a newly matching provenance.
    source, environment, plan = public_case(http_text=True)
    # This is an explicit test-author fixed-model contract, not a confirmation
    # of the user's development draft and not an independent fidelity review.
    environment['source_semantics']['task_mode'] = 'model_existing'
    projection = compile_semantic_action_plan(plan, environment)
    document = dict(schema_version=DOCUMENT_CONTRACT_VERSION, protocol_id='SignedChallenge',
        task_mode='model_existing', source={'id': 'offline-authentication-fixture', 'revision': '1', 'sha256': text_sha256(source)},
        obligations=[dict(id=name, category='cryptographic_structure',
            source_spans=[{'start': 0, 'end': len(source), 'quote': source}],
            target={'artifact': name, 'pointer': ''}, expected=deepcopy(value))
            for name, value in (('requirement_environment', environment), ('semantic_action_plan', plan))],
        holes=[], ambiguities=[], unsupported_requirements=[], assumptions=[])
    runtime._contract_store.registry['tasks']['offline-authentication-fixture'] = dict(
        natural_language=source, requirement_environment=deepcopy(environment),
        task_mode='model_existing', document_contract=deepcopy(document), threat_model=deepcopy(environment['threat_model']),
        property_ast=projection['compiled_protocol']['property_ast'], interpretation_status='needs_review',
        review_scope=['public development source', 'actual candidate and tool identity'], benchmark_mode=False)
    runtime.tamarin = str(adapter(tmp_path))
    runtime._security = ApiSecurityPolicy.from_environment('offline-authentication-token')
    monkeypatch.setattr(runtime, '_require_capability', lambda _capability: None)
    server = BenchmarkApiServer(('127.0.0.1', 0), runtime)
    thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': .01}, daemon=True)
    thread.start()

    def http(path, payload=None):
        connection = HTTPConnection('127.0.0.1', server.server_port, timeout=15)
        try:
            connection.request('POST' if payload is not None else 'GET', path,
                json.dumps(payload) if payload is not None else None,
                {'Content-Type': 'application/json', 'X-Sylph-TR-Client': 'benchmark-console',
                 'Authorization': 'Bearer offline-authentication-token'})
            reply = connection.getresponse()
            return reply.status, json.loads(reply.read())
        finally:
            connection.close()

    try:
        status, created = http('/api/generation-workflows', dict(workflow_kind='semantic_action',
            host_task_id='offline-authentication-fixture', natural_language=source,
            requirement_environment=environment, fixed_semantic_action_plan=plan,
            document_contract=document, task_mode='model_existing', text_rag_enabled=False,
            executable_operator_mode=False, operator_cegis_enabled=False,
            proof_timeout_seconds=30, static_timeout_seconds=30, rule_seal_timeout_seconds=30,
            benchmark_mode=False))
        assert status == 202 and not created['accepted'], created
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
        assert job.state == 'awaiting_fidelity', job.error or job.result
        assert_proposal_only(job.result)
        assert not public['accepted'] and not public['semantic_fidelity_passed']
        assert job.result['canonical_kernel_check']['kernel_authority'] == 'lean_kernel'
        assert provider.requests == [], 'fixed model must not call extraction or generation'
        frozen = runtime._contract_store.load(identity)
        assert frozen['requirement_environment'] == environment
        # Even a valid test-host execution receipt cannot confer mathematical
        # authority on a newly forged explanatory inventory. Reach the actual
        # strict inventory check, rather than merely fail for no host context.
        forged = deepcopy(job.result)
        inventory = forged['source_stateful_v6_inventory']
        inventory['authentication_profiles'][0]['status'] = 'kernel_checked'
        inventory['record_sha256'] = canonical_sha256({k: v for k, v in inventory.items() if k != 'record_sha256'})
        forged['candidate_evidence_manifest'] = build_candidate_evidence_manifest(forged,
            source_text=source, checker_identity=evidence_checker_identity())
        forged['result_sha256'] = canonical_sha256({k: v for k, v in forged.items() if k != 'result_sha256'})
        receipt = runtime._contract_store.execution_receipt(identity, forged)
        receipt_valid = runtime._contract_store.validate_receipt(identity, forged, receipt)
        assert receipt_valid
        verdict = evaluate_strict_verdict(forged, contract=frozen, receipt_valid=receipt_valid,
            queue=runtime._queue_for_job(job), model_root=runtime.artifacts_root/'semantic-action-workflows',
            trusted_fidelity_evaluators=runtime._semantic_fidelity_trust)
        assert verdict['accepted'] is False
        assert verdict['reason'] == 'needs_revalidation: candidate evidence dependency inventory is stale or inconsistent'
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        assert not thread.is_alive()
