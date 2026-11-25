from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
import threading
from unittest.mock import patch

import pytest

from sylph_tr.benchmark.server import (
    BenchmarkApiRuntime,
    _make_requirement_checkpoint,
    _make_semantic_action_checkpoint,
    _validated_requirement_checkpoint,
    _validated_semantic_action_checkpoint,
)
from sylph_tr.generation.requirement_semantic_plan import (
    elaborate_requirement_semantic_plan,
)
from sylph_tr.generation.semantic_action_plan import SEMANTIC_ACTION_PLAN_PATCH_VERSION
from sylph_tr.generation.signature_operator_search import (
    SIGNATURE_OPERATOR_SEARCH_VERSION,
)
from sylph_tr.hashing import canonical_sha256

from unit.test_semantic_action_plan import base_environment, base_plan, session_secret_fixture
from unit.test_requirement_semantic_plan import signed_challenge_requirement_plan
from unit.test_signature_goal_search import signature_goal
from current_requirements import current_import_fixture


def explicit_operator_requirement_plan():
    """Author the declared-message search's wire payload and local comparison.

    This is explicit test input, never inferred by a production importer.
    """
    plan = signed_challenge_requirement_plan()
    local = 'auth_transcriptLocalAtBob'
    plan['transcripts'].append(dict(transcript_id=local, components=['alice_id','bob_id','challenge']))
    plan['messages'][1]['fields'].append('auth_transcript')
    for row in plan['behavior_constraints']:
        if row['constraint_id']=='AuthenticationMessageReceive': row['receive_fields'].append('auth_transcript')
    plan['behavior_constraints'].append(dict(constraint_id='CompareExpectedPayload', kind='compare',role='Bob',
        left_ref=local,right_ref='auth_transcript',acceptance_id='BobAcceptance',input_message_id='AuthenticationMessage'))
    for operation in plan['atomic_groups'][2]['operations']:
        if operation['kind']=='build_transcript':operation['ref']=local
    plan['atomic_groups'][2]['operations'].insert(3,dict(kind='compare_bound_field',ref='CompareExpectedPayload'))
    return plan




def fixture_semantic_result(kwargs):
    """Real host diagnostics around a no-proof transport boundary."""
    from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan, SemanticActionError
    try:
        compile_semantic_action_plan(kwargs['semantic_action_plan'], kwargs['requirement_environment'])
    except SemanticActionError as exc:
        return {'status': 'semantic_action_rejected', 'accepted': False,
            'semantic_fidelity_passed': False, 'executability_proved': False,
            'security_goal_proved': False, 'diagnostic': exc.to_data()}
    return {'status': 'semantic_fidelity_required', 'accepted': False,
        'semantic_fidelity_passed': False, 'executability_proved': False, 'security_goal_proved': False}


def search_design_contract(root, source, *, constraints=None, allow_single=False):
    """Public finite design choices explicitly authorized by this test author.

    Only deterministic offline search is used to prepare the two permissible
    candidates. This contract grants no proof authority or model budget, and
    fixed keys, roles, attacker and goals remain independently exact obligations.
    """
    from sylph_tr.generation.signature_operator_search import synthesize_signature_operator_graph
    from sylph_tr.hashing import text_sha256
    constraints = constraints or {}
    first = synthesize_signature_operator_graph(root, synthesis_constraints=constraints)
    second = synthesize_signature_operator_graph(root, synthesis_constraints={**constraints,
        'blocked_candidate_ids': [first['search']['accepted_candidate_id']]})
    assert first['supported'] and (second['supported'] or allow_single)
    candidates = [first, second] if second['supported'] else [first]
    environments = [row['augmented_requirement_environment'] for row in candidates]
    span = [{'start': 0, 'end': len(source), 'quote': source}]
    obligations, holes = [], []
    categories = {'keys': 'keys_and_trust', 'roles': 'roles_and_identity',
        'security_goals': 'security_goal', 'threat_model': 'compromise_conditions'}
    for name in environments[0]:
        values = [environment[name] for environment in environments]
        if all(value == values[0] for value in values):
            obligations.append(dict(id='Frozen_' + name, category=categories.get(name, 'cryptographic_structure'),
                source_spans=span, target={'artifact': 'requirement_environment', 'pointer': '/' + name}, expected=values[0]))
        else:
            assert name not in categories, 'test cannot authorize weakening the frozen security input'
            holes.append(dict(id='Design_' + name, source_spans=span,
                target={'artifact': 'requirement_environment', 'pointer': '/' + name}, allowed_values=values))
    steps = [row['semantic_action_plan']['steps'] for row in candidates]
    holes.append(dict(id='Design_steps', source_spans=span,
        target={'artifact': 'semantic_action_plan', 'pointer': '/steps'},
        allowed_values=list({canonical_sha256(value): value for value in steps}.values())))
    return dict(schema_version='sylph-tr.protocol-document-contract/1.0',
        protocol_id=environments[0]['protocol_id'], task_mode='synthesize_new',
        source={'id': 'offline-unit-design', 'revision': 'explicit-two-candidates/1', 'sha256': text_sha256(source)},
        obligations=obligations, holes=holes, ambiguities=[], unsupported_requirements=[], assumptions=[])


def continuation_fixture():
    """Hand-written continuation with current declared key/event IDs."""
    requirement = signed_challenge_requirement_plan()
    actions = base_plan()
    identities = {'alice_sk': 'AliceAuthenticationSigningPrivateKey',
        'alice_pk': 'AliceAuthenticationVerificationKey',
        'AliceRunning': 'InjectiveAgreementRunning', 'BobCommit': 'InjectiveAgreementCommit'}
    for step in actions['steps']:
        for op in step['operations']:
            for field in ('key_ref', 'event_id'):
                if op.get(field) in identities:
                    op[field] = identities[op[field]]
    alice = actions['steps'][1]
    tail = deepcopy(alice['operations'][2:])
    alice.update(step_id='AlicePrepare', operations=alice['operations'][:2])
    actions['steps'].insert(2, {'step_id': 'AliceFinish', 'role': 'Alice', 'operations': tail})
    repaired_requirement, repaired_actions = deepcopy(requirement), deepcopy(actions)
    repaired_requirement['states'].append({'state_id': 'AliceContinuation', 'owner': 'Alice',
        'access_roles': ['Alice'], 'lifecycle': 'linear', 'initial': False,
        'fields': ['auth_transcript', 'challenge']})
    repaired_actions['steps'][1]['operations'].append({'kind': 'create_state', 'state_id': 'AliceContinuation'})
    repaired_actions['steps'][2]['operations'].insert(0, {'kind': 'consume_state', 'state_id': 'AliceContinuation'})
    from current_requirements import source_atomic_groups
    requirement['atomic_groups']=source_atomic_groups(actions)
    repaired_requirement['atomic_groups']=source_atomic_groups(repaired_actions)
    return requirement, actions, repaired_requirement, repaired_actions


def _runtime(tmp_path: Path) -> BenchmarkApiRuntime:
    root = Path(__file__).resolve().parents[2]
    return BenchmarkApiRuntime(
        repository_root=root,
        cases_path=root / "benchmarks" / "sylph_tr_legacy" / "cases" / "smoke_executable",
        artifacts_root=tmp_path / "artifacts",
        tamarin=__import__("sys").executable,
        deepseek_api_key="fixture",
        codex_cli_path=__import__("sys").executable,
        executable_operator_mode_default=False,
    )


def _synthetic_bound_counterexample(kwargs, lemma):
    """Transport double with real compiler bindings, not a Tamarin proof."""
    from sylph_tr.benchmark.semantic_action_pipeline import _bind_executable_operator_provenance
    from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
    from sylph_tr.verification.proofs import extract_attack_trace

    projection = _bind_executable_operator_provenance(
        compile_semantic_action_plan(kwargs["semantic_action_plan"], kwargs["requirement_environment"]),
        kwargs["semantic_action_plan"], kwargs["operator_composition"],
    )
    stdout = f"lemma {lemma}:\ncase case_1\nSOLVED // trace found\nend\n{lemma} (all-traces): falsified (4 steps)\n"
    return {"status": "counterexample", "accepted": False, "semantic_fidelity_passed": False,
            "executability_proved": True, "security_goal_proved": False,
            "model_sha256": projection["compiled_protocol"]["model_sha256"],
            "projection_sha256": projection["projection_sha256"], "typed_action_ir": projection["typed_action_ir"],
            "proofs": [{"lemma": lemma, "trace_quantifier": 'all-traces', "status": "falsified", "return_code": 0,
                        "output_truncated": False, "stdout": stdout, "stderr": "",
                        "attack_trace": extract_attack_trace(lemma, stdout)}]}


@pytest.mark.parametrize("construction", ["flat", "staged"])
@pytest.mark.parametrize("key_mode", ["registered", "derived_pinned"])
def test_signature_goal_uses_canonical_search_without_model_action_generation(tmp_path, construction, key_mode):
    runtime = _runtime(tmp_path)
    try:
        goal = signature_goal()
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow({
                "natural_language": "Authenticate Applicant to Authority and agree on scope and context.",
                "signature_goal": goal, "executable_operator_mode": True,
                "text_rag_enabled": False,
                "synthesis_constraints": {"transcript_construction_order": [construction], "public_key_mode": key_mode},
            })
        assert job.public_dict()["input"]["signature_goal"] == goal
        with patch.object(runtime, "_call_generation_chat", side_effect=AssertionError("No model action generation permitted")), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            return_value={"status": "semantic_fidelity_required", "accepted": False, "semantic_fidelity_passed": False, "executability_proved": True, "security_goal_proved": True, "proofs": []},
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished.state == "awaiting_fidelity", finished.error
        composition = finished.result["operator_composition"]
        # The current witness grammar can pack the same input obligations into
        # different legal transfers. Check the frozen bound and actual IR,
        # rather than reintroduce an obsolete minimum-message template prior.
        actual_sends = sum(op['kind'] == 'send_message' for step in composition['semantic_action_plan']['steps']
                           for op in step['operations'])
        assert composition['goal_search']['accepted_design']['message_count'] == actual_sends
        assert 0 < actual_sends <= goal['max_messages']
        assert composition["signature_goal"] == goal
        assert composition["goal_search"]["accepted_design"]["transcript_construction"] == construction
        assert composition["goal_search"]["public_key_mode"] == key_mode
        assert finished.public_dict()["semantic_fidelity_passed"] is False
    finally:
        runtime.close()


@pytest.mark.parametrize("goal_version, key_available, expected_state", [
    ("sylph-tr.signature-goal/3.0", True, "awaiting_fidelity"),
    ("sylph-tr.signature-goal/3.0", False, "failed"),
    ("sylph-tr.signature-goal/2.0", True, "failed"),
    ("sylph-tr.signature-goal/2.0", False, "failed"),
    ("sylph-tr.signature-goal/1.0", None, "failed"),
])
def test_signature_goal_mode_asks_model_only_for_closed_goal_then_searches(tmp_path, goal_version, key_available, expected_state):
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow({
                "natural_language": "Authority authenticates Applicant and agrees on scope.",
                "protocol_id": "NaturalSignature", "provider": "codex_app_cli",
                "signature_goal_mode": True, "executable_operator_mode": True,
                "text_rag_enabled": False,
            })
        returned = signature_goal()
        returned["protocol_id"] = "NaturalSignature"
        returned["schema_version"] = goal_version
        if key_available is not None:
            returned["signing_key_available"] = key_available
        if goal_version == "sylph-tr.signature-goal/3.0":
            returned.update(commit_order="after_verification", anonymity_required=False, unavailable_verifier_fields=[])
        calls = []
        pipeline_inputs = []
        def fake_chat(**kwargs):
            calls.append(kwargs)
            assert set(kwargs["response_schema"]["properties"]).isdisjoint({"messages", "transcripts", "events", "states"})
            return deepcopy(returned)
        def fake_pipeline(**kwargs):
            pipeline_inputs.append(kwargs)
            assert kwargs["operator_composition"]["search"]["lowering_mode"] == "knowledge_witness_direct"
            return {"status": "semantic_fidelity_required", "accepted": False,
                    "semantic_fidelity_passed": False, "executability_proved": True,
                    "security_goal_proved": True}
        with patch.object(runtime, "_call_generation_chat", side_effect=fake_chat), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline", side_effect=fake_pipeline
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        public = runtime.get_generation_workflow(job.workflow_id).public_dict()
        assert len(calls) == 1
        assert public["state"] == expected_state, public.get("error")
        if expected_state == "failed":
            assert pipeline_inputs == []
            return
        assert public["input"]["signature_goal"] == returned
        assert public["options"]["signature_goal_mode"] is True
        assert public["requirement_stage"]["mode"] == "model_generated_signature_goal"
        assert public["state"] == "awaiting_fidelity"
    finally:
        runtime.close()


def test_signature_owner_order_reaches_canonical_generation(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        goal = signature_goal()
        goal["inputs"], goal["agreement_fields"] = [], []
        with patch.object(runtime, "_require_capability"), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow({
                "natural_language": "Applicant authenticates to Authority.",
                "signature_goal": goal, "executable_operator_mode": True, "text_rag_enabled": False,
                "synthesis_constraints": {"challenge_owner_order": ["Applicant", "Authority"]},
            })
        with patch.object(runtime, "_call_generation_chat", side_effect=AssertionError("No model needed")), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            return_value={"status": "semantic_fidelity_required", "accepted": False,
                          "semantic_fidelity_passed": False, "executability_proved": True,
                          "security_goal_proved": True, "proofs": []},
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished.result["operator_composition"]["goal_search"]["accepted_design"]["challenge_owner"] == "Applicant"
        assert finished.public_dict()["semantic_fidelity_passed"] is False
    finally:
        runtime.close()


@pytest.mark.parametrize("change,decision", [
    ({"commit_order": "before_verification"}, "unsatisfiable_in_grammar"),
    ({"freshness_allowed": False}, "unsatisfiable_in_grammar"),
    ({"unavailable_verifier_fields": ["scope"]}, "unsatisfiable_in_grammar"),
    ({"signing_key_available": False}, "unsatisfiable_in_grammar"),
    ({"anonymity_required": True}, "unsupported"),
])
def test_model_negative_goal_retains_rejection_evidence_without_verifier_calls(tmp_path, change, decision):
    from unit.test_signature_goal_negative_contract import explicit_goal
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(runtime, "_codex_app_readiness", return_value={"ready": True}), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow({
                "natural_language": "Controlled negative goal adapter test.", "protocol_id": "NegativeAdapter",
                "provider": "codex_app_cli", "signature_goal_mode": True,
                "executable_operator_mode": True, "text_rag_enabled": False,
            })
        goal = explicit_goal()
        goal.update(protocol_id="NegativeAdapter", **change)
        with patch.object(runtime, "_call_generation_chat", return_value=goal), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            side_effect=AssertionError("negative goal must not reach verifier"),
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        public = runtime.get_generation_workflow(job.workflow_id).public_dict()
        assert public["state"] == "failed"
        assert public["input"]["signature_goal"] == goal
        rejection = public["requirement_stage"]["goal_admission"]
        assert rejection["decision"] == decision
        assert rejection["goal_search"]["goal_sha256"] == canonical_sha256(goal)
        assert public["accepted"] is False
        assert not list((tmp_path / "artifacts" / "semantic-action-workflows").glob("**/model.spthy"))
    finally:
        runtime.close()


def test_signature_field_order_reaches_canonical_generation(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        goal = signature_goal()
        goal["inputs"].append({"value_id": "tag", "kind": "payload", "source": "public", "source_role": None})
        with patch.object(runtime, "_require_capability"), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow({
                "natural_language": "Authenticate with optional tag.", "signature_goal": goal,
                "executable_operator_mode": True, "text_rag_enabled": False,
                "synthesis_constraints": {"signature_field_order": "maximal_first"},
            })
        with patch.object(runtime, "_call_generation_chat", side_effect=AssertionError("No model needed")), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            return_value={"status": "semantic_fidelity_required", "accepted": False,
                          "semantic_fidelity_passed": False, "executability_proved": True,
                          "security_goal_proved": True, "proofs": []},
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished.result["operator_composition"]["goal_search"]["accepted_design"]["additional_signed_fields"] == ["tag"]
    finally:
        runtime.close()


@pytest.mark.parametrize("policy, expected_messages", [("eager_closure", [1, 2]), ("interleaved", [1, 2])])
def test_canonical_retry_can_select_another_history_without_changing_design(tmp_path, policy, expected_messages):
    """Workflow control test with a synthetic verifier response, not an attack experiment."""
    runtime = _runtime(tmp_path)
    try:
        goal = signature_goal()
        goal.update(injective=False, freshness_allowed=False, inputs=[], agreement_fields=[], max_messages=2)
        source = 'Noninjective signature agreement without protocol nonces.'
        contract = search_design_contract(goal, source, constraints={'derivation_policy': policy})
        with patch.object(runtime, "_require_capability"), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow({
                'natural_language': source, 'document_contract': contract,
                "signature_goal": goal, "executable_operator_mode": True, "text_rag_enabled": False,
                "synthesis_constraints": {"derivation_policy": policy},
            })
        plans = []
        def verifier_boundary(**kwargs):
            plans.append(deepcopy(kwargs["requirement_environment"]))
            if len(plans) == 1:
                return _synthetic_bound_counterexample(kwargs, "HostNoninjectiveAgreement")
            return {"status": "semantic_fidelity_required", "accepted": False,
                    "semantic_fidelity_passed": False, "executability_proved": True, "security_goal_proved": True}
        with patch.object(runtime, "_call_generation_chat", side_effect=AssertionError("No model needed")), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline", side_effect=verifier_boundary
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished.state == "awaiting_fidelity", finished.error
        assert [len(row["messages"]) for row in plans] == expected_messages
        assert plans[0]["semantic_relations"] == plans[1]["semantic_relations"]
        assert plans[0]["security_goals"] == plans[1]["security_goals"]
        assert finished.result["operator_composition"]["goal_search"]["knowledge_witness_rank"] == 1
        assert finished.result["operator_composition"]["goal_search"]["knowledge_plan"]["derivation_policy"] == policy
    finally:
        runtime.close()


def test_signature_goal_rejects_a_second_competing_requirement_input(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            with pytest.raises(ValueError, match="mutually exclusive"):
                runtime.start_semantic_action_workflow({
                    "natural_language": "Authenticate.", "signature_goal": signature_goal(),
                    "requirement_environment": current_import_fixture(base_environment(), "Authenticate."), "executable_operator_mode": True,
                })
    finally:
        runtime.close()


def test_signature_goal_retry_preserves_goal_not_a_generated_action_checkpoint(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow({
                "natural_language": "Authenticate Applicant to Authority.",
                "signature_goal": signature_goal(), "executable_operator_mode": True,
                "text_rag_enabled": False,
            })
            runtime._update_workflow_job(job.workflow_id, state="interrupted")
            retried = runtime.retry_generation_workflow(job.workflow_id)
        assert retried.public_dict()["input"]["signature_goal"] == signature_goal()
        assert retried.public_dict()["input"]["semantic_action_checkpoint"] is None
        assert retried.public_dict()["options"]["text_rag_enabled"] is False
    finally:
        runtime.close()


def test_semantic_action_job_is_the_host_elaborated_canonical_contract(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {
                    "natural_language": "Authenticate Alice to Bob using the registered signing key.",
                    "requirement_environment": current_import_fixture(base_environment(), "Authenticate Alice to Bob using the registered signing key."),
                    "provider": "codex_app_cli",
                    "model": "gpt-5.6-sol",
                    "reasoning_effort": "low",
                }
            )
        public = job.public_dict()
        assert public["workflow_kind"] == "semantic_action"
        assert public["options"]["model_output_authority"] == "semantic_actions_only"
        assert public["strict_endpoint"] == (
            "semantic_fidelity_passed AND executability_proved AND security_goal_proved"
        )
        assert public["input"]["requirement_environment"]["protocol_id"] == "SignedChallenge"
    finally:
        runtime.close()


def test_semantic_action_adapter_prompts_for_actions_only_and_fails_closed_on_fidelity(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {
                    "natural_language": "Authenticate Alice to Bob using the registered signing key.",
                    "requirement_environment": current_import_fixture(base_environment(), "Authenticate Alice to Bob using the registered signing key."),
                    "provider": "codex_app_cli",
                }
            )

        captured: dict = {}

        def fake_chat(**kwargs):
            captured.update(kwargs)
            return base_plan()

        def fake_pipeline(**kwargs):
            assert kwargs["semantic_action_plan"] == base_plan()
            return {
                "schema_version": "sylph-tr.semantic-action-pipeline-result/1.0",
                "run_id": job.workflow_id,
                "status": "semantic_fidelity_required",
                "accepted": False,
                "semantic_fidelity_passed": False,
                "executability_proved": True,
                "security_goal_proved": True,
                "typed_action_ir": {"typed_action_ir_sha256": "a" * 64},
                "rule_seal_report": {"passed": True},
                "static_check": {"status": "passed"},
                "proofs": [{"status": "verified"}, {"status": "verified"}],
                "semantic_fidelity": {"passed": False},
                "result_sha256": "b" * 64,
            }

        with patch.object(runtime, "_call_generation_chat", side_effect=fake_chat), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            side_effect=fake_pipeline,
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())

        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished is not None
        public = finished.public_dict()
        assert public["state"] == "awaiting_fidelity"
        assert public["accepted"] is False
        # A provider-shaped success dictionary supplies no host proof receipt.
        assert public["executability_proved"] is False
        assert public["security_goal_proved"] is False
        assert public["semantic_fidelity_passed"] is False
        schema_text = json.dumps(captured["response_schema"], sort_keys=True)
        for forbidden in (
            "requires_knowledge",
            "let_bindings",
            "state_arguments",
            "raw_tamarin",
            "model_spthy",
        ):
            assert forbidden not in schema_text
        prompt = captured["messages"][1]["content"]
        assert 'security_goals' not in json.loads(prompt)['public_requirement_environment']
        assert "hidden_contract" not in prompt
    finally:
        runtime.close()


def test_executable_operator_mode_skips_free_form_action_generation(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {
                    "natural_language": (
                        "Authenticate Alice to Bob using a registered signing key "
                        "and one fresh challenge."
                    ),
                    "protocol_id": "SignedChallenge",
                    "provider": "codex_app_cli",
                    "executable_operator_mode": True,
                }
            )

        model_calls: list[dict] = []

        def fake_chat(**kwargs):
            model_calls.append(kwargs)
            return explicit_operator_requirement_plan()

        def fake_pipeline(**kwargs):
            composition = kwargs["operator_composition"]
            assert composition["supported"] is True
            assert composition["schema_version"] == SIGNATURE_OPERATOR_SEARCH_VERSION
            assert composition["search"]["algorithm"] == "deterministic_best_first"
            assert kwargs["semantic_action_plan"] == composition["semantic_action_plan"]
            assert len(composition["action_origins"]) == sum(
                len(step["operations"])
                for step in composition["semantic_action_plan"]["steps"]
            )
            return {
                "status": "semantic_fidelity_required",
                "accepted": False,
                "semantic_fidelity_passed": False,
                "executability_proved": True,
                "security_goal_proved": True,
            }

        with patch.object(runtime, "_call_generation_chat", side_effect=fake_chat), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            side_effect=fake_pipeline,
        ), patch(
            "sylph_tr.generation.executable_protocol_operator.compose_signed_challenge_vertical_slice",
            side_effect=AssertionError("legacy vertical slice must not run"),
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())

        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished is not None
        assert finished.state == "awaiting_fidelity", (finished.error, finished.result)
        assert len(model_calls) == 1
        assert finished.result["operator_composition"]["supported"] is True
        assert finished.result["rag_isolation"]["retrieved_operator_ids"] == []
        assert finished.result["rag_isolation"]["retrieval_scope"] == "atomic_only"
        assert {"fresh", "sign", "verify_signature"} <= set(
            finished.result["rag_isolation"]["retrieved_atomic_operator_ids"]
        )
        assert finished.result["rag_isolation"][
            "atomic_operator_catalog_sha256"
        ]
    finally:
        runtime.close()


def test_operator_workflow_persists_frozen_topology_semantic_constraints(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {
                    "natural_language": (
                        "The verifier confirms the session only after signature "
                        "verification."
                    ),
                    "protocol_id": "ConfirmedSignature",
                    "provider": "codex_app_cli",
                    "executable_operator_mode": True,
                    "synthesis_constraints": {
                        "require_post_verification_confirmation": True,
                        "confirmation_fields": ["session_id"],
                    },
                }
            )

        assert job.synthesis_constraints == {
            "require_post_verification_confirmation": True,
            "confirmation_fields": ["session_id"],
        }
        assert job.public_dict()["options"]["synthesis_constraints"] == (
            job.synthesis_constraints
        )
    finally:
        runtime.close()


def test_counterexample_search_cannot_bypass_explicit_session_acceptance(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    try:
        source = 'Authenticate Alice to Bob using a registered signing key and one fresh challenge.'
        environment = elaborate_requirement_semantic_plan(explicit_operator_requirement_plan(), source_text=source)['requirement_environment']
        contract = search_design_contract(environment, source, allow_single=True)
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {
                    'natural_language': source, 'document_contract': contract,
                    "protocol_id": "SignedChallenge",
                    "provider": "codex_app_cli",
                    "executable_operator_mode": True,
                }
            )

        pipeline_candidate_ids: list[str] = []
        pipeline_run_ids: list[str] = []

        def fake_pipeline(**kwargs):
            pipeline_run_ids.append(kwargs["run_id"])
            candidate_id = kwargs["operator_composition"]["search"][
                "accepted_candidate_id"
            ]
            pipeline_candidate_ids.append(candidate_id)
            if len(pipeline_candidate_ids) == 1:
                return _synthetic_bound_counterexample(kwargs, "InjectiveAgreement")
            return {
                "status": "semantic_fidelity_required",
                "accepted": False,
                "semantic_fidelity_passed": False,
                "executability_proved": True,
                "security_goal_proved": True,
                "proofs": [{"lemma": "InjectiveAgreement", "status": "verified"}],
            }

        with patch.object(
            runtime,
            "_call_generation_chat",
            return_value=explicit_operator_requirement_plan(),
        ), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            side_effect=fake_pipeline,
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())

        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished is not None
        assert finished.state in {'rejected', 'failed'}, finished.result
        # The former second graph used another state while leaving the source
        # session state unconsumed. A counterexample cannot authorize that
        # change of acceptance condition just to obtain a successful proof.
        assert len(pipeline_candidate_ids) == 1
        assert len(set(pipeline_run_ids)) == 1
        assert all(
            run_id.startswith(f"{job.workflow_id}-evaluation-")
            for run_id in pipeline_run_ids
        )
        assert 'operator_cegis' in finished.result, (finished.error, finished.result)
        history = finished.result["operator_cegis"]
        assert [row["verification_status"] for row in history] == [
            "counterexample",
        ]
        assert not finished.public_dict()['accepted']
        assert history[0]["blocking_constraint"]["kind"] == (
            "exclude_candidate_graph"
        )
        assert history[0]["blocking_constraint"]["claim"] == (
            "conservative_candidate_exclusion_not_root_cause"
        )
        assert finished.public_dict()["operator_cegis"] == history
    finally:
        runtime.close()


def test_public_natural_language_uses_closed_requirement_plan_before_actions(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {
                    "natural_language": "Authenticate Alice to Bob using a registered signing key and fresh challenge.",
                    "protocol_id": "SignedChallenge",
                    "provider": "codex_app_cli",
                }
            )
        assert job.requirement_environment == {}

        action_plan = base_plan()
        action_plan["steps"][1]["operations"][2]["key_ref"] = "AliceAuthenticationSigningPrivateKey"
        action_plan["steps"][1]["operations"][3]["event_id"] = "InjectiveAgreementRunning"
        action_plan["steps"][2]["operations"][3]["key_ref"] = "AliceAuthenticationVerificationKey"
        action_plan["steps"][2]["operations"][4]["event_id"] = "InjectiveAgreementCommit"
        chats = [signed_challenge_requirement_plan(), action_plan]
        captured: list[dict] = []

        def fake_chat(**kwargs):
            captured.append(kwargs)
            return chats.pop(0)

        def fake_pipeline(**kwargs):
            environment = kwargs["requirement_environment"]
            assert environment["provenance"]["source_kind"] == "model_candidate"
            assert kwargs["semantic_action_plan"] == action_plan
            return {
                "status": "semantic_fidelity_required",
                "accepted": False,
                "semantic_fidelity_passed": False,
                "executability_proved": True,
                "security_goal_proved": True,
            }

        with patch.object(runtime, "_call_generation_chat", side_effect=fake_chat), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            side_effect=fake_pipeline,
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())

        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished is not None
        assert finished.state == "awaiting_fidelity", (finished.error, finished.result)
        assert finished.requirement_environment["protocol_id"] == "SignedChallenge"
        assert finished.result["requirement_stage"]["authority"] == (
            "candidate_until_independent_fidelity_signature"
        )
        assert finished.result["requirement_elaboration"]["deterministic"] is True
        assert captured[0]["schema_name"] == "requirement_semantic_plan"
        assert captured[1]["schema_name"] == "semantic_action_plan"
        requirement_prompt = captured[0]["messages"][1]["content"]
        assert "hidden_contract" not in requirement_prompt
        assert "Property AST" in requirement_prompt
        action_prompt = captured[1]["messages"][1]["content"]
        action_payload = json.loads(action_prompt)
        assert 'security_goals' not in action_payload['public_requirement_environment']
        assert 'security_goals' not in action_payload.get('dependency_context', {}).get('environment', {})
    finally:
        runtime.close()


def test_rejected_requirement_plan_gets_one_audited_bounded_repair(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {
                    "natural_language": "Authenticate Alice to Bob using a registered signing key and fresh challenge.",
                    "protocol_id": "SignedChallenge",
                    "provider": "codex_app_cli",
                }
            )

        invalid_requirement = signed_challenge_requirement_plan()
        invalid_requirement["base_values"][0]["source_role"] = "Alice"
        valid_requirement = signed_challenge_requirement_plan()
        action_plan = deepcopy(base_plan())
        action_plan["steps"][1]["operations"][2]["key_ref"] = (
            "AliceAuthenticationSigningPrivateKey"
        )
        action_plan["steps"][1]["operations"][3]["event_id"] = (
            "InjectiveAgreementRunning"
        )
        action_plan["steps"][2]["operations"][3]["key_ref"] = (
            "AliceAuthenticationVerificationKey"
        )
        action_plan["steps"][2]["operations"][4]["event_id"] = (
            "InjectiveAgreementCommit"
        )
        chats = [invalid_requirement, valid_requirement, action_plan]
        captured: list[dict] = []

        def fake_chat(**kwargs):
            captured.append(kwargs)
            return chats.pop(0)

        with patch.object(runtime, "_call_generation_chat", side_effect=fake_chat), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            return_value={
                "status": "semantic_fidelity_required",
                "accepted": False,
                "semantic_fidelity_passed": False,
                "executability_proved": True,
                "security_goal_proved": True,
            },
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())

        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished is not None
        assert finished.state == "awaiting_fidelity", (finished.error, finished.result)
        attempts = finished.result["requirement_semantic_plan_attempts"]
        assert [row["accepted"] for row in attempts] == [False, True]
        assert attempts[0]["diagnostic"]["code"] == "requirement_plan.public_owner"
        assert captured[0]["schema_name"] == "requirement_semantic_plan"
        assert captured[1]["schema_name"] == "requirement_semantic_plan"
        repair_prompt = json.loads(captured[1]["messages"][1]["content"])
        assert repair_prompt["host_diagnostic"]["code"] == "requirement_plan.public_owner"
        assert repair_prompt["previous_candidate"] == invalid_requirement
        assert captured[2]["schema_name"] == "semantic_action_plan"
    finally:
        runtime.close()


def test_public_requirement_retry_preserves_protocol_id_without_validating_empty_environment(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            original = runtime.start_semantic_action_workflow(
                {
                    "natural_language": "Public blind protocol requirement.",
                    "protocol_id": "BlindProtocol",
                    "provider": "codex_app_cli",
                    "benchmark_mode": False,
                }
            )
        runtime._update_workflow_job(original.workflow_id, state="failed")
        with patch.object(
            runtime, "start_semantic_action_workflow", return_value=original
        ) as start:
            runtime.retry_generation_workflow(original.workflow_id)
        submitted = start.call_args.args[0]
        assert submitted["protocol_id"] == "BlindProtocol"
        assert "requirement_environment" not in submitted
        assert start.call_args.kwargs["retry_of"] == original.workflow_id
    finally:
        runtime.close()


def test_retry_does_not_promote_model_requirement_candidate_to_external_truth(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            original = runtime.start_semantic_action_workflow(
                {
                    "natural_language": "Model-derived public requirement.",
                    "protocol_id": "ModelCandidateProtocol",
                    "provider": "codex_app_cli",
                }
            )
        runtime._update_workflow_job(
            original.workflow_id,
            state="rejected",
            requirement_environment=base_environment(),
            result={
                **dict(original.result or {}),
                "requirement_stage": {
                    "mode": "constrained_model_candidate",
                    "protocol_id": "ModelCandidateProtocol",
                    "complete": True,
                },
            },
        )
        with patch.object(
            runtime, "start_semantic_action_workflow", return_value=original
        ) as start:
            runtime.retry_generation_workflow(original.workflow_id)
        submitted = start.call_args.args[0]
        assert submitted["protocol_id"] == "ModelCandidateProtocol"
        assert "requirement_environment" not in submitted
    finally:
        runtime.close()


def test_retry_reuses_a_hash_bound_requirement_candidate_checkpoint(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    source = "Authenticate Alice to Bob using a signed fresh challenge."
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            original = runtime.start_semantic_action_workflow(
                {
                    "natural_language": source,
                    "protocol_id": "SignedChallenge",
                    "provider": "codex_app_cli",
                }
            )
        plan = signed_challenge_requirement_plan()
        runtime._update_workflow_job(
            original.workflow_id,
            state="failed",
            requirement_environment=base_environment(),
            result={
                **dict(original.result or {}),
                "requirement_stage": {
                    "mode": "constrained_model_candidate",
                    "protocol_id": "SignedChallenge",
                    "complete": True,
                },
                "requirement_semantic_plan": plan,
            },
        )
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            retried = runtime.retry_generation_workflow(original.workflow_id)

        assert retried.requirement_environment == {}
        assert retried.requirement_checkpoint is not None
        assert retried.requirement_checkpoint["requirement_semantic_plan"] == plan
        assert retried.requirement_checkpoint["natural_language_sha256"]
        assert retried.result["requirement_stage"]["mode"] == (
            "constrained_model_candidate_checkpoint"
        )
        public = retried.public_dict()
        assert public["input"]["requirement_environment"] == {}
        assert public["input"]["requirement_checkpoint"][
            "requirement_semantic_plan_sha256"
        ]
    finally:
        runtime.close()


def test_checkpoint_resume_skips_requirement_model_call_and_revalidates_hashes(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    source = "Authenticate Alice to Bob using a signed fresh challenge."
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            original = runtime.start_semantic_action_workflow(
                {
                    "natural_language": source,
                    "protocol_id": "SignedChallenge",
                    "provider": "codex_app_cli",
                }
        )
        requirement_plan = signed_challenge_requirement_plan()
        action_plan = deepcopy(base_plan())
        action_plan["steps"][1]["operations"][2]["key_ref"] = (
            "AliceAuthenticationSigningPrivateKey"
        )
        action_plan["steps"][1]["operations"][3]["event_id"] = (
            "InjectiveAgreementRunning"
        )
        action_plan["steps"][2]["operations"][3]["key_ref"] = (
            "AliceAuthenticationVerificationKey"
        )
        action_plan["steps"][2]["operations"][4]["event_id"] = (
            "InjectiveAgreementCommit"
        )
        runtime._update_workflow_job(
            original.workflow_id,
            state="failed",
            requirement_environment=base_environment(),
            result={
                **dict(original.result or {}),
                "requirement_stage": {
                    "mode": "constrained_model_candidate",
                    "protocol_id": "SignedChallenge",
                    "complete": True,
                },
                "requirement_semantic_plan": requirement_plan,
                "semantic_action_plan": action_plan,
            },
        )
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            resumed = runtime.retry_generation_workflow(original.workflow_id)

        schemas: list[str] = []

        def fake_chat(**kwargs):
            schemas.append(kwargs["schema_name"])
            raise AssertionError("a replayable action checkpoint must skip the model")

        with patch.object(runtime, "_call_generation_chat", side_effect=fake_chat), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            return_value={
                "status": "semantic_fidelity_required",
                "accepted": False,
                "semantic_fidelity_passed": False,
                "executability_proved": True,
                "security_goal_proved": True,
            },
        ):
            runtime._execute_semantic_action_workflow(
                resumed.workflow_id, threading.Event()
            )

        finished = runtime.get_generation_workflow(resumed.workflow_id)
        assert finished is not None
        assert finished.state == "awaiting_fidelity", (finished.error, finished.result)
        assert schemas == []
        assert resumed.semantic_action_checkpoint is not None
        assert finished.result["requirement_semantic_plan_attempts"][0][
            "trigger"
        ] == "validated_retry_checkpoint"
        assert finished.result["requirement_stage"]["authority"].startswith(
            "revalidated_candidate_checkpoint"
        )

        tampered = deepcopy(resumed.requirement_checkpoint)
        assert tampered is not None
        tampered["requirement_environment_sha256"] = "0" * 64
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            try:
                runtime.start_semantic_action_workflow(
                    {
                        "natural_language": source,
                        "protocol_id": "SignedChallenge",
                        "provider": "codex_app_cli",
                    },
                    requirement_checkpoint=tampered,
                )
            except ValueError as exc:
                assert "environment hash mismatch" in str(exc)
            else:  # pragma: no cover - fail-closed assertion
                raise AssertionError("tampered Requirement checkpoint was accepted")
    finally:
        runtime.close()


def test_local_restore_migrates_only_hash_bound_legacy_checkpoint_pair() -> None:
    source = "Authenticate Alice to Bob using a signed fresh challenge."
    requirement_plan = signed_challenge_requirement_plan()
    elaboration = elaborate_requirement_semantic_plan(
        requirement_plan, source_text=source
    )
    requirement_checkpoint = _make_requirement_checkpoint(
        requirement_plan, elaboration, source_text=source
    )
    action_checkpoint = _make_semantic_action_checkpoint(
        base_plan(),
        elaboration["requirement_environment"],
        source_text=source,
    )
    legacy_environment_sha256 = "1" * 64
    requirement_checkpoint["requirement_environment_sha256"] = (
        legacy_environment_sha256
    )
    action_checkpoint["requirement_environment_sha256"] = (
        legacy_environment_sha256
    )

    with pytest.raises(ValueError, match="environment hash mismatch"):
        _validated_requirement_checkpoint(
            requirement_checkpoint, source_text=source
        )

    migrated_requirement, migrated_elaboration = (
        _validated_requirement_checkpoint(
            requirement_checkpoint,
            source_text=source,
            allow_environment_migration=True,
        )
    )
    assert migrated_requirement["requirement_environment_sha256"] == (
        migrated_elaboration["requirement_environment_sha256"]
    )

    with pytest.raises(ValueError, match="environment hash mismatch"):
        _validated_semantic_action_checkpoint(
            action_checkpoint,
            source_text=source,
            requirement_environment=migrated_elaboration[
                "requirement_environment"
            ],
        )

    migrated_action = _validated_semantic_action_checkpoint(
        action_checkpoint,
        source_text=source,
        requirement_environment=migrated_elaboration["requirement_environment"],
        accepted_legacy_environment_sha256=legacy_environment_sha256,
    )
    assert migrated_action["semantic_action_plan"] == base_plan()
    assert migrated_action["requirement_environment_sha256"] == (
        migrated_requirement["requirement_environment_sha256"]
    )

    with pytest.raises(ValueError, match="environment hash mismatch"):
        _validated_semantic_action_checkpoint(
            action_checkpoint,
            source_text=source,
            requirement_environment=migrated_elaboration[
                "requirement_environment"
            ],
            accepted_legacy_environment_sha256="2" * 64,
        )


def test_runtime_restore_persists_fail_closed_checkpoint_migration(
    tmp_path: Path,
) -> None:
    source = "Authenticate Alice to Bob using a signed fresh challenge."
    requirement_plan = signed_challenge_requirement_plan()
    elaboration = elaborate_requirement_semantic_plan(
        requirement_plan, source_text=source
    )
    requirement_checkpoint = _make_requirement_checkpoint(
        requirement_plan, elaboration, source_text=source
    )
    action_checkpoint = _make_semantic_action_checkpoint(
        base_plan(), elaboration["requirement_environment"], source_text=source
    )
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {
                    "natural_language": source,
                    "provider": "codex_app_cli",
                },
                requirement_checkpoint=requirement_checkpoint,
                semantic_action_checkpoint=action_checkpoint,
            )
        workflow_path = (
            tmp_path
            / "artifacts"
            / "generation-workflows"
            / job.workflow_id
            / "workflow.json"
        )
        snapshot = json.loads(workflow_path.read_text(encoding="utf-8"))
        legacy_environment_sha256 = "1" * 64
        snapshot["input"]["requirement_checkpoint"][
            "requirement_environment_sha256"
        ] = legacy_environment_sha256
        snapshot["input"]["semantic_action_checkpoint"][
            "requirement_environment_sha256"
        ] = legacy_environment_sha256
        snapshot.update(
            {
                "state": "succeeded",
                "accepted": True,
                "semantic_fidelity_passed": True,
                "executability_proved": True,
                "security_goal_proved": True,
                "result_sha256": "f" * 64,
            }
        )
        workflow_path.write_text(
            json.dumps(snapshot, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
    finally:
        runtime.close()

    restored_runtime = _runtime(tmp_path)
    try:
        restored = restored_runtime.get_generation_workflow(job.workflow_id)
        assert restored is not None
        public = restored.public_dict()
        assert public["state"] == "interrupted"
        assert public["accepted"] is False
        assert public["semantic_fidelity_passed"] is False
        assert public["executability_proved"] is False
        assert public["security_goal_proved"] is False
        assert public["result_sha256"] is None
        assert public["checkpoint_migration"] == {
            **public["checkpoint_migration"],
            "schema_version": "sylph-tr.checkpoint-migration/1.0",
            "from_requirement_environment_sha256": legacy_environment_sha256,
            "to_requirement_environment_sha256": elaboration[
                "requirement_environment_sha256"
            ],
            "prior_state": "succeeded",
            "prior_result_sha256": "f" * 64,
            "prior_proofs_reusable": False,
        }
        assert public["input"]["requirement_environment"] == elaboration[
            "requirement_environment"
        ]
        persisted = json.loads(workflow_path.read_text(encoding="utf-8"))
        # Recovery is a read-only projection, never a historical experiment rewrite.
        assert persisted == snapshot
        assert persisted['state'] == 'succeeded'
    finally:
        restored_runtime.close()


def test_runtime_migrates_legacy_root_semantic_action_job_snapshot(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {
                    "natural_language": "Authenticate Alice to Bob using a signed challenge.",
                    "requirement_environment": current_import_fixture(base_environment(), "Authenticate Alice to Bob using a signed challenge."),
                    "provider": "codex_app_cli",
                }
            )
        canonical = (
            tmp_path
            / "artifacts"
            / "generation-workflows"
            / job.workflow_id
            / "workflow.json"
        )
        snapshot = json.loads(canonical.read_text(encoding="utf-8"))
        legacy_dir = tmp_path / "artifacts" / "legacy-semantic-action-run"
        legacy_dir.mkdir()
        (legacy_dir / "job.json").write_text(
            json.dumps(snapshot, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        canonical.unlink()
        # New host budget evidence remains beside workflow.json. Its presence
        # must neither invalidate the legacy root import nor be deleted here.
    finally:
        runtime.close()

    restored_runtime = _runtime(tmp_path)
    try:
        restored = restored_runtime.get_generation_workflow(job.workflow_id)
        assert restored is not None
        assert restored.workflow_kind == "semantic_action"
        assert restored.state == "interrupted"
        assert restored_runtime._recovery_diagnostics == []
        assert (
            tmp_path
            / "artifacts"
            / "generation-workflows"
            / job.workflow_id
            / "workflow.json"
        ).is_file()
    finally:
        restored_runtime.close()


def test_runtime_invalidates_legacy_action_checkpoint_bound_to_snapshot_environment(
    tmp_path: Path,
) -> None:
    source = "Authenticate Alice to Bob using a signed fresh challenge."
    requirement_plan = signed_challenge_requirement_plan()
    elaboration = elaborate_requirement_semantic_plan(
        requirement_plan, source_text=source
    )
    requirement_checkpoint = _make_requirement_checkpoint(
        requirement_plan, elaboration, source_text=source
    )
    action_checkpoint = _make_semantic_action_checkpoint(
        base_plan(), elaboration["requirement_environment"], source_text=source
    )
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {"natural_language": source, "provider": "codex_app_cli"},
                requirement_checkpoint=requirement_checkpoint,
                semantic_action_checkpoint=action_checkpoint,
            )
        workflow_path = (
            tmp_path
            / "artifacts"
            / "generation-workflows"
            / job.workflow_id
            / "workflow.json"
        )
        snapshot = json.loads(workflow_path.read_text(encoding="utf-8"))
        snapshot_environment = base_environment()
        snapshot["input"]["requirement_environment"] = snapshot_environment
        snapshot["input"]["semantic_action_checkpoint"] = (
            _make_semantic_action_checkpoint(
                base_plan(), snapshot_environment, source_text=source
            )
        )
        workflow_path.write_text(
            json.dumps(snapshot, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
    finally:
        runtime.close()

    restored_runtime = _runtime(tmp_path)
    try:
        restored = restored_runtime.get_generation_workflow(job.workflow_id)
        assert restored is not None
        public = restored.public_dict()
        assert public["state"] == "interrupted"
        assert public["accepted"] is False
        assert public["checkpoint_migration"][
            "from_requirement_environment_sha256"
        ] == canonical_sha256(snapshot_environment)
        assert public["checkpoint_migration"][
            "to_requirement_environment_sha256"
        ] == elaboration["requirement_environment_sha256"]
        assert public["checkpoint_migration"]["prior_proofs_reusable"] is False
        assert restored_runtime._recovery_diagnostics == []
    finally:
        restored_runtime.close()


def test_generic_check_admission_does_not_run_expensive_full_health(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "health", side_effect=AssertionError("must not run")):
            runtime._require_capability("generic_check")
    finally:
        runtime.close()


def test_benchmark_mode_requires_explicit_family_exclusion(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ):
            try:
                runtime.start_semantic_action_workflow(
                    {
                        "natural_language": "Blind benchmark case.",
                        "requirement_environment": current_import_fixture(base_environment(), "Blind benchmark case."),
                        "provider": "codex_app_cli",
                        "benchmark_mode": True,
                    }
                )
            except ValueError as exc:
                assert 'host_task_id' in str(exc)
            else:  # pragma: no cover - fail-closed assertion
                raise AssertionError("benchmark isolation must be explicit")
    finally:
        runtime.close()


def test_unregistered_signed_fidelity_cannot_authorize_or_rerun_proofs(tmp_path: Path) -> None:
    # The historical API used any dict-shaped review to rerun a prover. Current
    # registered/receipt-bound review coverage lives in semantic_chain_runtime.
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, '_require_capability'), patch.object(runtime, '_codex_app_readiness', return_value={'ready': True}), patch.object(runtime._task_executor, 'submit'):
            job = runtime.start_semantic_action_workflow({'natural_language': 'Authenticate Alice to Bob.', 'requirement_environment': current_import_fixture(base_environment(), 'Authenticate Alice to Bob.'), 'provider': 'codex_app_cli'})
        runtime._semantic_fidelity_trust = {'independent': 'public-key-pem'}
        prior = {'status': 'semantic_fidelity_required', 'accepted': False, 'executability_proved': True, 'security_goal_proved': True, 'semantic_fidelity_passed': False, 'semantic_action_plan': base_plan()}
        runtime._update_workflow_job(job.workflow_id, state='awaiting_fidelity', result=prior)
        before = deepcopy(job.result)
        with patch('sylph_tr.benchmark.server.run_semantic_action_pipeline', side_effect=AssertionError('unregistered review must never invoke proofs')):
            with pytest.raises(ValueError, match='legacy/unregistered'):
                runtime.submit_semantic_action_fidelity(job.workflow_id, {'signed': 'evidence'})
        assert job.result == before and job.state == 'awaiting_fidelity'
        assert not job.public_dict()['accepted']
        assert not job.public_dict()['semantic_fidelity_passed']
        assert runtime._contract_store.load(job.workflow_id) is None
        assert not (runtime.artifacts_root / 'strict-fidelity-reviews').exists()
    finally:
        runtime.close()


def test_semantic_failure_can_only_replace_the_diagnosed_step(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {
                    "natural_language": "Authenticate Alice to Bob.",
                    "requirement_environment": current_import_fixture(base_environment(), "Authenticate Alice to Bob."),
                    "provider": "codex_app_cli",
                }
            )
        broken = base_plan()
        broken["steps"][1]["operations"].pop(1)
        local_patch = {
            "schema_version": SEMANTIC_ACTION_PLAN_PATCH_VERSION,
            "protocol_id": "SignedChallenge",
            "step_id": "AliceResponse",
            "operations": base_plan()["steps"][1]["operations"],
        }
        chats = [broken, local_patch]
        schemas: list[dict] = []

        def fake_chat(**kwargs):
            schemas.append(kwargs["response_schema"])
            return chats.pop(0)

        pipeline_calls: list[dict] = []

        def fake_pipeline(**kwargs):
            pipeline_calls.append(dict(kwargs["semantic_action_plan"]))
            if len(pipeline_calls) == 1:
                return {
                    "status": "semantic_action_rejected",
                    "accepted": False,
                    "semantic_fidelity_passed": False,
                    "executability_proved": False,
                    "security_goal_proved": False,
                    "diagnostic": {
                        "code": "scope.unbound_value",
                        "path": "steps[1].operations[1]",
                        "message": "auth_transcript is not derivable",
                    },
                }
            return {
                "status": "semantic_fidelity_required",
                "accepted": False,
                "semantic_fidelity_passed": False,
                "executability_proved": True,
                "security_goal_proved": True,
            }

        with patch.object(runtime, "_call_generation_chat", side_effect=fake_chat), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            side_effect=fake_pipeline,
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())

        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished is not None
        public = finished.public_dict()
        assert public["state"] == "awaiting_fidelity"
        assert len(pipeline_calls) == 2
        assert pipeline_calls[1] == base_plan()
        assert set(schemas[1]["properties"]) == {
            "schema_version", "protocol_id", "step_id", "operations"
        }
        attempts = finished.result["semantic_action_repairs"]
        local_attempts = [
            row for row in attempts if "proposed_patch" in row
        ]
        assert len(local_attempts) == 1
        assert local_attempts[0]["failed_step_id"] == "AliceResponse"
        assert local_attempts[0]["immutable_steps_preserved"] is True
    finally:
        runtime.close()


def test_identical_local_patch_is_rejected_without_repeating_tamarin(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {
                    "natural_language": "Authenticate Alice to Bob.",
                    "requirement_environment": current_import_fixture(base_environment(), "Authenticate Alice to Bob."),
                    "provider": "codex_app_cli",
                }
            )
        broken = base_plan()
        broken['steps'][1]['operations'].pop(1)
        no_op_patch = {
            "schema_version": SEMANTIC_ACTION_PLAN_PATCH_VERSION,
            "protocol_id": "SignedChallenge",
            "step_id": "AliceResponse",
            "operations": broken['steps'][1]['operations'],
        }
        chats = [broken, no_op_patch, no_op_patch]
        pipeline_calls = 0

        def fake_chat(**_kwargs):
            return chats.pop(0)

        def fake_pipeline(**kwargs):
            nonlocal pipeline_calls
            pipeline_calls += 1
            return fixture_semantic_result(kwargs)

        with patch.object(runtime, "_call_generation_chat", side_effect=fake_chat), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            side_effect=fake_pipeline,
        ):
            runtime._execute_semantic_action_workflow(
                job.workflow_id, threading.Event()
            )

        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished is not None
        assert finished.state == "rejected"
        assert pipeline_calls == 1
        attempts = finished.result["semantic_action_repairs"]
        assert all(row['accepted'] is False for row in attempts)
        stalled = [row for row in attempts if row.get('status') in {'stalled_identical_candidate', 'stalled_identical_local_failure'}]
        assert len(stalled) == 2
        assert {row['status'] for row in stalled} == {'stalled_identical_candidate', 'stalled_identical_local_failure'}
        assert all('counterfactual_reverification' not in row for row in stalled)
        assert all(row.get('authority') == 'host_deterministic_repair_rejected' for row in attempts if row not in stalled)
    finally:
        runtime.close()


def test_local_repair_commits_progress_and_uses_next_host_diagnostic(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {
                    "natural_language": "Authenticate Alice to Bob.",
                    "requirement_environment": current_import_fixture(base_environment(), "Authenticate Alice to Bob."),
                    "provider": "codex_app_cli",
                }
            )
        alice_patch = {
            "schema_version": SEMANTIC_ACTION_PLAN_PATCH_VERSION,
            "protocol_id": "SignedChallenge",
            "step_id": "AliceResponse",
            "operations": [
                base_plan()["steps"][1]["operations"][0],
                {
                    "kind": "compare_bound_field",
                    "left_ref": "challenge",
                    "right_ref": "challenge",
                },
                *base_plan()["steps"][1]["operations"][1:],
            ],
        }
        bob_patch = {
            "schema_version": SEMANTIC_ACTION_PLAN_PATCH_VERSION,
            "protocol_id": "SignedChallenge",
            "step_id": "BobAccept",
            "operations": [
                *base_plan()["steps"][2]["operations"][:2],
                {
                    "kind": "compare_bound_field",
                    "left_ref": "challenge",
                    "right_ref": "challenge",
                },
                *base_plan()["steps"][2]["operations"][2:],
            ],
        }
        # Two real, independently reproducible missing producers. Arbitrary
        # scope.first/scope.second labels no longer grant repair authority.
        broken = base_plan()
        broken['steps'][1]['operations'].pop(1)
        broken['steps'][2]['operations'].pop(2)
        alice_patch['operations'] = base_plan()['steps'][1]['operations']
        bob_patch['operations'] = base_plan()['steps'][2]['operations']
        chats = [broken, alice_patch, bob_patch]

        def fake_chat(**_kwargs):
            return chats.pop(0)

        calls = 0

        def fake_pipeline(**kwargs):
            nonlocal calls
            calls += 1
            return fixture_semantic_result(kwargs)

        with patch.object(runtime, "_call_generation_chat", side_effect=fake_chat), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            side_effect=fake_pipeline,
        ):
            runtime._execute_semantic_action_workflow(
                job.workflow_id, threading.Event()
            )

        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished is not None
        assert finished.state == "awaiting_fidelity", (finished.error, finished.result)
        assert calls == 3
        audit = finished.result['semantic_action_repairs']
        assert all(row['accepted'] is False for row in audit if row.get('authority') == 'host_deterministic_repair_rejected')
        attempts = [row for row in audit if 'proposed_patch' in row]
        assert [row["failed_step_id"] for row in attempts] == [
            "AliceResponse",
            "BobAccept",
        ]
        assert all(row["candidate_committed"] is True and row['accepted'] is False for row in attempts)
        assert all(row['repair_levels']['delta_compliant'] is True for row in attempts)
        assert all(row['repair_levels']['task_accepted'] is False for row in attempts)
        assert [
            row["counterfactual_reverification"][
                "original_stage_failure_eliminated"
            ]
            for row in attempts
        ] == [True, True]
    finally:
        runtime.close()


def test_model_patch_reenters_deterministic_repair_fixed_point(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    try:
        environment = base_environment()
        environment["semantic_relations"] = {
            "transcripts": {
                "auth_transcript": ["alice_id", "bob_id", "challenge"],
            },
            "hash_bindings": {},
            "authentications": {
                "verified_auth": {
                    "kind": "signature",
                    "producer_role": "Alice",
                    "verifier_role": "Bob",
                    "message_ref": "auth_transcript",
                    "evidence_ref": "alice_signature",
                }
            },
            "dh_exchanges": {},
        }
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {
                    "natural_language": "Authenticate Alice to Bob.",
                    "requirement_environment": current_import_fixture(environment, "Authenticate Alice to Bob."),
                    "provider": "codex_app_cli",
                }
            )
        broken = base_plan()
        broken["steps"][2]["operations"][2]["components"] = [
            "alice_id",
            "bob_id",
        ]
        alice_patch = {
            "schema_version": SEMANTIC_ACTION_PLAN_PATCH_VERSION,
            "protocol_id": "SignedChallenge",
            "step_id": "AliceResponse",
            "operations": [
                base_plan()["steps"][1]["operations"][0],
                {
                    "kind": "compare_bound_field",
                    "left_ref": "challenge",
                    "right_ref": "challenge",
                },
                *base_plan()["steps"][1]["operations"][1:],
            ],
        }
        broken['steps'][1]['operations'].pop(1)
        alice_patch['operations'] = base_plan()['steps'][1]['operations']
        chats = [broken, alice_patch]

        def fake_chat(**_kwargs):
            return chats.pop(0)

        calls = 0

        def fake_pipeline(**kwargs):
            nonlocal calls
            calls += 1
            return fixture_semantic_result(kwargs)

        with patch.object(runtime, "_call_generation_chat", side_effect=fake_chat), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            side_effect=fake_pipeline,
        ):
            runtime._execute_semantic_action_workflow(
                job.workflow_id, threading.Event()
            )

        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished is not None
        assert finished.state == "awaiting_fidelity", (finished.error, finished.result)
        assert calls == 3
        assert chats == []
        audit = finished.result['semantic_action_repairs']
        assert all(row['accepted'] is False for row in audit if row.get('authority') == 'host_deterministic_repair_rejected')
        attempts = [row for row in audit if row.get('authority') != 'host_deterministic_repair_rejected']
        assert len(attempts) == 2
        assert attempts[0]["failed_step_id"] == "AliceResponse"
        assert attempts[0]['candidate_committed'] is True and attempts[0]['accepted'] is False
        assert attempts[0]['repair_levels']['delta_compliant'] is True
        assert attempts[1]["failed_step_id"] == "BobAccept"
        assert attempts[1]["operation"] == (
            "enforce_requirement_transcript_components"
        )
        assert attempts[1]["authority"].startswith(
            "host_deterministic_requirement_elaboration"
        )
    finally:
        runtime.close()


def test_counterexample_related_range_cannot_authorize_an_arbitrary_local_patch(tmp_path: Path) -> None:
    # A related trace range is not authority to redesign a protocol. Real local
    # missing-producer corrections are exercised above with host diagnostics.
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, '_require_capability'), patch.object(runtime, '_codex_app_readiness', return_value={'ready': True}), patch.object(runtime._task_executor, 'submit'):
            job = runtime.start_semantic_action_workflow({'natural_language': 'Authenticate Alice to Bob.', 'requirement_environment': current_import_fixture(base_environment(), 'Authenticate Alice to Bob.'), 'provider': 'codex_app_cli'})
        original_environment = deepcopy(job.requirement_environment)
        chats, calls = [], []
        def model(**kwargs):
            chats.append(kwargs)
            assert len(chats) == 1, 'attack slice must not grant another model request'
            return base_plan()
        def verifier(**kwargs):
            calls.append(kwargs)
            return {'status': 'proof_rejected', 'accepted': False, 'semantic_fidelity_passed': False, 'executability_proved': False, 'security_goal_proved': False, 'proofs': [{'lemma': 'InjectiveAgreement', 'trace_quantifier': 'all-traces', 'status': 'falsified', 'authority': 'offline_control_fixture_not_proof'}], 'repair_scope': {'claim': 'conservative_related_range_not_root_cause', 'candidate_step_ids': ['AliceResponse', 'BobAccept'], 'selected_step_id': 'AliceResponse', 'failed_lemmas': ['InjectiveAgreement'], 'repair_allowed': True, 'scope_sha256': 'a' * 64}}
        with patch.object(runtime, '_call_generation_chat', side_effect=model), patch('sylph_tr.benchmark.server.run_semantic_action_pipeline', side_effect=verifier):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished.state == 'rejected'
        assert len(calls) == len(chats) == 1
        assert finished.requirement_environment == original_environment
        assert finished.result['semantic_action_plan'] == base_plan()
        attempts = finished.result['semantic_action_repairs']
        assert attempts and all(row['accepted'] is False for row in attempts)
        assert attempts[0]['status'] == 'unsupported_repair_diagnostic'
        assert attempts[0]['repair_authority']['repair_allowed'] is False
        assert not finished.public_dict()['accepted']
    finally:
        runtime.close()


def test_missing_continuation_state_triggers_one_bounded_requirement_repair(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, '_require_capability'), patch.object(runtime, '_codex_app_readiness', return_value={'ready': True}), patch.object(runtime._task_executor, 'submit'):
            job = runtime.start_semantic_action_workflow({'natural_language': 'Alice authenticates to Bob across multiple transitions.', 'protocol_id': 'SignedChallenge', 'provider': 'codex_app_cli'})
        initial_requirement, initial_actions, repaired_requirement, repaired_actions = continuation_fixture()
        chats = [initial_requirement, initial_actions, repaired_requirement, repaired_actions]
        schemas, pipelines = [], []
        def fake_chat(**kwargs):
            schemas.append(kwargs['schema_name'])
            return chats.pop(0)
        def fake_pipeline(**kwargs):
            result = fixture_semantic_result(kwargs)
            pipelines.append(result)
            return result
        with patch.object(runtime, '_call_generation_chat', side_effect=fake_chat), patch('sylph_tr.benchmark.server.run_semantic_action_pipeline', side_effect=fake_pipeline):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished.state == 'awaiting_fidelity', finished.result
        assert schemas == ['requirement_semantic_plan', 'semantic_action_plan', 'requirement_semantic_plan', 'semantic_action_plan']
        assert len(pipelines) == 2 and chats == []
        assert pipelines[0]['diagnostic']['code'] == 'lifecycle.missing_continuation_state'
        evidence = json.loads(pipelines[0]['diagnostic']['message'])
        assert evidence['requirements'][0]['producer_steps'] == {'auth_transcript': 'AlicePrepare', 'challenge': 'AlicePrepare'}
        feedback = finished.result['cross_layer_feedback']
        assert len(feedback) == 1 and feedback[0]['candidate_committed'] is True
        assert feedback[0]['accepted'] is False and feedback[0]['repair_levels']['delta_compliant'] is True
        assert feedback[0]['authority'].startswith('bounded_cross_layer_repair')
        assert any(row['id'] == 'AliceContinuation' for row in finished.requirement_environment['states'])
        attempts = finished.result['requirement_semantic_plan_attempts']
        assert attempts[-1]['trigger'] == 'action_scope_feedback' and attempts[-1]['accepted'] is True
        assert finished.requirement_checkpoint['requirement_semantic_plan'] == repaired_requirement
        assert finished.semantic_action_checkpoint['semantic_action_plan'] == repaired_actions
        assert not finished.public_dict()['accepted']
    finally:
        runtime.close()


def test_distinct_cross_layer_failures_can_trigger_multiple_requirement_repairs(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, '_require_capability'), patch.object(runtime, '_codex_app_readiness', return_value={'ready': True}), patch.object(runtime._task_executor, 'submit'):
            job = runtime.start_semantic_action_workflow({'natural_language': 'Alice authenticates to Bob with explicit internal continuation state for both roles.', 'protocol_id': 'SignedChallenge', 'provider': 'codex_app_cli'})
        requirement, actions, first_requirement, first_actions = continuation_fixture()
        for candidate in (actions, first_actions):
            bob = candidate['steps'][-1]
            tail = deepcopy(bob['operations'][3:])
            bob.update(step_id='BobPrepare', operations=bob['operations'][:3])
            candidate['steps'].append({'step_id': 'BobFinish', 'role': 'Bob', 'operations': tail})
        final_requirement, final_actions = deepcopy(first_requirement), deepcopy(first_actions)
        final_requirement['states'].append({'state_id': 'BobContinuation', 'owner': 'Bob', 'access_roles': ['Bob'], 'lifecycle': 'linear', 'initial': False, 'fields': ['alice_signature', 'auth_transcript', 'challenge']})
        final_actions['steps'][-2]['operations'].append({'kind': 'create_state', 'state_id': 'BobContinuation'})
        final_actions['steps'][-1]['operations'].insert(0, {'kind': 'consume_state', 'state_id': 'BobContinuation'})
        from current_requirements import source_atomic_groups
        for req,act in ((requirement,actions),(first_requirement,first_actions),(final_requirement,final_actions)):
            req['atomic_groups']=source_atomic_groups(act)
        chats = [requirement, actions, first_requirement, first_actions, final_requirement, final_actions]
        schemas, evaluations = [], []
        def fake_chat(**kwargs):
            schemas.append(kwargs['schema_name'])
            return chats.pop(0)
        def fake_pipeline(**kwargs):
            result = fixture_semantic_result(kwargs)
            evaluations.append(result)
            return result
        with patch.object(runtime, '_call_generation_chat', side_effect=fake_chat), patch('sylph_tr.benchmark.server.run_semantic_action_pipeline', side_effect=fake_pipeline):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished.state == 'awaiting_fidelity', finished.result
        assert len(evaluations) == 3 and chats == []
        assert schemas == ['requirement_semantic_plan', 'semantic_action_plan'] * 3
        feedback = finished.result['cross_layer_feedback']
        assert len(feedback) == 2 and all(row['candidate_committed'] for row in feedback)
        assert all(row['accepted'] is False and row['repair_levels']['delta_compliant'] is True for row in feedback)
        assert all(row['authority'].startswith('bounded_cross_layer_repair') for row in feedback)
        assert finished.requirement_checkpoint['requirement_semantic_plan'] == final_requirement
        assert finished.semantic_action_checkpoint['semantic_action_plan'] == final_actions
        assert final_requirement['messages'] == requirement['messages']
        assert final_requirement['security_intents'] == requirement['security_intents']
        assert {row['id'] for row in finished.requirement_environment['states']} == {'PendingChallenge', 'AliceContinuation', 'BobContinuation'}
        assert not finished.public_dict()['accepted']
    finally:
        runtime.close()


def test_requirement_cycle_does_not_authorize_new_message_or_state_semantics(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, '_require_capability'), patch.object(runtime, '_codex_app_readiness', return_value={'ready': True}), patch.object(runtime._task_executor, 'submit'):
            job = runtime.start_semantic_action_workflow({'natural_language': 'Alice and Bob authenticate with an acyclic event schedule.', 'protocol_id': 'SignedChallenge', 'provider': 'codex_app_cli'})
        requirement = signed_challenge_requirement_plan()
        chats = [requirement, base_plan()]
        schemas, calls = [], []
        def model(**kwargs):
            schemas.append(kwargs['schema_name'])
            if chats:
                return chats.pop(0)
            # A bounded action-only reordering attempt is allowed. It cannot
            # request or replace the frozen requirement semantics.
            assert kwargs['schema_name'] != 'requirement_semantic_plan'
            return base_plan()
        def verifier(**kwargs):
            calls.append(kwargs)
            return {'status': 'semantic_action_rejected', 'accepted': False, 'diagnostic': {'code': 'plan.cyclic_step_dependencies', 'path': 'steps', 'message': json.dumps({'blocked_step_ids': ['AliceResponse', 'BobAccept'], 'edges': [{'source': 'BobAccept', 'target': 'AliceResponse', 'reason': 'running_before_commit'}]})}}
        with patch.object(runtime, '_call_generation_chat', side_effect=model), patch('sylph_tr.benchmark.server.run_semantic_action_pipeline', side_effect=verifier):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished.state == 'rejected'
        assert len(calls) == 1
        assert schemas[:2] == ['requirement_semantic_plan', 'semantic_action_plan']
        assert len(schemas) <= 4 and 'requirement_semantic_plan' not in schemas[2:]
        feedback = finished.result['cross_layer_feedback']
        assert len(feedback) == 1 and feedback[0]['accepted'] is False
        assert feedback[0]['status'] == 'needs_authorized_revision'
        assert feedback[0]['repair_authority']['repair_allowed'] is False
        assert finished.result['requirement_semantic_plan'] == requirement
        assert not finished.public_dict()['accepted']
    finally:
        runtime.close()


def test_cross_layer_regeneration_preserves_prior_deterministic_repair_audit(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, '_require_capability'), patch.object(runtime, '_codex_app_readiness', return_value={'ready': True}), patch.object(runtime._task_executor, 'submit'):
            job = runtime.start_semantic_action_workflow({'natural_language': 'Authenticate Alice to Bob with explicit continuation state.', 'protocol_id': 'SignedChallenge', 'provider': 'codex_app_cli'})
        requirement, actions, repaired_requirement, repaired_actions = continuation_fixture()
        actions['steps'][0]['operations'].append({'kind': 'terminate'})
        chats = [requirement, actions, repaired_requirement, repaired_actions]
        calls = 0
        def fake_chat(**kwargs):
            return chats.pop(0)
        def fake_pipeline(**kwargs):
            nonlocal calls
            calls += 1
            if calls == 1:
                assert kwargs['semantic_action_plan']['steps'][0]['operations'][-1] == {'kind': 'terminate'}
                return {'status': 'semantic_action_rejected', 'accepted': False, 'diagnostic': {'code': 'lifecycle.terminal_state_output', 'path': 'steps[0].operations[3]', 'message': 'PendingChallenge'}}
            return fixture_semantic_result(kwargs)
        with patch.object(runtime, '_call_generation_chat', side_effect=fake_chat), patch('sylph_tr.benchmark.server.run_semantic_action_pipeline', side_effect=fake_pipeline):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished.state == 'awaiting_fidelity', finished.result
        assert calls == 3 and chats == []
        assert len(finished.result['cross_layer_feedback']) == 1
        assert finished.result['cross_layer_feedback'][0]['candidate_committed'] is True
        assert finished.result['cross_layer_feedback'][0]['accepted'] is False
        repairs = finished.result['semantic_action_repairs']
        committed = [row for row in repairs if row['candidate_committed']]
        blocked = [row for row in repairs if not row['candidate_committed']]
        assert len(committed) == len(blocked) == 1
        assert committed[0]['accepted'] is False and blocked[0]['accepted'] is False
        assert blocked[0]['status'] == 'unsupported_or_ambiguous_deterministic_target'
        assert repairs[0]['diagnostic']['code'] == 'lifecycle.terminal_state_output'
        assert repairs[0]['operation'] == 'remove_contradictory_terminate_after_create_state'
        assert finished.public_dict()['repair_statistics']['candidate_committed'] == 2
        assert finished.public_dict()['repair_statistics']['task_accepted'] == 0
        assert not finished.public_dict()['accepted']
    finally:
        runtime.close()


def test_global_dependency_cycle_gets_bounded_complete_plan_repair(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {
                    "natural_language": "Authenticate without a cyclic event schedule.",
                    "requirement_environment": current_import_fixture(base_environment(), "Authenticate without a cyclic event schedule."),
                    "provider": "codex_app_cli",
                }
            )
        cyclic = deepcopy(base_plan())
        repaired = deepcopy(base_plan())
        repaired["steps"] = [
            repaired["steps"][0],
            repaired["steps"][2],
            repaired["steps"][1],
        ]
        chats = [cyclic, repaired]
        schemas: list[str] = []

        def fake_chat(**kwargs):
            schemas.append(kwargs["schema_name"])
            return chats.pop(0)

        pipeline_calls: list[dict] = []

        def fake_pipeline(**kwargs):
            pipeline_calls.append(dict(kwargs["semantic_action_plan"]))
            if len(pipeline_calls) == 1:
                return {
                    "status": "semantic_action_rejected",
                    "accepted": False,
                    "semantic_fidelity_passed": False,
                    "executability_proved": False,
                    "security_goal_proved": False,
                    "diagnostic": {
                        "code": "plan.cyclic_step_dependencies",
                        "path": "steps",
                        "message": json.dumps({"blocked_step_ids": ["AliceResponse", "BobAccept"], "edges": []}),
                    },
                }
            return {
                "status": "semantic_fidelity_required",
                "accepted": False,
                "semantic_fidelity_passed": False,
                "executability_proved": True,
                "security_goal_proved": True,
                "proofs": [],
            }

        with patch.object(runtime, "_call_generation_chat", side_effect=fake_chat), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            side_effect=fake_pipeline,
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())

        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished is not None
        assert finished.state == "awaiting_fidelity", (finished.error, finished.result)
        assert pipeline_calls == [cyclic, repaired]
        assert schemas == ["semantic_action_plan", "semantic_action_plan"]
        attempts = finished.result["semantic_action_global_repairs"]
        assert len(attempts) == 1
        assert attempts[0]["post_repair_status"] == "semantic_fidelity_required"
        assert attempts[0]["authority"].startswith("model_global_semantic_repair")
    finally:
        runtime.close()


def test_terminal_state_outputs_are_repaired_deterministically_across_steps(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {
                    "natural_language": "Carry explicit continuation state.",
                    "requirement_environment": current_import_fixture(base_environment(), "Carry explicit continuation state."),
                    "provider": "codex_app_cli",
                }
            )
        broken = deepcopy(base_plan())
        broken["steps"][0]["operations"] = [
            {"kind": "create_state", "state_id": "FirstContinuation"},
            {"kind": "terminate"},
        ]
        broken["steps"][1]["operations"] = [
            {"kind": "create_state", "state_id": "SecondContinuation"},
            {"kind": "terminate"},
        ]
        chat_calls = 0

        def fake_chat(**_kwargs):
            nonlocal chat_calls
            chat_calls += 1
            return broken

        pipeline_calls: list[dict] = []

        def fake_pipeline(**kwargs):
            candidate = deepcopy(dict(kwargs["semantic_action_plan"]))
            pipeline_calls.append(candidate)
            if len(pipeline_calls) == 1:
                path = "steps[0].operations[1]"
            elif len(pipeline_calls) == 2:
                path = "steps[1].operations[1]"
            else:
                return {
                    "status": "semantic_fidelity_required",
                    "accepted": False,
                    "semantic_fidelity_passed": False,
                    "executability_proved": True,
                    "security_goal_proved": True,
                    "proofs": [],
                }
            return {
                "status": "semantic_action_rejected",
                "accepted": False,
                "semantic_fidelity_passed": False,
                "executability_proved": False,
                "security_goal_proved": False,
                "diagnostic": {
                    "code": "lifecycle.terminal_state_output",
                    "path": path,
                    "message": "continuation state",
                },
            }

        with patch.object(runtime, "_call_generation_chat", side_effect=fake_chat), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            side_effect=fake_pipeline,
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())

        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished is not None
        assert finished.state == "awaiting_fidelity", (finished.error, finished.result)
        assert chat_calls == 1
        assert len(pipeline_calls) == 3
        assert pipeline_calls[1]["steps"][0]["operations"] == [
            {"kind": "create_state", "state_id": "FirstContinuation"}
        ]
        assert pipeline_calls[2]["steps"][1]["operations"] == [
            {"kind": "create_state", "state_id": "SecondContinuation"}
        ]
        attempts = finished.result["semantic_action_repairs"]
        assert len(attempts) == 2
        assert all(row["authority"].startswith("host_deterministic") for row in attempts)
        assert all(row["immutable_steps_preserved"] is True for row in attempts)
    finally:
        runtime.close()


def test_same_transition_linear_state_is_split_without_model_patch(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {
                    "natural_language": "Consume a linear state only in a later transition.",
                    "requirement_environment": current_import_fixture(base_environment(), "Consume a linear state only in a later transition."),
                    "provider": "codex_app_cli",
                }
            )
        broken = deepcopy(base_plan())
        broken["steps"][2]["operations"].insert(
            0, {"kind": "create_state", "state_id": "PendingChallenge"}
        )
        chat_calls = 0

        def fake_chat(**_kwargs):
            nonlocal chat_calls
            chat_calls += 1
            return broken

        pipeline_calls: list[dict] = []

        def fake_pipeline(**kwargs):
            candidate = deepcopy(dict(kwargs["semantic_action_plan"]))
            pipeline_calls.append(candidate)
            if len(pipeline_calls) == 1:
                return {
                    "status": "semantic_action_rejected",
                    "accepted": False,
                    "semantic_fidelity_passed": False,
                    "executability_proved": False,
                    "security_goal_proved": False,
                    "diagnostic": {
                        "code": "lifecycle.same_transition_linear_state",
                        "path": "steps[2].operations[1]",
                        "message": (
                            "PendingChallenge cannot be created and consumed "
                            "in the same transition"
                        ),
                    },
                }
            return {
                "status": "semantic_fidelity_required",
                "accepted": False,
                "semantic_fidelity_passed": False,
                "executability_proved": True,
                "security_goal_proved": True,
                "proofs": [],
            }

        with patch.object(runtime, "_call_generation_chat", side_effect=fake_chat), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            side_effect=fake_pipeline,
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())

        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished is not None
        assert finished.state == "awaiting_fidelity", (finished.error, finished.result)
        assert chat_calls == 1
        assert len(pipeline_calls) == 2
        assert [row["step_id"] for row in pipeline_calls[1]["steps"]][-2:] == [
            "BobAccept_produce_PendingChallenge",
            "BobAccept",
        ]
        attempts = finished.result["semantic_action_repairs"]
        assert len(attempts) == 1
        assert attempts[0]["operation"] == (
            "split_linear_state_producer_and_consumer_transitions"
        )
        assert attempts[0]["immutable_steps_preserved"] is True
    finally:
        runtime.close()


def test_secret_events_are_relocated_after_confirmation_without_model_patch(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    try:
        environment, plan = session_secret_fixture()
        # Newly authored explicit provisioning; the old structural fixture's
        # unclassified SessionKey must never become implicit fresh setup.
        source='Both roles observe session secrecy only after explicit key confirmation. Both roles explicitly hold repeatably provisioned session keys. Alice reads her persistent cache with repeatable global initialization; Bob restores the key from his pending challenge state.'
        value=next(v for v in environment['values'] if v['id']=='session_key')
        value.update(creator='Alice',source='initial',initialization=dict(policy='repeatable',instance_scope='transition',holders=['Alice','Bob']))
        for role in environment['roles']: role['initial_values'].append('session_key')
        for state in environment['states'][1:]: state.update(initialization='repeatable',initialization_scope='global',session_ref=None)
        environment['states']=[s for s in environment['states'] if s['id']!='BobSession']
        next(s for s in environment['states'] if s['id']=='PendingChallenge')['fields'].append('session_key')
        bob_accept=next(s for s in plan['steps'] if s['step_id']=='BobAccept')
        bob_accept['operations']=[o for o in bob_accept['operations'] if o['kind']!='read_persistent_state']
        # The state resource is restored before observing its key. Bob keeps
        # exactly one state premise, as required by the supported projection.
        bob_accept['operations'][0],bob_accept['operations'][1]=bob_accept['operations'][1],bob_accept['operations'][0]
        environment['security_goals']=environment['security_goals'][:1]
        environment['events']=[e for e in environment['events'] if e['id']!='SessionSecret']
        contexts=[]
        for role in ('Alice','Bob'):
            gid=role+'SessionSecrecy'; eid=gid+'Secret'
            environment['events'].append(dict(id=eid,kind='secret',arguments=['session_key'],guard_verified=[],emitter_roles=[role]))
            environment['security_goals'].append(dict(id=gid,kind='secrecy',running_event=None,commit_event=None,secret_ref='session_key',secret_event=eid))
            contexts.append(dict(goal_id=gid,observer_role=role,scope='global',session_ref=None,
                trigger_kind='read_persistent_state' if role=='Alice' else 'consume_state',
                trigger_ref='AliceSession' if role=='Alice' else 'PendingChallenge',data_refs=['session_key'],compromise_exceptions=[]))
            for step in plan['steps']:
                if step['role']==role:
                    for op in step['operations']:
                        if op['kind']=='emit_secret': op['event_id']=eid
        from current_requirements import source_atomic_groups
        environment=current_import_fixture(environment,source)
        environment['source_semantics'].update(secrecy_contexts=contexts,atomic_groups=source_atomic_groups(plan))
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {
                    "natural_language": source,
                    "requirement_environment": environment,
                    "provider": "codex_app_cli",
                }
            )
        chat_calls = 0

        def fake_chat(**_kwargs):
            nonlocal chat_calls
            chat_calls += 1
            return deepcopy(plan)

        pipeline_calls: list[dict] = []

        def fake_pipeline(**kwargs):
            candidate = deepcopy(dict(kwargs["semantic_action_plan"]))
            pipeline_calls.append(candidate)
            if len(pipeline_calls) == 1:
                return {
                    "status": "semantic_action_rejected",
                    "accepted": False,
                    "semantic_fidelity_passed": False,
                    "executability_proved": False,
                    "security_goal_proved": False,
                    "diagnostic": {
                        "code": "event.secret_before_key_confirmation",
                        "path": "steps[1].operations[1]",
                        "message": "session_key",
                    },
                }
            # Each independent observation has its own repair diagnostic.
            result=fixture_semantic_result(kwargs)
            if result['status']=='semantic_action_rejected': return result
            for step in candidate["steps"][1:]:
                operations = step["operations"]
                if not any(o['kind']=='emit_secret' for o in operations): continue
                confirm_index = next(
                    index
                    for index, operation in enumerate(operations)
                    if operation.get("kind") == "confirm_session_key"
                )
                secret_index = next(
                    index
                    for index, operation in enumerate(operations)
                    if operation.get("kind") == "emit_secret"
                )
                assert secret_index == confirm_index + 1
            return {
                "status": "semantic_fidelity_required",
                "accepted": False,
                "semantic_fidelity_passed": False,
                "executability_proved": True,
                "security_goal_proved": True,
                "proofs": [],
            }

        with patch.object(runtime, "_call_generation_chat", side_effect=fake_chat), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            side_effect=fake_pipeline,
        ):
            runtime._execute_semantic_action_workflow(
                job.workflow_id, threading.Event()
            )

        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished is not None
        assert finished.state == "awaiting_fidelity", (finished.error, finished.result.get('diagnostic'), finished.result.get('repair_disposition'), finished.result.get('semantic_action_repairs'))
        assert chat_calls == 1
        # Two independent secrecy goals require two diagnostic-bound repairs.
        # Revalidate after each edit; the first must not conceal Bob's defect.
        assert len(pipeline_calls) == 3
        attempts = finished.result["semantic_action_repairs"]
        assert len(attempts) == 2
        for attempt in attempts:
            assert attempt["operation"] == "relocate_secret_events_after_session_key_confirmation"
            assert attempt["immutable_steps_preserved"] is True
            assert attempt["authority"].startswith("host_deterministic_security_event_repair")
    finally:
        runtime.close()


def test_rejected_workflow_public_payload_retains_host_diagnostic(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {
                    "natural_language": "Reject an unauditable action plan.",
                    "requirement_environment": current_import_fixture(base_environment(), "Reject an unauditable action plan."),
                    "provider": "codex_app_cli",
                }
            )

        def fake_pipeline(**_kwargs):
            return {
                "status": "semantic_action_rejected",
                "accepted": False,
                "semantic_fidelity_passed": False,
                "executability_proved": False,
                "security_goal_proved": False,
                "diagnostic": {
                    "code": "plan.unordered_steps",
                    "path": "steps",
                    "message": "host could not derive a unique schedule",
                },
                "repair_scope": {"repair_allowed": False},
            }

        with patch.object(runtime, "_call_generation_chat", return_value=base_plan()), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            side_effect=fake_pipeline,
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())

        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished is not None
        assert finished.state == "rejected"
        public = finished.public_dict()
        assert public["diagnostic"] == {
            "code": "plan.unordered_steps",
            "path": "steps",
            "message": "host could not derive a unique schedule",
        }
        assert public["repair_scope"] == {"repair_allowed": False}
    finally:
        runtime.close()
