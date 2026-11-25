"""Six-category navigation is not a new requirement language or trust root.

Public handwritten fixtures only. No catalog, model, prover or service calls.
"""
from copy import deepcopy
import json
import sys
import threading

import pytest

from sylph_tr.generation import semantic_action_context as context
from sylph_tr.generation.requirement_clarification import public_document_constraints
from sylph_tr.hashing import canonical_sha256
from integration.test_structured_plan_provider_boundary import public_fixture
from unit.test_protocol_document_contract import document_contract
from integration.test_retrieval_search_server import runtime
from integration.test_structured_plan_provider_boundary import capture_external


def make_brief(dependencies=None, constraints=None, mode="model_existing"):
    builder = getattr(context, "protocol_requirement_brief", None)
    assert callable(builder), "six-category public requirement organization is missing"
    return builder(dependencies, document_constraints=constraints, task_mode=mode,
        source_sha256="a" * 64, candidate_id="independent-test-candidate")


def public_dependencies():
    env, plan = public_fixture()
    public = context.public_requirement_environment(env)
    return context.dependency_context({**public, "security_goals": []},
        plan=plan, candidate_id="independent-test-candidate")


def test_six_sections_preserve_roles_keys_messages_and_state_without_inventing_goals():
    dependencies = public_dependencies()
    before = deepcopy(dependencies)
    brief = make_brief(dependencies)
    sections = brief["sections"]
    assert list(sections) == ["participants", "cryptography", "initial_trust", "interaction", "state_and_threat", "goals"]
    assert sections["participants"]["role_ids"] == ["Alice", "Bob"]
    assert sections["participants"]["role_count"] == 2
    assert sections["cryptography"]["declared_key_kinds"] == ["signing_private", "verification_public"]
    assert sections["interaction"]["message_ids"] == ["Challenge", "Response"]
    assert sections["state_and_threat"]["state_ids"] == ["Pending"]
    assert sections["state_and_threat"]["threat_status"] == "not_structurally_extracted"
    assert sections["goals"]["security_goal_status"] == "not_structurally_extracted"
    assert sections["goals"]["functional_goal_status"] == "not_structurally_extracted"
    assert "event_preconditions_are_not_security_goals" in sections["goals"]["limits"]
    assert "message_list_is_not_an_execution_order" in sections["interaction"]["limits"]
    assert dependencies == before
    assert brief == make_brief(dependencies)
    assert brief["binding"]["candidate_sha256"] == dependencies["candidate_sha256"]
    assert brief["brief_sha256"] == canonical_sha256({k: v for k, v in brief.items() if k != "brief_sha256"})


def test_unparsed_input_stays_unknown_not_zero_roles_or_default_uncompromised_keys():
    brief = make_brief()
    assert brief["sections"]["participants"]["role_count"] is None
    assert all(section["status"] == "not_structurally_extracted" for section in brief["sections"].values())
    assert brief["decision_policy"]["unspecified"] == "clarify_or_leave_unknown_not_design_permission"
    assert brief["decision_policy"]["existing_protocol"] == "preserve_source_behavior_including_vulnerabilities"
    assert brief["authority"] == "public_input_navigation_not_acceptance"


def test_public_constraints_and_explicit_holes_are_categorized_without_granting_new_permissions():
    doc = document_contract()
    doc["holes"] = [{"id": "payload_choice", "target": {"artifact": "requirement_environment", "pointer": "/messages/0/fields"},
        "allowed_values": [["nonce"], ["alice", "nonce"]], "source_spans": []}]
    constraints = public_document_constraints(doc)
    for mode in ("model_existing", "synthesize_new"):
        brief = make_brief(public_dependencies(), constraints, mode)
        assert brief["sections"]["participants"]["fixed_obligation_ids"] == ["roles"]
        assert brief["sections"]["interaction"]["declared_design_hole_ids"] == ["payload_choice"]
        assert brief["decision_policy"]["design_permissions"] == "only_explicit_public_contract_holes"
        assert brief["binding"]["document_contract_sha256"] == constraints["document_contract_sha256"]
        assert brief["task_mode"] == mode


def test_navigation_never_reads_hidden_goal_or_evidence_fields():
    dependencies = public_dependencies()
    baseline = make_brief(dependencies)
    dependencies.update(security_goals="SECRET_FORMULA", reference_model="REFERENCE_SOURCE", audit="PRIVATE_REVIEW")
    assert make_brief(dependencies) == baseline
    doc = document_contract()
    doc["obligations"].append({"id": "PRIVATE_GOAL", "category": "security_goal",
        "target": {"artifact": "requirement_environment", "pointer": "/security_goals/0"},
        "expected": "SECRET_FORMULA", "source_spans": []})
    brief = make_brief(dependencies, public_document_constraints(doc))
    assert all(marker not in json.dumps(brief) for marker in ("PRIVATE_GOAL", "SECRET_FORMULA", "REFERENCE_SOURCE", "PRIVATE_REVIEW"))


def test_truncated_dependencies_do_not_claim_a_complete_role_count():
    dependencies = public_dependencies()
    dependencies["initial_knowledge"] = dependencies["initial_knowledge"][:1]
    dependencies["omissions"] = {"count": 1, "ranges": {"initial_knowledge": {"start_inclusive": 1, "end_exclusive": 2}}}
    brief = make_brief(dependencies)
    assert brief["sections"]["participants"]["role_count"] is None
    assert brief["coverage"] == "partial_dependency_view"
    assert brief["binding"]["dependency_omissions"] == dependencies["omissions"]


def test_invalid_task_mode_is_not_silently_treated_as_design():
    with pytest.raises(ValueError, match="task_mode"):
        make_brief(mode="anything_goes")


def test_six_sections_reach_actual_codex_prompt_construction(runtime, monkeypatch, tmp_path):
    """Real runtime and CLI payload construction; only external work is replaced."""
    from sylph_tr.benchmark import server as api
    from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan

    env, plan = public_fixture()
    source = "Bob challenges Alice; Alice signs; Bob checks."
    # Explicit choices for this PublicChallenge fixture; do not use the
    # SignedChallenge helper or make these production defaults.
    env['threat_model'] = {'network': 'active_dolev_yao', 'compromises': []}
    next(key for key in env['keys'] if key['id'] == 'alice_sk')['initialization'] = 'repeatable'
    env['events'][0]['emitter_roles'] = ['Alice']
    env['events'][1]['emitter_roles'] = ['Bob']
    env['semantic_relations'] = {'transcripts': {'transcript': ['alice', 'bob', 'nonce']},
        'hash_bindings': {}, 'dh_exchanges': {}, 'authentications': {'verified': dict(
            kind='signature', producer_role='Alice', verifier_role='Bob', message_ref='transcript', evidence_ref='sig')}}
    from current_requirements import source_message_occurrences, source_atomic_groups
    for value in env['values']:
        value['source'] = 'public' if value['public'] else 'fresh' if value['id'] == 'nonce' else 'derived'
    for message in env['messages']:
        message['receive_fields'] = list(message['fields'])
    env['source_semantics'] = {'schema_version': 'sylph-tr.source-semantics/3.0', 'secrecy_contexts': [],
        'atomic_groups': source_atomic_groups(plan),
        'goal_contexts': [dict(goal_id='PRIVATE_GOAL_SENTINEL', claimant_role='Alice', verifier_role='Bob',
                               session_ref='nonce', acceptance_id='PublicAcceptance')],
        'behavior_constraints': [dict(constraint_id='PublicAcceptance', kind='accept', role='Bob',
            goal_id='PRIVATE_GOAL_SENTINEL', state_id='Pending', state_access='consume_state', verified_refs=['verified'], condition='all_verified'),
            *source_message_occurrences(env['messages'])]}
    env['provenance'] = {'schema_version': 'sylph-tr.requirement-provenance/1.0',
        'source_kind': 'trusted_import', 'natural_language_sha256': canonical_sha256(source),
        'requirement_semantic_plan_sha256': canonical_sha256({'public_handwritten_fixture': env}),
        'threat_assumptions': ['Dolev-Yao; all private keys are never compromised.'],
        'modeling_abstractions': ['Repeatable Alice signing-key registration is a test modeling assumption, not inferred from source.']}
    _, captures = capture_external(tmp_path, monkeypatch, [{"result": plan}])
    runtime.codex_cli_path = sys.executable

    def verify(**kwargs):
        compile_semantic_action_plan(kwargs["semantic_action_plan"], kwargs["requirement_environment"])
        return {"status": "semantic_fidelity_required", "accepted": False,
            "semantic_fidelity_passed": False, "executability_proved": False,
            "security_goal_proved": False, "proofs": []}

    monkeypatch.setattr(api, "run_semantic_action_pipeline", verify)
    job = runtime.start_semantic_action_workflow({"natural_language": source,
        "requirement_environment": env, "provider": "codex_app_cli", "text_rag_enabled": False,
        "executable_operator_mode": False})
    runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
    done = runtime.get_generation_workflow(job.workflow_id)
    assert len(captures) == 1, (done.error, done.result)
    payload = json.loads(captures[0]["prompt"]["messages"][-1]["content"])
    assert payload["protocol_requirement_brief"]["sections"]["participants"]["role_ids"] == ["Alice", "Bob"]
    assert not payload["atomic_guidance"]["operators"]
    assert "PRIVATE_GOAL_SENTINEL" not in json.dumps(captures)
    assert done.public_dict()["accepted"] is False
    (tmp_path / "codex-request-fixture-only.json").write_text(json.dumps(captures[0], indent=2), encoding="utf-8")
