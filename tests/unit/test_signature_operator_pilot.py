from __future__ import annotations

from copy import deepcopy
import pytest
from sylph_tr.hashing import canonical_sha256

from sylph_tr.benchmark.signature_operator_pilot import (
    build_signature_operator_pilot_cases,
)
from sylph_tr.benchmark.signature_operator_fidelity import (
    review_signature_goal_fidelity,
    review_signature_operator_fidelity,
)
from sylph_tr.benchmark.semantic_action_pipeline import (
    semantic_action_fidelity_binding_for_candidate,
)
from sylph_tr.generation.signature_operator_search import (
    synthesize_signature_operator_graph,
)
from sylph_tr.generation.executable_protocol_operator import (
    compose_signed_challenge_vertical_slice,
)
from tools.evaluation.run_signature_operator_search_pilot import (
    _prepare_case_requirement_environment,
    _tamarin_metadata,
)
from tools.evaluation.review_signature_operator_search_pilot import (
    _strict_run_id,
)
from unit.test_signature_goal_search import signature_goal


def test_pilot_freezes_five_positive_and_five_negative_cases_without_answers() -> None:
    cases = build_signature_operator_pilot_cases()
    positives = [row for row in cases if row["expected"] == "synthesis_supported"]
    negatives = [row for row in cases if row["expected"] == "rejected_before_tamarin"]

    assert len(cases) == 10
    assert {case["case_set_version"] for case in cases} == {"2.0-explicit-semantics-20261016"}
    assert len(positives) == 5
    assert len(negatives) == 5
    assert len({row["case_id"] for row in cases}) == 10
    for case in cases:
        assert "semantic_action_plan" not in case
        assert "model_spthy" not in case
        assert "reference_model" not in case


def test_pilot_preserves_existing_evidence_before_tool_inspection(tmp_path, monkeypatch) -> None:
    from types import SimpleNamespace
    from tools.evaluation import run_signature_operator_search_pilot as cli
    existing = tmp_path / "existing"
    existing.mkdir()
    report = existing / "REPORT.json"
    original = b'{"frozen":true}'
    report.write_bytes(original)
    monkeypatch.setattr(cli, "parse_args", lambda: SimpleNamespace(artifact_dir=existing))
    def forbidden(*args, **kwargs):
        raise AssertionError("existing evidence must be refused before any external inspection")
    monkeypatch.setattr(cli, "_tamarin_metadata", forbidden)
    with pytest.raises(SystemExit, match="existing experiment evidence is preserved"):
        cli.main()
    assert report.read_bytes() == original


def test_all_positive_pilot_cases_are_synthesized_by_operator_search() -> None:
    results = []
    for case in build_signature_operator_pilot_cases():
        if case["expected"] != "synthesis_supported":
            continue
        result = synthesize_signature_operator_graph(
            case["requirement_environment"],
            synthesis_constraints=case.get("synthesis_constraints"),
        )
        assert result["supported"] is True, (case["case_id"], result)
        assert result["proof_authority"] == "none"
        operations = [
            operation
            for step in result["semantic_action_plan"]["steps"]
            for operation in step["operations"]
        ]
        original_message_ids = {
            row["id"] for row in case["requirement_environment"]["messages"]
        }
        assert {
            row["message_id"]
            for row in operations
            if row["kind"] == "send_message"
        } == original_message_ids
        assert {
            row["message_id"]
            for row in operations
            if row["kind"] == "receive_message"
        } == original_message_ids
        results.append(result)
    assert len({row["composition_sha256"] for row in results}) == 5


def test_all_negative_pilot_cases_fail_closed_with_expected_diagnostic() -> None:
    for case in build_signature_operator_pilot_cases():
        if case["expected"] != "rejected_before_tamarin":
            continue
        result = synthesize_signature_operator_graph(
            case["requirement_environment"],
            synthesis_constraints=case.get("synthesis_constraints"),
        )
        assert result["supported"] is False, case["case_id"]
        assert result["diagnostics"][0]["code"] == case["expected_code"]


def test_pilot_resolves_relative_windows_tamarin_wrapper_before_version_probe() -> None:
    metadata = _tamarin_metadata("tools/environment/tamarin-wsl.cmd")
    assert metadata["resolved_path"].endswith("tamarin-wsl.cmd")
    assert metadata["version"].startswith("tamarin-prover 1.12.0")


def test_topology_synthesis_experiment_removes_messages_from_a_copy_only() -> None:
    case = build_signature_operator_pilot_cases()[0]
    original_messages = list(case["requirement_environment"]["messages"])

    prepared = _prepare_case_requirement_environment(
        case,
        synthesize_topology=True,
    )

    assert prepared["messages"] == []
    assert case["requirement_environment"]["messages"] == original_messages


def test_confirmation_case_freezes_semantic_confirmation_obligation_not_topology() -> None:
    case = next(
        row
        for row in build_signature_operator_pilot_cases()
        if row["case_id"] == "three_message_login_confirmation"
    )

    assert case["synthesis_constraints"] == {
        "require_post_verification_confirmation": True,
        "confirmation_fields": ["ThreeMessageLoginConfirmationSession"],
    }


def test_structural_fidelity_reviewer_checks_all_six_bound_domains() -> None:
    case = build_signature_operator_pilot_cases()[0]
    composition = synthesize_signature_operator_graph(
        case["requirement_environment"]
    )

    report = review_signature_operator_fidelity(
        original_requirement_environment=case["requirement_environment"],
        operator_composition=composition,
        evaluator="researcher-signature-pilot-structural-review/1",
    )

    assert report["passed"] is True
    assert set(report["checks"]) == {
        "roles_and_trust_preserved",
        "message_flow_preserved",
        "cryptographic_bindings_preserved",
        "state_lifecycle_preserved",
        "security_intent_preserved",
        "threat_model_and_abstractions_recorded",
    }
    assert all(report["checks"].values())
    assert report["review_scope"] == (
        "deterministic_structural_review_not_external_expert_review"
    )
    assert report["binding"] == semantic_action_fidelity_binding_for_candidate(
        requirement_environment=composition[
            "augmented_requirement_environment"
        ],
        semantic_action_plan=composition["semantic_action_plan"],
        operator_composition=composition,
    )


def test_structural_fidelity_reviewer_detects_message_endpoint_tampering() -> None:
    case = build_signature_operator_pilot_cases()[0]
    composition = synthesize_signature_operator_graph(
        case["requirement_environment"]
    )
    composition["augmented_requirement_environment"]["messages"][0][
        "receiver"
    ] = "Verifier"

    report = review_signature_operator_fidelity(
        original_requirement_environment=case["requirement_environment"],
        operator_composition=composition,
        evaluator="researcher-signature-pilot-structural-review/1",
    )

    assert report["passed"] is False
    assert report["checks"]["message_flow_preserved"] is False


def test_structural_fidelity_reviews_closed_synthesized_topology_without_declared_edges() -> None:
    case = build_signature_operator_pilot_cases()[1]
    topology_free_environment = {
        **case["requirement_environment"],
        "messages": [],
    }
    composition = synthesize_signature_operator_graph(topology_free_environment)

    report = review_signature_operator_fidelity(
        original_requirement_environment=topology_free_environment,
        operator_composition=composition,
        evaluator="researcher-signature-pilot-structural-review/1",
    )

    assert report["passed"] is True
    assert report["checks"]["message_flow_preserved"] is True
    assert report["evidence"]["message_flow"]["topology_synthesized"] is True
    assert report["evidence"]["message_flow"][
        "every_final_message_sent_and_received_once"
    ] is True


def test_structural_fidelity_allows_explicit_append_only_elaboration_abstraction() -> None:
    case = build_signature_operator_pilot_cases()[0]
    composition = compose_signed_challenge_vertical_slice(
        case["requirement_environment"]
    )

    report = review_signature_operator_fidelity(
        original_requirement_environment=case["requirement_environment"],
        operator_composition=composition,
        evaluator="researcher-signature-pilot-structural-review/1",
    )

    assert report["checks"]["threat_model_and_abstractions_recorded"] is True
    assert report["passed"] is True


def test_strict_review_uses_bounded_hash_run_ids_for_windows_rule_seals() -> None:
    first = _strict_run_id("three_message_login_confirmation")
    second = _strict_run_id("three_message_login_confirmation")
    assert first == second
    assert first.startswith("sr-")
    assert len(first) <= 16


def test_goal_fidelity_review_checks_frozen_goal_against_direct_lowering() -> None:
    goal = signature_goal()
    composition = synthesize_signature_operator_graph(goal)

    review = review_signature_goal_fidelity(
        signature_goal=goal, operator_composition=composition, evaluator="goal-reviewer"
    )

    assert review["passed"] is True, review["violations"]
    assert all(review["checks"].values())
    assert review["review_scope"] == "structured_signature_goal_to_candidate_not_natural_language_review"
    assert review["original_requirement_sha256"]
    assert review["binding"]


def test_goal_fidelity_review_rejects_persistent_injective_state() -> None:
    goal = signature_goal()
    composition = synthesize_signature_operator_graph(
        goal, synthesis_constraints={"explore_state_reuse_first": True}
    )

    review = review_signature_goal_fidelity(
        signature_goal=goal, operator_composition=composition, evaluator="goal-reviewer"
    )

    assert review["passed"] is False
    assert review["checks"]["state_lifecycle_preserved"] is False


@pytest.mark.parametrize("changed_requirement", [
    "input_owner", "input_type", "input_publicness", "before_challenge",
    "confirmation_required", "max_messages", "freshness_allowed",
])
def test_goal_review_rejects_relabelled_candidate(changed_requirement: str) -> None:
    goal = signature_goal()
    candidate_goal = deepcopy(goal)
    if changed_requirement == "input_owner":
        candidate_goal["inputs"][0]["source_role"] = "Authority"
    elif changed_requirement == "input_type":
        candidate_goal["inputs"][0]["kind"] = "payload"
    elif changed_requirement == "input_publicness":
        candidate_goal["inputs"][0].update(source="public", source_role=None)
    elif changed_requirement == "before_challenge":
        goal["before_challenge"] = ["scope"]
    elif changed_requirement == "confirmation_required":
        goal["confirmation_required"] = True
    elif changed_requirement == "max_messages":
        goal["max_messages"] = 1
    elif changed_requirement == "freshness_allowed":
        goal["freshness_allowed"] = False
    composition = synthesize_signature_operator_graph(candidate_goal)
    assert composition["supported"] is True
    # An untrusted producer can replace its claimed goal without changing behavior.
    composition["signature_goal"] = deepcopy(goal)
    review = review_signature_goal_fidelity(
        signature_goal=goal, operator_composition=composition, evaluator="goal-reviewer"
    )
    assert review["passed"] is False, changed_requirement


@pytest.mark.parametrize("variant", ["ordering", "notification", "public_input", "session_input"])
def test_goal_review_accepts_preserved_business_obligations(variant: str) -> None:
    goal = signature_goal()
    if variant == "ordering":
        goal["before_challenge"] = ["scope"]
    elif variant == "notification":
        goal["confirmation_required"] = True
    elif variant == "public_input":
        goal["inputs"][1].update(source="public", source_role=None)
    else:
        goal["inputs"][1]["kind"] = "session_id"
    composition = synthesize_signature_operator_graph(goal)
    review = review_signature_goal_fidelity(
        signature_goal=goal, operator_composition=composition, evaluator="goal-reviewer"
    )
    assert review["passed"] is True, review["violations"]
    assert all(review["evidence"]["frozen_goal_obligations"].values())


@pytest.mark.parametrize("tampering", ["remove_executability", "broaden_commit_emitter", "broaden_running_emitter"])
def test_goal_review_rejects_joint_security_declaration_tampering(tampering: str) -> None:
    goal = signature_goal()
    composition = synthesize_signature_operator_graph(goal)
    for name in ("goal_requirement_environment", "augmented_requirement_environment"):
        environment = composition[name]
        if tampering == "remove_executability":
            environment["security_goals"] = [row for row in environment["security_goals"] if row["kind"] != "exists_trace"]
        else:
            kind = "commit" if tampering == "broaden_commit_emitter" else "running"
            for row in environment["events"]:
                if row["kind"] == kind:
                    row["emitter_roles"] = ["Applicant", "Authority"]
    review = review_signature_goal_fidelity(
        signature_goal=goal, operator_composition=composition, evaluator="goal-reviewer"
    )
    assert review["passed"] is False, tampering


@pytest.mark.parametrize("tampering", ["empty_actions", "sign_without_key", "sign_before_transcript", "forged_final_knowledge", "forged_cost"])
def test_goal_review_replays_untrusted_knowledge_witness(tampering: str) -> None:
    goal = signature_goal()
    composition = synthesize_signature_operator_graph(goal)
    witness = composition["goal_search"]["knowledge_plan"]
    if tampering == "empty_actions":
        witness["actions"] = []
    elif tampering == "sign_without_key":
        next(row for row in witness["actions"] if row.get("operator") == "sign")["requires"] = []
    elif tampering == "sign_before_transcript":
        actions = witness["actions"]
        i = next(i for i, row in enumerate(actions) if row.get("operator") == "sign")
        actions[i - 1], actions[i] = actions[i], actions[i - 1]
    elif tampering == "forged_final_knowledge":
        witness["final_knowledge"]["Authority"].append("HostSignatureAuthenticationSigningPrivateKey")
    else:
        witness["cost"]["messages"] = 0
    # Rehashing untrusted content is not a proof of its semantics.
    witness["witness_sha256"] = canonical_sha256(witness["actions"])
    review = review_signature_goal_fidelity(
        signature_goal=goal, operator_composition=composition, evaluator="goal-reviewer"
    )
    assert review["passed"] is False, tampering


@pytest.mark.parametrize("carry, expected", [(["later"], True), ([], False)])
def test_state_carry_distinguishes_same_rule_send_from_future_rule_use(carry, expected):
    from sylph_tr.benchmark.signature_knowledge_review import review_signature_state_carry

    environment = {
        "roles": [{"id": "Sender", "initial_values": ["now", "later"]}],
        "values": [{"id": ref, "public": False} for ref in ("now", "later")],
        "keys": [], "events": [],
        "messages": [{"id": "first", "fields": ["now"]}, {"id": "second", "fields": ["later"]}],
        "states": [{"id": "pending", "owner": "Sender", "access_roles": ["Sender"], "fields": carry}],
    }
    plan = {"steps": [
        {"role": "Sender", "operations": [
            {"kind": "create_state", "state_id": "pending"},
            {"kind": "send_message", "message_id": "first"},
        ]},
        {"role": "Sender", "operations": [
            {"kind": "consume_state", "state_id": "pending"},
            {"kind": "send_message", "message_id": "second"},
        ]},
    ]}
    review = review_signature_state_carry(environment, plan)
    assert review["passed"] is expected
    assert review["states"][0]["required_carry"] == ["later"]


def test_goal_review_rejects_candidate_that_invents_a_forbidden_signing_key():
    goal = signature_goal()
    composition = synthesize_signature_operator_graph(goal)
    forbidden = deepcopy(goal)
    forbidden.update(schema_version="sylph-tr.signature-goal/2.0", signing_key_available=False)
    # A hostile candidate relabels a valid keyed protocol as meeting a keyless
    # frozen goal. The evaluator must check the actual capability condition.
    composition["signature_goal"] = forbidden
    review = review_signature_goal_fidelity(
        signature_goal=forbidden, operator_composition=composition, evaluator="goal-reviewer"
    )
    assert review["passed"] is False
    assert review["checks"]["roles_and_trust_preserved"] is False


def test_goal_review_rejects_state_that_reloads_a_different_initial_context() -> None:
    goal = signature_goal()
    composition = synthesize_signature_operator_graph(goal)
    states = composition["augmented_requirement_environment"]["states"]
    assert any("context" in row["fields"] for row in states)
    for row in states:
        row["fields"] = [ref for ref in row["fields"] if ref != "context"]
    review = review_signature_goal_fidelity(
        signature_goal=goal, operator_composition=composition, evaluator="goal-reviewer"
    )
    assert review["passed"] is False
    assert review["checks"]["state_lifecycle_preserved"] is False


def test_goal_review_checks_action_projection_even_for_legal_witness_reordering() -> None:
    goal = signature_goal()
    goal["inputs"], goal["agreement_fields"] = [], []
    composition = synthesize_signature_operator_graph(goal)
    witness = composition["goal_search"]["knowledge_plan"]
    actions = witness["actions"]
    reconstruction = next(row for row in actions if row.get("operator") == "reconstruct_transcript")
    actions.remove(reconstruction)
    actions.insert(len(actions) - 1, reconstruction)
    witness["witness_sha256"] = canonical_sha256(actions)
    review = review_signature_goal_fidelity(
        signature_goal=goal, operator_composition=composition, evaluator="goal-reviewer"
    )
    assert review["passed"] is False


def test_signer_origin_witness_can_be_well_typed_without_certifying_replay_safety() -> None:
    from sylph_tr.benchmark.signature_knowledge_review import review_signature_knowledge_witness

    goal = signature_goal()
    goal["inputs"], goal["agreement_fields"] = [], []
    composition = synthesize_signature_operator_graph(goal, synthesis_constraints={
        "challenge_owner_order": ["Applicant", "Authority"],
    })
    review = review_signature_knowledge_witness(
        goal, composition["augmented_requirement_environment"], composition["semantic_action_plan"],
        composition["goal_search"]["knowledge_plan"],
    )
    assert review["replayed"] is True
    fidelity = review_signature_goal_fidelity(
        signature_goal=goal, operator_composition=composition, evaluator="goal-reviewer"
    )
    assert fidelity["checks"]["cryptographic_bindings_preserved"] is True
    # The current scheduler supplies the verifier's linear continuation. Its
    # finite replay review can pass without certifying any Tamarin property.
    verifier_states = [
        state for state in composition["augmented_requirement_environment"]["states"]
        if state["owner"] == goal["verifier"] and state["persistent"] is False
    ]
    assert verifier_states
    for state in verifier_states:
        for kind in ("create_state", "consume_state"):
            assert any(
                step["role"] == goal["verifier"]
                and {"kind": kind, "state_id": state["id"]} in step["operations"]
                for step in composition["semantic_action_plan"]["steps"]
            )
    assert fidelity["checks"]["state_lifecycle_preserved"] is True
    assert fidelity["passed"] is True, fidelity["violations"]
    assert composition["proof_authority"] == "none"
    assert fidelity["evidence"]["natural_language_reviewed"] is False
    assert fidelity["review_scope"] == "structured_signature_goal_to_candidate_not_natural_language_review"
    assert fidelity["evidence"]["state_schedule_review"]["scope"] == (
        "finite_rule_local_state_and_provenance_replay_not_trace_refinement"
    )


def test_goal_review_accepts_optional_signed_field_without_expanding_agreement_claim():
    goal = signature_goal()
    goal["inputs"].append({"value_id": "operationTag", "kind": "payload", "source": "initial", "source_role": "Applicant"})
    first = synthesize_signature_operator_graph(goal)
    second = synthesize_signature_operator_graph(goal, synthesis_constraints={
        "blocked_candidate_ids": [first["search"]["accepted_candidate_id"]],
    })
    assert second["supported"] is True
    review = review_signature_goal_fidelity(
        signature_goal=goal, operator_composition=second, evaluator="goal-reviewer"
    )
    assert review["passed"] is True, review["violations"]
    assert "operationTag" not in review["evidence"]["expected_transcript_components"]
    assert "operationTag" in review["evidence"]["actual_signed_components"]


@pytest.mark.parametrize("mutation", ["drop_required", "append_private_key", "duplicate_field"])
def test_optional_signature_policy_never_relaxes_required_bindings(mutation):
    from sylph_tr.benchmark.signature_knowledge_review import reviewed_signature_components
    from sylph_tr.generation.semantic_action_plan import SemanticActionError

    goal = signature_goal()
    composition = synthesize_signature_operator_graph(goal)
    environment = composition["augmented_requirement_environment"]
    fields = environment["semantic_relations"]["transcripts"]["HostSignatureTranscript"]
    if mutation == "drop_required":
        fields.remove("scope")
    elif mutation == "append_private_key":
        fields.append("HostSignatureAuthenticationSigningPrivateKey")
    else:
        fields.append("context")
    with pytest.raises(SemanticActionError):
        reviewed_signature_components(goal, environment)


@pytest.mark.parametrize("variant", ["one_message", "business_inputs", "notification"])
def test_noninjective_goal_is_reviewed_against_its_actual_strength(variant):
    goal = signature_goal()
    goal.update(injective=False, freshness_allowed=False)
    if variant != "business_inputs":
        goal.update(inputs=[], agreement_fields=[])
    if variant == "notification":
        goal["confirmation_required"] = True
    composition = synthesize_signature_operator_graph(goal)
    assert composition["supported"] is True, composition.get("diagnostics")
    review = review_signature_goal_fidelity(
        signature_goal=goal, operator_composition=composition, evaluator="goal-reviewer"
    )
    assert review["passed"] is True, review["violations"]
    stronger = deepcopy(goal)
    stronger.update(injective=True, freshness_allowed=True)
    composition["signature_goal"] = stronger
    rejected = review_signature_goal_fidelity(
        signature_goal=stronger, operator_composition=composition, evaluator="goal-reviewer"
    )
    assert rejected["passed"] is False
