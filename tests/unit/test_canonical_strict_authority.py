"""Adversarial public-boundary tests. No catalog, oracle or model provider."""
from copy import deepcopy
import dataclasses
import hashlib
import json
from unittest.mock import Mock

import pytest

from sylph_tr.benchmark.server import (
    SemanticActionWorkflowPayload, SemanticV3WorkflowPayload, SketchWorkflowPayload,
    TypedDslWorkflowPayload, OnlineWorkflowPayload, CanonicalWorkflowJob,
)


def payload(cls, result):
    values = {}
    for row in dataclasses.fields(cls):
        if row.default is not dataclasses.MISSING or row.default_factory is not dataclasses.MISSING:
            continue
        values[row.name] = ({ } if row.name in {"input_packet", "requirement_environment", "completion"}
                            else [] if row.name == "excluded_family_ids" else
                            False if row.name in {"benchmark_mode", "blind_benchmark"} else
                            30 if "timeout" in row.name or row.name == "max_rounds" else "test")
    values.update(workflow_id="current-task", state="succeeded", result=deepcopy(result))
    return cls(**values)


@pytest.mark.parametrize("cls", [SemanticActionWorkflowPayload, SemanticV3WorkflowPayload,
                                  SketchWorkflowPayload, TypedDslWorkflowPayload, OnlineWorkflowPayload])
def test_untrusted_success_never_reaches_public_or_export(cls):
    candidate = {"accepted": True, "semantic_fidelity_passed": False,
                 "executability_proved": False, "security_goal_proved": False,
                 "verification": {"status": "tool_error"}}
    row = payload(cls, candidate)
    view = row.public_dict()
    assert view["accepted"] is False
    assert view["execution_state"] == "succeeded"
    assert view["unified_verdict"]["status"] == "needs_revalidation"
    assert row.result == candidate  # reading history cannot rewrite the original


def test_self_reported_verdict_does_not_supply_authority():
    row = payload(SemanticActionWorkflowPayload, {
        "accepted": True, "strict_acceptance": {"passed": True},
        "unified_verdict": {"schema_version": "sylph-tr.strict-verdict/1.0", "accepted": True},
    })
    assert CanonicalWorkflowJob("semantic_action", row).public_dict()["accepted"] is False


def test_host_contract_cannot_be_injected_by_candidate(tmp_path):
    from sylph_tr.benchmark.host_contracts import HostContractStore
    store = HostContractStore(tmp_path, {"schema_version": "sylph-tr.host-task-registry/1.0", "tasks": {}})
    with pytest.raises(ValueError, match="host"):
        store.freeze("job", "invented", {"natural_language": "x", "requirement_environment": {}})


def test_registered_contract_is_frozen_and_authenticated(tmp_path):
    from sylph_tr.benchmark.host_contracts import HostContractStore
    task, _ = complete_host_task()
    store = HostContractStore(tmp_path, {"schema_version": "sylph-tr.host-task-registry/1.0", "tasks": {"task": task}})
    frozen = store.freeze("job", "task", {k: task[k] for k in ("natural_language", "requirement_environment")})
    assert store.load("job") == frozen
    changed = deepcopy(task)
    changed["natural_language"] = "weaker"
    with pytest.raises(ValueError):
        store.freeze("job", "task", changed)
    stored = tmp_path / "contracts" / "job.json"
    stored.write_text(stored.read_text().replace("InjectiveAgreement", "Missing"))
    with pytest.raises(ValueError, match="authentication"):
        store.load("job")


def complete_host_task():
    from unit.test_semantic_action_plan import base_environment, base_plan
    from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
    from current_requirements import current_import_fixture
    source = 'signed authentication requirement'
    environment = current_import_fixture(base_environment(), source)
    projection = compile_semantic_action_plan(base_plan(), environment)
    return {"natural_language": source,
            "requirement_environment": environment, "threat_model": {"network": "hostile", "compromise": "none"},
            "property_ast": projection["compiled_protocol"]["property_ast"],
            "review_scope": ["requirements", "threat_model"], "interpretation_status": "needs_review"}, projection


def strict_unit_fixture(tmp_path, *, semantic_action_plan=None):
    """Real compiler, filesystem and Ed25519; queue trust is a unit-only boundary."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    from sylph_tr.benchmark.host_contracts import HostContractStore
    from sylph_tr.benchmark.strict_verdict import strict_review_binding
    from sylph_tr.benchmark.semantic_action_pipeline import make_semantic_action_fidelity_evidence, REQUIRED_SEMANTIC_FIDELITY_CHECKS
    from sylph_tr.hashing import canonical_sha256
    task, projection = complete_host_task()
    store = HostContractStore(tmp_path / "host", {"schema_version": "sylph-tr.host-task-registry/1.0", "tasks": {"task": task}}, source_fingerprint="a" * 64)
    contract = store.freeze("job", "task", task)
    compiled = projection["compiled_protocol"]
    model = tmp_path / "models" / "candidate" / "model.spthy"
    model.parent.mkdir(parents=True)
    model.write_text(compiled["model_spthy"], encoding="utf-8", newline="\n")
    model_hash = hashlib.sha256(model.read_bytes()).hexdigest()
    static = {"status": "passed", "return_code": 0, "source_sha256": model_hash,
              "stdout": "All wellformedness checks were successful.\n", "stderr": "", "output_truncated": False,
              "syntax_ok": True, "wellformed_ok": True}
    checkpoints = []
    rules = [row for row in compiled["rule_ast"]["units"] if row["kind"] == "rule"]
    for index, rule in enumerate(rules, 1):
        body = {"index": index, "rule_name": rule["name"], "rule_ast_sha256": canonical_sha256(rule),
                "full_context_sha256": model_hash, "accepted": True, "check": deepcopy(static)}
        checkpoints.append({**body, "checkpoint_sha256": canonical_sha256(body)})
    seal = {"schema_version": "sylph-tr.rule-seal-report/1.0", "passed": True, "status": "sealed",
            "tamarin_invoked": True, "model_sha256": model_hash, "expected_rule_count": len(checkpoints),
            "sealed_rule_count": len(checkpoints), "checkpoints": checkpoints, "first_rejection": None}
    seal["report_sha256"] = canonical_sha256(seal)
    manifest = {"state": "verified", "properties": deepcopy(contract["property_ast"]["properties"]), "model_sha256": model_hash,
                "lemmas": [{**row, "state": "verified"} for row in contract["required_lemmas"]]}
    class UnitTrustedQueue:
        def validate_evidence(self, current):
            return current == manifest
    result = {"schema_version": "sylph-tr.semantic-action-pipeline-result/1.0", "run_id": "candidate",
              "status": "semantic_fidelity_required", "proof_queue": manifest, "model_sha256": model_hash,
              "model_path": str(model), "typed_action_ir": deepcopy(projection["typed_action_ir"]),
              "property_ast": deepcopy(compiled["property_ast"]), "static_check": static, "rule_seal_report": seal,
              "certification_blockers": [], "frozen_contract_status": "matched"}
    from unit.test_semantic_action_plan import base_plan
    from kernel_double import synthetic_report
    result.update(requirement_environment=deepcopy(task["requirement_environment"]),
                  semantic_action_plan=deepcopy(semantic_action_plan) if semantic_action_plan is not None else base_plan(),
                  protocol_dsl=deepcopy(projection["protocol_dsl"]))
    report = synthetic_report(projection, task["requirement_environment"], result["semantic_action_plan"])
    result.update(canonical_kernel_check=report, canonical_kernel_check_sha256=canonical_sha256(report))
    key = Ed25519PrivateKey.generate()
    private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    public = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    review = strict_review_binding(contract, result)
    ir = result["typed_action_ir"]
    binding = {key: ir[key] for key in ("requirement_sha256", "semantic_action_plan_sha256", "typed_action_ir_sha256")}
    binding["model_sha256"] = model_hash
    result["strict_fidelity_review"] = review
    result["strict_fidelity_evidence"] = make_semantic_action_fidelity_evidence(binding,
        checks={key: True for key in REQUIRED_SEMANTIC_FIDELITY_CHECKS}, evaluator="unit-reviewer",
        signing_private_key=private, evaluation_report_sha256=canonical_sha256(review))
    result["result_sha256"] = canonical_sha256(result)
    context = {"contract": contract, "receipt_valid": True, "queue": UnitTrustedQueue(),
               "model_root": tmp_path / "models", "trusted_fidelity_evaluators": {"unit-reviewer": public}}
    return store, result, context


@pytest.mark.parametrize("field", ["trace_quantifier", "formula_ast", "events"])
def test_missing_frozen_property_semantics_rejected(tmp_path, field):
    from sylph_tr.benchmark.host_contracts import HostContractStore
    task, _ = complete_host_task()
    del task["property_ast"]["properties"][0][field]
    store = HostContractStore(tmp_path, {"schema_version": "sylph-tr.host-task-registry/1.0", "tasks": {"task": task}}, source_fingerprint="a" * 64)
    with pytest.raises(ValueError): store.freeze("job", "task", task)


def test_explicit_quantifier_cannot_disagree_with_security_kind(tmp_path):
    from sylph_tr.benchmark.host_contracts import HostContractStore
    task, _ = complete_host_task()
    task["property_ast"]["properties"][1]["trace_quantifier"] = "exists-trace"
    store = HostContractStore(tmp_path, {"schema_version": "sylph-tr.host-task-registry/1.0", "tasks": {"task": task}}, source_fingerprint="a" * 64)
    with pytest.raises(ValueError): store.freeze("job", "task", task)


@pytest.mark.parametrize("field,value", [("schema_version", "unknown"), ("source", "llm-output"), ("property_ast_sha256", "0" * 64)])
def test_compiled_property_document_identity_is_required(tmp_path, field, value):
    from sylph_tr.benchmark.host_contracts import HostContractStore
    task, _ = complete_host_task()
    task["property_ast"][field] = value
    store = HostContractStore(tmp_path, {"schema_version": "sylph-tr.host-task-registry/1.0", "tasks": {"task": task}}, source_fingerprint="a" * 64)
    with pytest.raises(ValueError): store.freeze("job", "task", task)


@pytest.mark.parametrize("field,value", [("workflow_id", "other"), ("task_id", "other"), ("schema_version", "unknown"), ("acceptance_policy_version", "legacy")])
def test_host_task_cannot_override_reserved_envelope_identity(tmp_path, field, value):
    from sylph_tr.benchmark.host_contracts import HostContractStore
    task, _ = complete_host_task()
    task[field] = value
    store = HostContractStore(tmp_path, {"schema_version": "sylph-tr.host-task-registry/1.0", "tasks": {"task": task}}, source_fingerprint="a" * 64)
    with pytest.raises(ValueError): store.freeze("job", "task", task)


def test_complete_bound_unit_evidence_can_be_accepted(tmp_path):
    from sylph_tr.benchmark.strict_verdict import evaluate_strict_verdict
    _, result, context = strict_unit_fixture(tmp_path)
    assert evaluate_strict_verdict(result, **context)["accepted"] is True


@pytest.mark.parametrize("mutation", ["schema", "receipt_truthy", "property_missing", "ir_digest", "static_binding", "seal_bool_only", "seal_model", "review_scope", "review_signature", "reviewer", "model_bytes", "contract_coverage", "result_checksum"])
def test_contradictory_or_missing_strict_evidence_is_rejected(tmp_path, mutation):
    from sylph_tr.benchmark.strict_verdict import evaluate_strict_verdict
    from sylph_tr.hashing import canonical_sha256
    _, result, context = strict_unit_fixture(tmp_path)
    if mutation == "schema": result["schema_version"] = "unknown"
    if mutation == "receipt_truthy": context["receipt_valid"] = "yes"
    if mutation == "property_missing": result.pop("property_ast")
    if mutation == "ir_digest": result["typed_action_ir"]["transitions"] = []
    if mutation == "static_binding": result["static_check"]["source_sha256"] = "0" * 64
    if mutation == "seal_bool_only": result["rule_seal_report"] = {"passed": True}
    if mutation == "seal_model": result["rule_seal_report"]["model_sha256"] = "0" * 64
    if mutation == "review_scope": result["strict_fidelity_review"]["review_scope"] = []
    if mutation == "review_signature": result["strict_fidelity_evidence"]["signature"] = "A" * 88
    if mutation == "reviewer": context["trusted_fidelity_evaluators"] = {}
    if mutation == "model_bytes": __import__("pathlib").Path(result["model_path"]).write_text("different model")
    if mutation == "contract_coverage": context["contract"]["required_lemmas"] = []
    if mutation != "result_checksum":
        result["result_sha256"] = canonical_sha256({k: v for k, v in result.items() if k != "result_sha256"})
    else:
        result["result_sha256"] = "0" * 64
    assert evaluate_strict_verdict(result, **context)["accepted"] is False


def test_missing_review_preserves_proofs_but_does_not_accept(tmp_path):
    from sylph_tr.benchmark.strict_verdict import evaluate_strict_verdict
    from sylph_tr.hashing import canonical_sha256
    _, result, context = strict_unit_fixture(tmp_path)
    result.pop("strict_fidelity_evidence")
    result["result_sha256"] = canonical_sha256({k: v for k, v in result.items() if k != "result_sha256"})
    verdict = evaluate_strict_verdict(result, **context)
    assert verdict["status"] == "awaiting_fidelity"
    assert verdict["executability_proved"] and verdict["security_goal_proved"]


def test_receipt_rejects_candidate_change_source_change_and_unknown_result_schema(tmp_path):
    from sylph_tr.benchmark.host_contracts import HostContractStore
    store, result, _ = strict_unit_fixture(tmp_path)
    receipt = store.execution_receipt("job", result)
    assert store.validate_receipt("job", result, receipt)
    changed = deepcopy(result)
    changed["run_id"] = "other"
    assert not store.validate_receipt("job", changed, receipt)
    different_source = HostContractStore(store.root, store.registry, source_fingerprint="b" * 64)
    assert not different_source.validate_receipt("job", result, receipt)
    result["schema_version"] = "unknown"
    with pytest.raises(ValueError): store.execution_receipt("job", result)


@pytest.mark.parametrize("invalid", [None, [], "context"])
def test_malformed_registry_is_controlled_failure(tmp_path, invalid):
    from sylph_tr.benchmark.host_contracts import HostContractStore
    with pytest.raises(ValueError): HostContractStore(tmp_path, invalid)


@pytest.mark.parametrize("mutation", ["missing_source_fingerprint", "result_digest", "unknown_receipt_schema"])
def test_host_receipt_never_upgrades_unknown_execution_identity(tmp_path, mutation):
    store, result, _ = strict_unit_fixture(tmp_path)
    if mutation == "missing_source_fingerprint":
        store.source_fingerprint = "test-only"
        with pytest.raises(ValueError): store.execution_receipt("job", result)
    elif mutation == "result_digest":
        result["result_sha256"] = "0" * 64
        with pytest.raises(ValueError): store.execution_receipt("job", result)
    else:
        receipt = store.execution_receipt("job", result)
        receipt["schema_version"] = "legacy"
        assert store.validate_receipt("job", result, receipt) is False


@pytest.mark.parametrize("malformed_context", [[], "not-context", 1])
def test_verdict_malformed_out_of_band_context_fails_closed(tmp_path, malformed_context):
    from sylph_tr.benchmark.strict_verdict import evaluate_strict_verdict
    _, result, context = strict_unit_fixture(tmp_path)
    context["trusted_fidelity_evaluators"] = malformed_context
    assert evaluate_strict_verdict(result, **context)["accepted"] is False


def test_forged_rule_seal_recomputed_digest_cannot_hide_inner_tool_error(tmp_path):
    from sylph_tr.benchmark.strict_verdict import evaluate_strict_verdict
    from sylph_tr.hashing import canonical_sha256
    _, result, context = strict_unit_fixture(tmp_path)
    seal = result["rule_seal_report"]
    checkpoint = seal["checkpoints"][0]
    checkpoint["check"].update(status="tool_error", return_code=1)
    checkpoint["checkpoint_sha256"] = canonical_sha256({k: v for k, v in checkpoint.items() if k != "checkpoint_sha256"})
    seal["report_sha256"] = canonical_sha256({k: v for k, v in seal.items() if k != "report_sha256"})
    result["result_sha256"] = canonical_sha256({k: v for k, v in result.items() if k != "result_sha256"})
    assert evaluate_strict_verdict(result, **context)["accepted"] is False


def test_property_document_cannot_omit_source_event_mapping(tmp_path):
    from sylph_tr.benchmark.host_contracts import HostContractStore
    from sylph_tr.hashing import canonical_sha256
    task, _ = complete_host_task()
    task["property_ast"].pop("tamarin_action_fact_map")
    task["property_ast"]["property_ast_sha256"] = canonical_sha256({k: v for k, v in task["property_ast"].items() if k != "property_ast_sha256"})
    store = HostContractStore(tmp_path, {"schema_version": "sylph-tr.host-task-registry/1.0", "tasks": {"task": task}}, source_fingerprint="a" * 64)
    with pytest.raises(ValueError): store.freeze("job", "task", task)


def test_malformed_persisted_contract_cannot_raise_past_receipt_validation(tmp_path):
    store, result, _ = strict_unit_fixture(tmp_path)
    receipt = store.execution_receipt("job", result)
    (store.root / "contracts" / "job.json").write_text("[]")
    assert store.validate_receipt("job", result, receipt) is False


def test_proof_queue_context_must_return_a_boolean_validation_result(tmp_path):
    from sylph_tr.benchmark.strict_verdict import evaluate_strict_verdict
    _, result, context = strict_unit_fixture(tmp_path)
    class BadQueue:
        def validate_evidence(self, _manifest): return "verified"
    context["queue"] = BadQueue()
    assert evaluate_strict_verdict(result, **context)["accepted"] is False


@pytest.mark.parametrize("state", ["paused", "cancelled"])
def test_paused_or_cancelled_queue_cannot_be_strictly_accepted(tmp_path, state):
    from sylph_tr.benchmark.strict_verdict import evaluate_strict_verdict
    from sylph_tr.hashing import canonical_sha256
    _, result, context = strict_unit_fixture(tmp_path)
    result["proof_queue"]["state"] = state
    result["result_sha256"] = canonical_sha256({k: v for k, v in result.items() if k != "result_sha256"})
    answer = evaluate_strict_verdict(result, **context)
    assert answer["accepted"] is False
    assert answer["status"] != "awaiting_fidelity"


def test_outer_tool_error_cannot_contradict_conclusive_proof_evidence(tmp_path):
    from sylph_tr.benchmark.strict_verdict import evaluate_strict_verdict
    from sylph_tr.hashing import canonical_sha256
    _, result, context = strict_unit_fixture(tmp_path)
    result["status"] = "tool_error"
    result["result_sha256"] = canonical_sha256({k: v for k, v in result.items() if k != "result_sha256"})
    assert evaluate_strict_verdict(result, **context)["accepted"] is False


def test_truncated_seal_cannot_lie_about_number_of_actual_rules(tmp_path):
    from sylph_tr.benchmark.strict_verdict import evaluate_strict_verdict
    from sylph_tr.hashing import canonical_sha256
    _, result, context = strict_unit_fixture(tmp_path)
    seal = result["rule_seal_report"]
    seal["checkpoints"] = seal["checkpoints"][:1]
    seal["expected_rule_count"] = seal["sealed_rule_count"] = 1
    seal["report_sha256"] = canonical_sha256({k: v for k, v in seal.items() if k != "report_sha256"})
    result["result_sha256"] = canonical_sha256({k: v for k, v in result.items() if k != "result_sha256"})
    assert evaluate_strict_verdict(result, **context)["accepted"] is False


def test_valid_same_named_proof_of_weaker_formula_does_not_endorse_frozen_goal(tmp_path):
    from pathlib import Path
    from sylph_tr.benchmark.strict_verdict import evaluate_strict_verdict
    from sylph_tr.generation.tamarin_ast import render_tamarin_unit
    from sylph_tr.hashing import canonical_sha256
    _, result, context = strict_unit_fixture(tmp_path)
    prop = context["contract"]["property_ast"]["properties"][1]
    lemma = {"kind": "lemma", "name": prop["id"], "trace_quantifier": prop["trace_quantifier"], "attributes": [], "formula": prop["formula_ast"]}
    original = render_tamarin_unit(lemma)
    weaker = render_tamarin_unit({**lemma, "formula": {"kind": "boolean", "value": True}})
    model = Path(result["model_path"])
    source = model.read_text(encoding="utf-8")
    assert original in source
    model.write_text(source.replace(original, weaker), encoding="utf-8", newline="\n")
    digest = hashlib.sha256(model.read_bytes()).hexdigest()
    result["model_sha256"] = result["proof_queue"]["model_sha256"] = digest
    result["static_check"]["source_sha256"] = digest
    seal = result["rule_seal_report"]
    seal["model_sha256"] = digest
    for checkpoint in seal["checkpoints"]:
        checkpoint["full_context_sha256"] = checkpoint["check"]["source_sha256"] = digest
        checkpoint["checkpoint_sha256"] = canonical_sha256({k: v for k, v in checkpoint.items() if k != "checkpoint_sha256"})
    seal["report_sha256"] = canonical_sha256({k: v for k, v in seal.items() if k != "report_sha256"})
    result["result_sha256"] = canonical_sha256({k: v for k, v in result.items() if k != "result_sha256"})
    answer = evaluate_strict_verdict(result, **context)
    assert answer["status"] == "needs_revalidation"
    assert answer["security_goal_proved"] is False
