"""Pure, read-only projection of generation-workflow execution state.

This module never persists workflow state and never decides acceptance.  It
only projects artifacts already owned by the workflow, Tamarin, and the
obligation service into a stable public pipeline view.
"""

from __future__ import annotations

from typing import Any, Mapping

from sylph_tr.adequacy.api import certify_native_candidate
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.benchmark.call_evidence import (
    MODEL_CALL_EVIDENCE_SCHEMA,
    model_call_evidence_root,
    verify_model_call_record,
)
from sylph_tr.obligations.constraint_gates import layered_constraint_summary


def _canonical_hash(value: Any) -> str:
    return canonical_sha256(value)


def _text_hash(value: Any) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    return text_sha256(value)


def _passed(value: Any) -> bool | None:
    if not isinstance(value, Mapping) or "passed" not in value:
        return None
    return bool(value.get("passed"))


def _property_ast_hash(value: Any) -> tuple[str | None, bool]:
    """Validate the PropertyAST self-hash (computed before embedding itself)."""

    if not isinstance(value, Mapping) or not value:
        return None, True
    reported = value.get("property_ast_sha256")
    if not isinstance(reported, str):
        return _canonical_hash(value), True
    payload = {key: item for key, item in value.items() if key != "property_ast_sha256"}
    return reported, _canonical_hash(payload) == reported


def _paper_a_verifier_results(report: Any) -> dict[str, str]:
    verdicts: dict[str, str] = {}
    if not isinstance(report, Mapping):
        return verdicts
    for result in report.get("results", []):
        if not isinstance(result, Mapping):
            continue
        for stage in result.get("stages", []):
            if not isinstance(stage, Mapping):
                continue
            details = stage.get("details")
            obligations = (
                details.get("obligations", [])
                if isinstance(details, Mapping)
                else []
            )
            for obligation in obligations:
                if not isinstance(obligation, Mapping):
                    continue
                lemma = obligation.get("lemma")
                observed = obligation.get("observed")
                if isinstance(lemma, str) and isinstance(observed, str):
                    verdicts[lemma] = observed.lower()
    return verdicts


def workflow_paper_a_certification(
    result: Mapping[str, Any], input_packet: Mapping[str, Any]
) -> dict[str, Any] | None:
    """Independently recompute Paper A over Paper B's final native model.

    The independent requirement contract and source-bound Tamarin front-end
    attestation are both mandatory.  No generated DSL property is reused as
    the oracle.
    """

    contract = input_packet.get("semantic_adequacy_contract")
    if contract is None:
        return None
    requirement_text = input_packet.get("natural_language")
    source = result.get("model_spthy")
    verification = result.get("verification")
    if not (
        isinstance(contract, Mapping)
        and isinstance(requirement_text, str)
        and isinstance(source, str)
        and isinstance(verification, Mapping)
    ):
        return {
            "schema_version": "sylph-tr.paper-a-native-certification/1.0",
            "decision": "provenance_error",
            "accepted": False,
            "diagnostics": [{"code": "paper_a.workflow_artifact_missing"}],
        }
    return certify_native_candidate(
        requirement_text=requirement_text,
        contract=contract,
        source=source,
        tamarin_attestation=verification.get("tamarin_frontend_attestation"),
        verifier_results=_paper_a_verifier_results(verification),
        expected_source_sha256=(
            verification.get("model_sha256")
            if isinstance(verification.get("model_sha256"), str)
            else None
        ),
    )


def workflow_acceptance(
    result: Mapping[str, Any], input_packet: Mapping[str, Any]
) -> bool:
    """Validate the obligation certificate and all bound artifact hashes."""

    attempt = result.get("attempt")
    if not isinstance(attempt, Mapping):
        return False
    paper_a = workflow_paper_a_certification(result, input_packet)
    if paper_a is not None:
        if not (
            paper_a.get("accepted") is True
            and paper_a.get("decision") == "pass"
        ):
            return False
        reported = result.get("paper_a_certification")
        if (
            not isinstance(reported, Mapping)
            or reported.get("certification_sha256")
            != paper_a.get("certification_sha256")
        ):
            return False
    strict = result.get("strict_acceptance")
    if isinstance(strict, Mapping) and strict and strict.get("passed") is not True:
        return False
    gates = result.get("constraint_gates")
    reported_layered = result.get("layered_constraint_report")
    if not isinstance(gates, list) or not isinstance(reported_layered, Mapping):
        return False
    layered = layered_constraint_summary(gates)
    if not (
        layered["passed"]
        and reported_layered.get("passed") is True
        and reported_layered.get("report_sha256") == layered["report_sha256"]
        and layered.get("candidate_hash") == _text_hash(result.get("model_spthy"))
    ):
        return False
    certification = attempt.get("certification")
    if not (
        attempt.get("accepted") is True
        and isinstance(certification, Mapping)
        and certification.get("accepted") is True
        and not attempt.get("missing_leaf_obligations")
    ):
        return False
    artifacts = attempt.get("artifacts")
    if not isinstance(artifacts, Mapping):
        return False
    confirmed_ir = result.get("confirmed_ir")
    bound_ir = result.get("bound_ir")
    if not isinstance(bound_ir, Mapping) and isinstance(confirmed_ir, Mapping):
        bound_ir = {
            "source_packet": dict(input_packet),
            "source_packet_sha256": _canonical_hash(input_packet),
            "interpretation": dict(confirmed_ir),
        }
    expected = {
        "source_sha256": _text_hash(input_packet.get("natural_language")),
        "ir_sha256": _canonical_hash(bound_ir) if isinstance(bound_ir, Mapping) else None,
        "model_sha256": _text_hash(result.get("model_spthy")),
    }
    core_valid = bool(
        all(expected.values())
        and all(artifacts.get(key) == value for key, value in expected.items())
        and attempt.get("graph_hash") == result.get("graph_hash")
    )
    if not core_valid:
        return False
    bindings = result.get("artifact_bindings")
    if not isinstance(bindings, Mapping):
        return True  # backward-compatible certificates retain the original three bindings
    compiler = result.get("compiler_report") if isinstance(result.get("compiler_report"), Mapping) else {}
    retrieval = result.get("retrieval") if isinstance(result.get("retrieval"), Mapping) else {}
    rag = result.get("rag_evidence") if isinstance(result.get("rag_evidence"), Mapping) else {}
    verification = result.get("verification")
    property_ast_hash, property_ast_hash_valid = _property_ast_hash(
        result.get("property_ast")
    )
    if not property_ast_hash_valid:
        return False
    if isinstance(verification, Mapping) and verification.get("model_sha256") is not None:
        if verification.get("model_sha256") != expected["model_sha256"]:
            return False
    extended = {
        "input_sha256": _canonical_hash(input_packet),
        "source_sha256": expected["source_sha256"],
        "requirement_analysis_sha256": _canonical_hash(result.get("requirement_analysis")) if isinstance(result.get("requirement_analysis"), Mapping) and result.get("requirement_analysis") else None,
        "protocol_intent_sha256": _canonical_hash(result.get("protocol_intent")) if isinstance(result.get("protocol_intent"), Mapping) and result.get("protocol_intent") else None,
        "protocol_dsl_sha256": _canonical_hash(result.get("protocol_dsl")) if isinstance(result.get("protocol_dsl"), Mapping) and result.get("protocol_dsl") else None,
        "tamarin_plan_sha256": _canonical_hash(result.get("tamarin_plan")) if isinstance(result.get("tamarin_plan"), Mapping) and result.get("tamarin_plan") else None,
        "rule_ast_sha256": _canonical_hash(result.get("rule_ast")) if isinstance(result.get("rule_ast"), Mapping) and result.get("rule_ast") else None,
        "property_ast_sha256": property_ast_hash,
        "model_sha256": expected["model_sha256"],
        "verification_report_sha256": _canonical_hash(verification) if isinstance(verification, Mapping) else None,
        "rag_corpus_hash": retrieval.get("corpus_hash"),
        "knowledge_graph_hash": rag.get("knowledge_graph_hash") or retrieval.get("graph_hash") or (retrieval.get("graph", {}).get("graph_hash") if isinstance(retrieval.get("graph"), Mapping) else None),
        "protocol_semantic_graph_hash": rag.get("protocol_semantic_graph_hash"),
        "obligation_graph_hash": attempt.get("graph_hash"),
        "model_call_evidence_root_sha256": result.get(
            "model_call_evidence_root_sha256"
        ),
        "paper_a_certification_sha256": (
            paper_a.get("certification_sha256")
            if paper_a is not None
            else None
        ),
    }
    # Compiler-owned hashes are an independent drift check, not an alternative truth.
    compiler_keys = {
        "tamarin_plan_sha256": "plan_sha256",
        "rule_ast_sha256": "rule_ast_sha256",
        "property_ast_sha256": "property_ast_sha256",
        "model_sha256": "model_sha256",
        "protocol_dsl_sha256": "dsl_sha256",
    }
    for key, compiler_key in compiler_keys.items():
        reported = compiler.get(compiler_key)
        if reported is not None and extended.get(key) != reported:
            return False
    if not all(bindings.get(key) == value for key, value in extended.items()):
        return False

    # Artifact bindings created before stage one remain readable.  New evidence
    # certificates fail closed on any record/root/chain drift.
    if result.get("model_call_evidence_schema_version") != "2.0":
        return True
    records = result.get("model_call_records")
    if not isinstance(records, list) or not records:
        return False
    provider_records = [
        row
        for row in records
        if isinstance(row, Mapping) and row.get("provider_called") is not False
    ]
    if not provider_records or not all(
        row.get("schema_version") == MODEL_CALL_EVIDENCE_SCHEMA
        and verify_model_call_record(row)
        for row in provider_records
    ):
        return False
    evidence_root = model_call_evidence_root(provider_records)
    if not (
        result.get("model_call_evidence_root_sha256") == evidence_root
        and bindings.get("model_call_evidence_root_sha256") == evidence_root
    ):
        return False
    chain = result.get("certificate_evidence_chain")
    if not isinstance(chain, Mapping):
        return False
    expected_chain = {
        "schema_version": "sylph-tr.certificate-evidence-chain/1.0",
        "workflow_id": result.get("workflow_id"),
        "round": result.get("round_index"),
        "attempt_id": attempt.get("attempt_id"),
        "graph_hash": attempt.get("graph_hash"),
        "artifact_bindings_sha256": _canonical_hash(bindings),
        "model_call_evidence_root_sha256": evidence_root,
        "verification_report_sha256": extended["verification_report_sha256"],
    }
    return bool(
        dict(chain) == expected_chain
        and result.get("artifact_bindings_sha256")
        == expected_chain["artifact_bindings_sha256"]
        and result.get("certificate_evidence_chain_sha256")
        == _canonical_hash(expected_chain)
    )


def _verification_outcome(report: Any) -> str | None:
    if not isinstance(report, Mapping):
        return None
    observed: list[str] = []
    diagnostics: list[str] = []
    results = report.get("results")
    if isinstance(results, list):
        for row in results:
            if not isinstance(row, Mapping):
                continue
            stages = row.get("stages")
            if not isinstance(stages, list):
                continue
            for stage in stages:
                if not isinstance(stage, Mapping):
                    continue
                details = stage.get("details")
                if stage.get("diagnostic"):
                    diagnostics.append(str(stage["diagnostic"]))
                obligations = details.get("obligations") if isinstance(details, Mapping) else None
                if isinstance(obligations, list):
                    observed.extend(
                        str(item.get("observed"))
                        for item in obligations
                        if isinstance(item, Mapping) and item.get("observed")
                    )
                    diagnostics.extend(
                        str(item.get("diagnostic"))
                        for item in obligations
                        if isinstance(item, Mapping) and item.get("diagnostic")
                    )
                if stage.get("observed_status"):
                    observed.append(str(stage["observed_status"]))
                elif stage.get("outcome"):
                    observed.append(str(stage["outcome"]))
    diagnostic_text = "\n".join(
        [*(str(report.get(field, "")) for field in ("message", "stdout", "stderr")), *diagnostics]
    ).lower()
    lowered = {item.lower().replace("_", " ") for item in observed}
    if "parse error" in diagnostic_text or "unexpected" in diagnostic_text and "line" in diagnostic_text:
        return "parse_error"
    if "wellformedness" in diagnostic_text or "well-formedness" in diagnostic_text:
        return "wellformedness_error"
    if any("timeout" in item for item in lowered):
        return "timeout"
    if any("parse" in item or "syntax error" in item for item in lowered):
        return "parse_error"
    if any("falsified" in item for item in lowered):
        return "falsified"
    if any("falsified" in item for item in lowered) or "falsified" in diagnostic_text:
        return "falsified"
    if "timed out" in diagnostic_text or "timeout" in diagnostic_text:
        return "timeout"
    if "no such file" in diagnostic_text or "not found" in diagnostic_text:
        return "dependency_unavailable"
    if any("tool error" in item for item in lowered):
        return "tool_error"
    if any(item in {"unknown", "error"} for item in lowered):
        return "unknown"
    if report.get("return_code") == 0 and observed:
        return "verified"
    if report.get("return_code") not in {0, None}:
        return "tool_error"
    return "unknown"


def _stage(
    stage_id: str,
    owner: str,
    status: str,
    evidence_fields: list[str],
    artifacts: list[str],
) -> dict[str, Any]:
    return {
        "id": stage_id,
        "owner": owner,
        "status": status,
        "evidence_fields": evidence_fields,
        "artifacts": artifacts,
    }


def project_generation_pipeline(
    *,
    workflow_id: str,
    state: str,
    input_packet: Mapping[str, Any],
    result: Mapping[str, Any] | None,
    error: str | None = None,
) -> dict[str, Any]:
    """Return the stable public projection without creating a second truth."""

    data: Mapping[str, Any] = result or {}
    terminal = state in {
        "succeeded",
        "rejected",
        "failed",
        "cancelled",
        "interrupted",
    }
    accepted = workflow_acceptance(data, input_packet)
    public_state = "failed" if state == "interrupted" else state
    if public_state not in {
        "queued",
        "running",
        "cancelling",
        "cancelled",
        "succeeded",
        "rejected",
        "failed",
    }:
        public_state = "failed" if terminal else "running"

    requirement_passed = _passed(data.get("requirement_validation"))
    ir_passed = _passed(data.get("ir_validation"))
    plan_passed = _passed(data.get("tamarin_plan_validation"))
    intent_passed = _passed(data.get("protocol_intent_validation"))
    dsl_passed = _passed(data.get("dsl_validation"))
    compiler_passed = _passed(data.get("compiler_report"))
    gate_passed = _passed(data.get("constraint_report"))
    current = str(data.get("current_node", "initialize"))
    execution_events = [
        dict(row)
        for row in data.get("execution_events", [])
        if isinstance(row, Mapping) and isinstance(row.get("node"), str)
    ]
    node_events: dict[str, list[dict[str, Any]]] = {}
    for event in execution_events:
        node_events.setdefault(str(event["node"]), []).append(event)

    def artifact_present(name: str) -> bool:
        value = data.get(name)
        return bool(value) if isinstance(value, (Mapping, list, str)) else value is not None

    def status_for(
        output: str,
        *,
        passed: bool | None = None,
        execution_nodes: tuple[str, ...] = (),
        blocked: bool = False,
    ) -> str:
        events = [event for node in execution_nodes for event in node_events.get(node, [])]
        if any(event.get("status") == "failed" for event in events):
            return "failed"
        if passed is False:
            return "failed"
        if any(event.get("status") == "completed" for event in events) and artifact_present(output):
            return "completed"
        if any(event.get("status") == "running" for event in events) or current in execution_nodes and not terminal:
            return "active"
        if blocked or terminal:
            return "blocked"
        return "pending"

    requirement_status = status_for(
        "requirement_analysis",
        passed=requirement_passed,
        execution_nodes=("requirement_analysis",),
    )
    retrieval_status = status_for(
        "retrieval",
        execution_nodes=("retrieve",),
        blocked=requirement_passed is False,
    )
    ir_status = status_for(
        "confirmed_ir",
        passed=ir_passed,
        execution_nodes=("generate",),
        blocked=requirement_passed is False,
    )
    plan_status = status_for(
        "tamarin_plan",
        passed=plan_passed,
        execution_nodes=("generate",),
        blocked=requirement_passed is False or ir_passed is False,
    )
    intent_status = status_for(
        "protocol_intent",
        passed=intent_passed,
        execution_nodes=("generate",),
        blocked=requirement_passed is False,
    )
    dsl_status = status_for(
        "protocol_dsl",
        passed=dsl_passed,
        execution_nodes=("generate",),
        blocked=intent_passed is False,
    )
    compiler_status = status_for(
        "compiler_report",
        passed=compiler_passed,
        execution_nodes=("generate",),
        blocked=dsl_passed is False,
    )
    generation_status = status_for(
        "model_spthy",
        execution_nodes=("generate",),
        blocked=requirement_passed is False or ir_passed is False or plan_passed is False,
    )
    constraint_status = status_for(
        "constraint_report",
        passed=gate_passed,
        execution_nodes=("constraint_gate",),
        blocked=not artifact_present("model_spthy"),
    )
    verification_status = status_for(
        "verification",
        execution_nodes=("check",),
        blocked=gate_passed is False,
    )
    closure_status = status_for(
        "attempt",
        execution_nodes=("audit",),
        blocked=not artifact_present("verification"),
    )
    repair_status = (
        "completed"
        if any(event.get("status") == "completed" for event in node_events.get("repair", []))
        else ("active" if current == "repair" and not terminal else "skipped" if terminal else "pending")
    )

    retrieval = data.get("retrieval") if isinstance(data.get("retrieval"), Mapping) else {}
    ir_validation = data.get("ir_validation") if isinstance(data.get("ir_validation"), Mapping) else {}
    plan_validation = data.get("tamarin_plan_validation") if isinstance(data.get("tamarin_plan_validation"), Mapping) else {}
    attempt = data.get("attempt") if isinstance(data.get("attempt"), Mapping) else {}
    graph_hash = attempt.get("graph_hash") or data.get("graph_hash")
    input_hash = _canonical_hash(input_packet)
    model_hash = _text_hash(data.get("model_spthy"))
    terminal_reason = str(data.get("terminal_reason") or error or "")
    if state == "succeeded" and not accepted:
        public_state = "rejected"
        terminal_reason = terminal_reason or "obligation service did not certify C_sys"
    verification_outcome = _verification_outcome(data.get("verification"))
    if accepted and state == "succeeded":
        verification_outcome = "accepted"
    elif gate_passed is False and not artifact_present("verification"):
        verification_outcome = "constraint_rejected"

    return {
        "schema_version": "1.0",
        "pipeline_id": workflow_id,
        "state": public_state,
        "current_stage": "terminal" if terminal else current,
        "accepted": accepted,
        "terminal_reason": terminal_reason,
        "verification_outcome": verification_outcome,
        "execution_events": execution_events,
        "constraint_gates": [
            dict(gate) for gate in data.get("constraint_gates", [])
            if isinstance(gate, Mapping)
        ],
        "layered_constraint_report": (
            dict(data.get("layered_constraint_report", {}))
            if isinstance(data.get("layered_constraint_report"), Mapping)
            else {}
        ),
        "stages": [
            _stage("intake", "generation-workflow", "completed", ["input"], ["input_sha256"]),
            _stage("requirement_analysis", "generation-workflow", requirement_status, ["requirement_analysis", "requirement_validation"], ["requirement_analysis_sha256"]),
            _stage("design_retrieve", "rag", retrieval_status, ["retrieval", "rag_evidence", "retrieval_history"], ["rag_corpus_hash", "knowledge_graph_hash", "rag_context_sha256"]),
            _stage("protocol_intent", "llm-proposer", intent_status, ["protocol_intent", "protocol_intent_validation"], ["protocol_intent_sha256"]),
            _stage("protocol_dsl", "llm-proposer", dsl_status, ["protocol_dsl", "dsl_validation"], ["protocol_dsl_sha256"]),
            _stage("dsl_constraint_gate", "typed-dsl-validator", dsl_status, ["dsl_validation", "knowledge_flow", "state_lifecycle"], ["protocol_dsl_sha256"]),
            _stage("deterministic_compile", "typed-dsl-compiler", compiler_status, ["tamarin_plan", "rule_ast", "property_ast", "compiler_report"], ["tamarin_plan_sha256", "rule_ast_sha256", "property_ast_sha256"]),
            _stage("source_constraint_gate", "constraint-gate", constraint_status, ["model_spthy", "constraint_report", "constraint_history"], ["model_sha256", "protocol_dsl_sha256"]),
            _stage("tamarin_check", "tamarin", verification_status, ["verification", "targeted_verification"], ["model_sha256"]),
            _stage("audit", "generation-workflow", closure_status, ["attempt", "proof_state"], ["obligation_graph_hash"]),
            _stage("cegis_repair", "constrained-repair", repair_status, ["cegis", "repair_history", "search_dag"], ["model_sha256"]),
            _stage("obligation_closure", "obligation-service", closure_status, ["attempt", "attempt_ids"], ["obligation_graph_hash"]),
            _stage("terminal", "obligation-service", "completed" if terminal else "pending", ["accepted", "terminal_reason"], ["obligation_graph_hash"]),
        ],
        "artifacts": {
            "input_sha256": input_hash,
            "rag_corpus_hash": retrieval.get("corpus_hash"),
            "knowledge_graph_hash": retrieval.get("graph_hash") or (retrieval.get("graph", {}).get("graph_hash") if isinstance(retrieval.get("graph"), Mapping) else None),
            "requirement_analysis_sha256": (
                data.get("requirement_validation", {}).get("requirement_analysis_sha256")
                if isinstance(data.get("requirement_validation"), Mapping)
                else None
            ),
            "protocol_ir_sha256": ir_validation.get("protocol_ir_sha256") or (_canonical_hash(data["confirmed_ir"]) if isinstance(data.get("confirmed_ir"), Mapping) else None),
            "tamarin_plan_sha256": plan_validation.get("tamarin_plan_sha256") or (
                data.get("compiler_report", {}).get("plan_sha256")
                if isinstance(data.get("compiler_report"), Mapping)
                else None
            ),
            "protocol_intent_sha256": (
                data.get("protocol_intent_validation", {}).get("protocol_intent_sha256")
                if isinstance(data.get("protocol_intent_validation"), Mapping)
                else None
            ),
            "protocol_dsl_sha256": (
                data.get("dsl_validation", {}).get("protocol_dsl_sha256")
                if isinstance(data.get("dsl_validation"), Mapping)
                else None
            ),
            "rule_ast_sha256": (
                data.get("compiler_report", {}).get("rule_ast_sha256")
                if isinstance(data.get("compiler_report"), Mapping)
                else None
            ),
            "property_ast_sha256": (
                data.get("compiler_report", {}).get("property_ast_sha256")
                if isinstance(data.get("compiler_report"), Mapping)
                else None
            ),
            "rag_context_sha256": (
                data.get("rag_evidence", {}).get("context_sha256")
                if isinstance(data.get("rag_evidence"), Mapping)
                else None
            ),
            "model_sha256": model_hash,
            "protocol_semantic_graph_sha256": (
                data.get("rag_evidence", {}).get("protocol_semantic_graph_hash")
                if isinstance(data.get("rag_evidence"), Mapping)
                else None
            ),
            "verification_report_sha256": (
                _canonical_hash(data.get("verification"))
                if isinstance(data.get("verification"), Mapping)
                else None
            ),
            "obligation_graph_hash": graph_hash,
        },
        "links": {
            "self": f"/api/generation-workflows/{workflow_id}",
            "obligation_attempts": [
                f"/api/obligation-attempts/{attempt_id}"
                for attempt_id in data.get("attempt_ids", [])
                if isinstance(attempt_id, str)
            ],
        },
        "truth_owners": {
            "execution": "generation-workflow",
            "retrieval": "rag",
            "protocol_design": "llm-proposer",
            "candidate_generation": "typed-dsl-compiler",
            "constraints": "constraint-gate",
            "verification": "tamarin",
            "acceptance": "obligation-service",
            "search": "vost-search-store",
        },
    }


__all__ = [
    "project_generation_pipeline",
    "workflow_acceptance",
    "workflow_paper_a_certification",
]
