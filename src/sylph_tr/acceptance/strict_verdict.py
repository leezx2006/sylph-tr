"""Single public strict-verdict authority, distinct from execution completion.

Adapters supply out-of-band host context. Candidate dictionaries, self-reported
booleans and legacy signatures alone confer no authority. Fixed symbolic model
verification is not a standard-conformance or computational-security claim.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
import hashlib
from pathlib import Path
import re
from typing import Any, Mapping

from sylph_tr.hashing import canonical_sha256
from sylph_tr.acceptance.host_contracts import CONTRACT_SCHEMA
from sylph_tr.acceptance.host_contracts import POLICY_VERSION
from sylph_tr.acceptance.host_contracts import required_targets
from sylph_tr.acceptance.host_contracts import validate_compiled_property_document
from sylph_tr.acceptance.host_contracts import validate_execution_result

ENDPOINTS = ("semantic_fidelity_passed", "executability_proved", "security_goal_proved")


def verdict(status="needs_revalidation", *, proof_status="unverified", reason="host evidence unavailable", **endpoints):
    accepted = status == "accepted"
    return {"schema_version": POLICY_VERSION, "status": status, "accepted": accepted,
            "proof_status": proof_status, **{k: endpoints.get(k) is True for k in ENDPOINTS},
            "reason": reason, "scope": "fixed symbolic model and frozen host task; reviewer and host are in the TCB"}


def strict_review_binding(contract: Mapping, result: Mapping) -> dict:
    """Public review material, not an authorization or signing operation."""
    return {"schema_version": "sylph-tr.strict-fidelity-review/1.0",
            "workflow_id": contract["workflow_id"], "task_id": contract["task_id"],
            "candidate_id": result["run_id"], "contract_sha256": canonical_sha256(contract),
            "model_sha256": result["model_sha256"],
            "property_ast_sha256": contract["property_ast_sha256"],
            "proof_report_sha256": canonical_sha256(result["proof_queue"]),
            "review_scope": deepcopy(contract["review_scope"]), "interpretation_reviewed": True}


def verified_model_bytes(result: Mapping, model_root: Path) -> bytes:
    path = Path(result["model_path"])
    expected = (model_root / str(result["run_id"]) / "model.spthy").resolve()
    if path.is_symlink() or path.resolve() != expected or not expected.is_relative_to(model_root.resolve()):
        raise ValueError("publication path is not the host candidate path")
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != result["model_sha256"]:
        raise ValueError("published model bytes changed after verification")
    return raw


def _model_surface_identity(raw: bytes, properties: list[Mapping]) -> list[str]:
    """Bind this compiler's exact lemma surface; not arbitrary source equivalence."""
    from sylph_tr.compiler.tamarin_ast import render_tamarin_unit
    from sylph_tr.verification.tamarin_surface_parser import parse_tamarin_surface
    source = raw.decode("utf-8")
    literal_or_comment = re.compile(r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"|//[^\r\n]*|/\*[\s\S]*?\*/")
    uncommented = literal_or_comment.sub(lambda match: match.group(0) if match.group(0).startswith(("'", '"')) else "", source)
    for prop in properties:
        expected = render_tamarin_unit({"kind": "lemma", "name": prop["id"], "trace_quantifier": prop["trace_quantifier"],
                                        "attributes": [], "formula": prop["formula_ast"]})
        declarations = list(re.finditer(rf"(?m)^[ \t]*lemma[ \t]+{re.escape(prop['id'])}\b", uncommented))
        if len(declarations) != 1 or not uncommented[declarations[0].start():].lstrip().startswith(expected):
            raise ValueError("actual model lemma differs from frozen formula or is duplicated")
    return [row["name"] for row in parse_tamarin_surface(uncommented)["rules"]]


def evaluate_strict_verdict(result: Mapping, *, contract: Mapping | None = None,
                            receipt_valid=False, queue=None, model_root: Path | None = None,
                            trusted_fidelity_evaluators=None, benchmark_isolation=None):
    """Rebuild all three endpoints using authenticated, task-bound evidence."""
    if not isinstance(contract, Mapping) or contract.get("schema_version") != CONTRACT_SCHEMA or receipt_valid is not True:
        return verdict()
    try:
        validate_execution_result(result)
        if contract.get("acceptance_policy_version") != POLICY_VERSION:
            raise ValueError("unknown frozen acceptance policy")
        frozen_properties = contract["property_ast"]["properties"]
        targets = validate_compiled_property_document(contract["property_ast"])
        if targets != contract.get("required_lemmas"):
            raise ValueError("frozen target list contradicts Property AST")
        from sylph_tr.acceptance.candidate_property_binding import bind_property_documents
        binding = bind_property_documents(contract["property_ast"], result.get("property_ast"))
        if ("candidate_property_binding" in result
                and result["candidate_property_binding"] != binding):
            raise ValueError("candidate property binding report is inconsistent")
        properties = result["property_ast"]["properties"]
        if canonical_sha256(frozen_properties) != contract["property_ast_sha256"]:
            raise ValueError("frozen properties changed")
        manifest = result["proof_queue"]
        if queue is None or queue.validate_evidence(manifest) is not True:
            raise ValueError("proof queue evidence invalid or stale")
        if manifest.get("state") in {"paused", "cancelled"}:
            return verdict("rejected", proof_status=manifest["state"], reason="proof queue is paused or cancelled")
        if manifest["properties"] != properties or manifest["model_sha256"] != result["model_sha256"]:
            raise ValueError("proof report belongs to another task or model")
        if model_root is None:
            raise ValueError("host publication root missing")
        actual_rules = _model_surface_identity(verified_model_bytes(result, model_root), properties)
        ir = result["typed_action_ir"]
        if (ir.get("schema_version") != "sylph-tr.typed-action-ir/1.0"
                or ir.get("typed_action_ir_sha256") != canonical_sha256({k: v for k, v in ir.items() if k != "typed_action_ir_sha256"})):
            raise ValueError("typed IR schema or actual content digest mismatch")
        from sylph_tr.generation.planning.semantic_action_plan import validate_requirement_environment
        normalized_requirement = validate_requirement_environment(contract["requirement_environment"]).normalized
        if ir["requirement_sha256"] != canonical_sha256(normalized_requirement):
            raise ValueError("Requirement AST differs from frozen task")
        from sylph_tr.verification.checker import CheckStatus, classify_result
        static = result["static_check"]
        if (static.get("status") != "passed" or type(static.get("return_code")) is not int
                or static["return_code"] != 0 or static.get("output_truncated", False)
                or static.get("source_sha256") != result["model_sha256"]
                or static.get("syntax_ok") is not True or static.get("wellformed_ok") is not True
                or classify_result(0, static["stdout"], static["stderr"])[0] != CheckStatus.PASSED):
            raise ValueError("static checker evidence not conclusive")
        seals = result["rule_seal_report"]
        if (seals.get("schema_version") != "sylph-tr.rule-seal-report/1.0" or seals.get("passed") is not True
                or seals.get("status") != "sealed" or seals.get("tamarin_invoked") is not True
                or seals.get("model_sha256") != result["model_sha256"]
                or seals.get("report_sha256") != canonical_sha256({k: v for k, v in seals.items() if k != "report_sha256"})):
            raise ValueError("Rule Seal not passed")
        checkpoints = seals.get("checkpoints")
        count = seals.get("expected_rule_count")
        if (type(count) is not int or count < 1 or seals.get("sealed_rule_count") != count
                or not isinstance(checkpoints, list) or len(checkpoints) != count
                or seals.get("first_rejection") is not None):
            raise ValueError("Rule Seal coverage incomplete")
        if [row.get("rule_name") for row in checkpoints] != actual_rules:
            raise ValueError("Rule Seal does not cover the actual model rule sequence")
        seen_rules = set()
        for index, checkpoint in enumerate(checkpoints, 1):
            check = checkpoint["check"]
            source_hash = checkpoint.get("prefix_sha256", checkpoint.get("full_context_sha256"))
            if (checkpoint.get("index") != index or checkpoint.get("accepted") is not True
                    or not isinstance(checkpoint.get("rule_name"), str) or checkpoint["rule_name"] in seen_rules
                    or checkpoint.get("checkpoint_sha256") != canonical_sha256({k: v for k, v in checkpoint.items() if k != "checkpoint_sha256"})
                    or check.get("source_sha256") != source_hash or check.get("status") != "passed"
                    or check.get("return_code") != 0 or type(check.get("return_code")) is not int
                    or check.get("syntax_ok") is not True or check.get("wellformed_ok") is not True
                    or check.get("output_truncated", False)
                    or classify_result(0, check["stdout"], check["stderr"])[0] != CheckStatus.PASSED):
                raise ValueError("Rule Seal checkpoint evidence is inconsistent")
            seen_rules.add(checkpoint["rule_name"])
        rows = manifest["lemmas"]
        indexed = {row["lemma"]: row for row in rows}
        if len(indexed) != len(rows) or set(indexed) != {row["lemma"] for row in targets}:
            raise ValueError("proof target coverage mismatch")
        for target in targets:
            if indexed[target["lemma"]]["trace_quantifier"] != target["trace_quantifier"]:
                raise ValueError("proof quantifier mismatch")
        endpoints = {"executability_proved": all(indexed[t["lemma"]]["state"] == "verified" for t in targets if t["kind"] == "executability"),
                     "security_goal_proved": all(indexed[t["lemma"]]["state"] == "verified" for t in targets if t["kind"] == "security_goal")}
        states = {row["state"] for row in rows}
        if states == {"verified"} and (manifest.get("state") != "verified"
                or result.get("status") not in {"verified", "semantic_fidelity_required", "experimental_refinement_required"}):
            raise ValueError("aggregate execution status contradicts verified proof rows")
        proof_status = next((s for s in ("tool_error", "timeout", "unknown", "falsified", "cancelled", "paused", "pending", "running") if s in states),
                            "verified" if states == {"verified"} else "unverified")
        from sylph_tr.runtime.workflow.semantic_action_pipeline import validate_semantic_action_fidelity_evidence
        binding = {"requirement_sha256": ir["requirement_sha256"],
                   "semantic_action_plan_sha256": ir["semantic_action_plan_sha256"],
                   "typed_action_ir_sha256": ir["typed_action_ir_sha256"], "model_sha256": result["model_sha256"]}
        doc = result.get("document_contract_check")
        if isinstance(doc, Mapping):
            binding.update({k: doc[k] for k in ("document_contract_sha256", "source_sha256") if k in doc})
        evidence = result.get("strict_fidelity_evidence")
        review = result.get("strict_fidelity_review")
        fidelity = (isinstance(evidence, Mapping) and review == strict_review_binding(contract, result)
                    and evidence.get("evaluation_report_sha256") == canonical_sha256(review)
                    and validate_semantic_action_fidelity_evidence(evidence, binding=binding,
                        trusted_evaluators=trusted_fidelity_evaluators)["passed"] is True)
        endpoints["semantic_fidelity_passed"] = bool(fidelity)
        if result.get("certification_blockers"):
            return verdict("rejected", proof_status=proof_status, reason="unmet certification blockers", **endpoints)
        if contract.get("benchmark_mode") is True and (not isinstance(benchmark_isolation, Mapping) or benchmark_isolation.get("passed") is not True):
            return verdict("rejected", proof_status=proof_status, reason="benchmark isolation unverified", **endpoints)
        if endpoints["executability_proved"] and endpoints["security_goal_proved"]:
            return verdict("accepted" if fidelity else "awaiting_fidelity", proof_status="verified",
                           reason="complete bound evidence" if fidelity else "allowlisted candidate and proof-bound review required", **endpoints)
        return verdict("rejected", proof_status=proof_status, reason="frozen proof obligations incomplete or disproved", **endpoints)
    except (ValueError, KeyError, TypeError, OSError, AttributeError) as exc:
        return verdict(reason=f"needs_revalidation: {exc}")


def public_projection(body: Mapping, authoritative_verdict: Mapping | None = None) -> dict:
    """Use on detail/list/export; never mutates persisted historical evidence."""
    output = deepcopy(dict(body))
    current = dict(authoritative_verdict) if authoritative_verdict is not None else verdict()
    output["execution_state"] = body.get("state", body.get("execution_state", "unknown"))
    output["unified_verdict"] = current
    output["proof_status"] = current["proof_status"]
    output["strict_acceptance"] = {"schema_version": POLICY_VERSION, "passed": current["accepted"], "status": current["status"]}
    for key in ("accepted", *ENDPOINTS):
        output[key] = current[key]
    for name in ("pipeline", "generation_pipeline"):
        if isinstance(output.get(name), dict):
            output[name]["accepted"] = current["accepted"]
            output[name]["unified_verdict"] = current
    return output


def guarded_public_dict(method):
    """Small adapter shared by the five existing Job payloads."""
    def wrapped(self):
        provider = getattr(self, "_host_verdict_provider", None)
        current = provider(self) if callable(provider) else None
        body = method(self)
        body["state"] = self.state
        return public_projection(body, current)
    return wrapped


@dataclass(frozen=True)
class HostAcceptanceContext:
    """Privileged Python configuration, never deserialized from candidate JSON.

    The owner can issue execution receipts but cannot forge an independently
    allowlisted fidelity review. No new reviewer or signing key is created here.
    """
    contract_store: Any
    workflow_id: str
    queue: Any
    model_root: Path
    trusted_fidelity_evaluators: Mapping | None = None
    benchmark_isolation: Mapping | None = None

    def evaluate(self, result: Mapping) -> dict:
        from sylph_tr.acceptance.host_contracts import HostContractStore
        if not isinstance(self.contract_store, HostContractStore):
            return verdict(reason="host contract store is not a configured authority")
        try:
            contract = self.contract_store.load(self.workflow_id)
            receipt = self.contract_store.execution_receipt(self.workflow_id, result)
            verified = self.contract_store.validate_receipt(self.workflow_id, result, receipt)
            return evaluate_strict_verdict(result, contract=contract, receipt_valid=verified,
                queue=self.queue, model_root=self.model_root, trusted_fidelity_evaluators=self.trusted_fidelity_evaluators,
                benchmark_isolation=self.benchmark_isolation)
        except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
            return verdict(reason=f"host finalization requires revalidation: {exc}")


def finalize_result_acceptance(body: Mapping, *, host_context: HostAcceptanceContext | None = None) -> dict:
    """Shared standalone/CLI/experiment gate, with legacy proof diagnostics kept.

    This does not re-run proofs or change model/queue identity. The top-level
    proof endpoints remain available to search/repair logic; only this core's
    accepted/strict_acceptance/unified_verdict authorizes strict success.
    """
    material = deepcopy(dict(body))
    current = host_context.evaluate(material) if isinstance(host_context, HostAcceptanceContext) else verdict()
    diagnostics = material.get("proof_diagnostics")
    if not isinstance(diagnostics, Mapping):
        diagnostics = {key: material.get(key) is True for key in ENDPOINTS}
    material["proof_diagnostics"] = dict(diagnostics)
    material["accepted"] = current["accepted"]
    material["unified_verdict"] = current
    material["strict_acceptance"] = {"schema_version": POLICY_VERSION, "passed": current["accepted"], "status": current["status"]}
    material["strict_success_definition"] = "host-authenticated frozen task + current bound proof queue + allowlisted candidate/proof review + required isolation"
    material.pop("result_sha256", None)
    return {**material, "result_sha256": canonical_sha256(material)}
