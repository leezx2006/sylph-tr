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
MODELING_FIELDS = ("modeling_accepted", "modeling_status", "modeling_reason", "analysis_complete", "attack_found")


def verdict(status="needs_revalidation", *, proof_status="unverified", reason="host evidence unavailable",
            modeling_accepted=False, modeling_status="needs_revalidation", modeling_reason="current source-bound modeling evidence unavailable",
            analysis_complete=False, attack_found=False, **endpoints):
    accepted = status == "accepted"
    return {"schema_version": POLICY_VERSION, "status": status, "accepted": accepted,
            "proof_status": proof_status, **{k: endpoints.get(k) is True for k in ENDPOINTS},
            "reason": reason, "modeling_accepted": modeling_accepted is True,
            "modeling_status": modeling_status, "modeling_reason": modeling_reason,
            "analysis_complete": analysis_complete is True, "attack_found": attack_found is True,
            "scope": "fixed symbolic model and frozen host task; reviewer and host are in the TCB"}


def _modeling_contract_check(contract: Mapping, result: Mapping) -> tuple[bool, str]:
    """Recheck declared source obligations against this compiler's actual outputs.

    This is an implementation replay and source-location check, not a proof that
    the contract exhausts the source. The separately checked signed review is
    still mandatory. A missing historical mode/document never gets inferred.
    """
    if contract.get("task_mode") != "model_existing":
        return False, "model_existing was not frozen by the host"
    try:
        from sylph_tr.requirements.protocol_document_contract import validate_document_contract, check_document_obligations
        from sylph_tr.compiler.semantic_action_compilation import compile_semantic_action_plan
        document = validate_document_contract(contract.get("document_contract"), source_text=contract["natural_language"])
        if (document["task_mode"] != "model_existing" or result.get("task_mode") != "model_existing"
                or document["protocol_id"] != contract["requirement_environment"]["protocol_id"]):
            raise ValueError("candidate task mode or document identity differs from frozen host contract")
        projection = compile_semantic_action_plan(result["semantic_action_plan"], contract["requirement_environment"])
        artifacts = {"requirement_environment": contract["requirement_environment"],
                     "semantic_action_plan": result["semantic_action_plan"],
                     "protocol_dsl": projection["protocol_dsl"], "typed_action_ir": projection["typed_action_ir"]}
        from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment
        artifacts["requirement_environment"] = dict(validate_requirement_environment(artifacts["requirement_environment"]).normalized)
        # Artifacts cross a JSON persistence boundary: internal tuples become
        # arrays. Compare the established JSON identity, not Python containers.
        # This is content equality only; receipt/queue/review authentication is
        # still independently required by evaluate_strict_verdict.
        if (any(canonical_sha256(result.get(field)) != canonical_sha256(artifacts[field])
                for field in ("requirement_environment", "typed_action_ir", "protocol_dsl"))
                or projection["compiled_protocol"]["model_sha256"] != result["model_sha256"]):
            raise ValueError("candidate artifacts differ from the current deterministic compilation")
        current = check_document_obligations(document, source_text=contract["natural_language"], artifacts=artifacts)
        if current != result.get("document_contract_check") or current["constraints_satisfied"] is not True:
            raise ValueError("source obligations are missing, unresolved, stale or mismatched")
        return True, "current source-bound obligations and compiler artifacts match"
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        return False, str(exc)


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


def _require_real_kernel_authority(report: Mapping) -> None:
    """A content-valid synthetic report never establishes execution authority.

    Source/witness validation also accepts test data for diagnostics; strict
    acceptance requires the real host-selected Lean transport. No wire field
    or configuration flag can exempt a candidate from this requirement.
    """
    if report.get("kernel_authority") != "lean_kernel":
        raise ValueError("canonical kernel lacks real Lean execution authority")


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
        # A matching signed review authenticates the reviewed bytes; it cannot
        # invent missing attacker, initialization or source semantics. Recheck
        # independently of freeze(), including authenticated historical tasks.
        from sylph_tr.requirements.semantic_action_environment import validate_canonical_requirement_environment
        normalized_requirement = validate_canonical_requirement_environment(
            contract['requirement_environment'], source_text=contract['natural_language']).normalized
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
        actual_model = verified_model_bytes(result, model_root)
        actual_rules = _model_surface_identity(actual_model, properties)
        ir = result["typed_action_ir"]
        if (ir.get("schema_version") != "sylph-tr.typed-action-ir/1.0"
                or ir.get("typed_action_ir_sha256") != canonical_sha256({k: v for k, v in ir.items() if k != "typed_action_ir_sha256"})):
            raise ValueError("typed IR schema or actual content digest mismatch")
        if ir["requirement_sha256"] != canonical_sha256(normalized_requirement):
            raise ValueError("Requirement AST differs from frozen task")
        from sylph_tr.acceptance.refinement_policy import concrete_refinement_blockers
        from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment
        required_blockers = concrete_refinement_blockers(validate_requirement_environment(normalized_requirement), ir, result['semantic_action_plan'])
        declared_blockers = result.get("certification_blockers")
        if (not isinstance(declared_blockers, list)
                or any(not isinstance(item, str) for item in declared_blockers)
                or not set(required_blockers) <= set(declared_blockers)):
            raise ValueError("concrete refinement obligations were removed from actual candidate semantics")
        if 'candidate_evidence_manifest' in result:
            from sylph_tr.verification.evidence_inventory import validate_current_candidate_evidence
            if not validate_current_candidate_evidence(result,
                    source_text=contract['natural_language'], actual_model=actual_model):
                raise ValueError('candidate evidence dependency inventory is stale or inconsistent')
        # A host receipt authenticates execution provenance, not mathematical
        # validity. Re-read the published bytes and independently reconstruct
        # the finite source/target witness; a copied `passed` flag or digest is
        # insufficient, including after recovery or fidelity review.
        from sylph_tr.verification.canonical_kernel_bridge import verify_report_binding
        kernel_report = result.get("canonical_kernel_check")
        if (not isinstance(kernel_report, Mapping)
                or result.get("canonical_kernel_check_sha256") != canonical_sha256(kernel_report)):
            raise ValueError("canonical kernel evidence is missing or changed")
        verify_report_binding(kernel_report,
            {"schema_version": "sylph-tr.semantic-action-dsl-projection/1.0",
             "typed_action_ir": ir, "protocol_dsl": result["protocol_dsl"],
             "compiled_protocol": {"model_spthy": actual_model.decode("utf-8"),
                                   "model_sha256": result["model_sha256"],
                                   "property_ast": result["property_ast"]}},
            normalized_requirement, result["semantic_action_plan"])
        if kernel_report.get("status") == "unsupported":
            if "canonical_kernel.unsupported_profile" not in result.get("certification_blockers", []):
                raise ValueError("unsupported canonical kernel profile lost its certification blocker")
        elif kernel_report.get("status") != "passed" or kernel_report.get("passed") is not True:
            raise ValueError("canonical kernel did not pass")
        else:
            _require_real_kernel_authority(kernel_report)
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
        if states <= {"verified", "falsified"} and "falsified" in states and (
                manifest.get("state") != "falsified" or result.get("status") != "proof_rejected"):
            raise ValueError("aggregate execution status contradicts resolved attack or failed witness rows")
        # These are computed only after the authenticated queue has checked raw
        # result status, exit code, unique target, model, tool and invocation.
        analysis_complete = bool(rows) and states <= {"verified", "falsified"}
        attack_found = any(indexed[t["lemma"]]["state"] == "falsified"
                           for t in targets if t["kind"] == "security_goal" and t["trace_quantifier"] == "all-traces")
        proof_status = next((s for s in ("tool_error", "timeout", "unknown", "falsified", "cancelled", "paused", "pending", "running") if s in states),
                            "verified" if states == {"verified"} else "unverified")
        from sylph_tr.acceptance.semantic_fidelity import validate_semantic_action_fidelity_evidence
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
        modeling = {"analysis_complete": analysis_complete, "attack_found": attack_found}
        document_matches, document_reason = _modeling_contract_check(contract, result)
        modeling.update(modeling_accepted=False, modeling_status="needs_revalidation", modeling_reason=document_reason)
        isolation_valid = (contract.get("benchmark_mode") is not True or
            isinstance(benchmark_isolation, Mapping) and benchmark_isolation.get("passed") is True)
        if document_matches:
            if result.get("certification_blockers"):
                modeling.update(modeling_status="unsupported", modeling_reason="unmet representation or compilation obligations")
            elif not isolation_valid:
                modeling.update(modeling_status="needs_revalidation", modeling_reason="benchmark isolation unverified")
            elif not analysis_complete:
                modeling.update(modeling_status="analysis_incomplete", modeling_reason="not all frozen targets have conclusive bound results")
            elif not endpoints["executability_proved"]:
                modeling.update(modeling_status="executability_failed", modeling_reason="required execution witnesses were not established")
            elif not fidelity:
                modeling.update(modeling_status="awaiting_fidelity", modeling_reason="allowlisted candidate, contract and proof-bound review required")
            else:
                modeling.update(modeling_accepted=True,
                    modeling_status="accepted_with_attack" if attack_found else "accepted_no_target_attack",
                    modeling_reason="independently reviewed model and complete bound analysis; not a safety endorsement")
        if result.get("certification_blockers"):
            return verdict("rejected", proof_status=proof_status, reason="unmet certification blockers", **endpoints, **modeling)
        if not isolation_valid:
            return verdict("rejected", proof_status=proof_status, reason="benchmark isolation unverified", **endpoints, **modeling)
        if endpoints["executability_proved"] and endpoints["security_goal_proved"]:
            return verdict("accepted" if fidelity else "awaiting_fidelity", proof_status="verified",
                           reason="complete bound evidence" if fidelity else "allowlisted candidate and proof-bound review required", **endpoints, **modeling)
        return verdict("rejected", proof_status=proof_status, reason="frozen proof obligations incomplete or disproved", **endpoints, **modeling)
    except (ValueError, KeyError, TypeError, OSError, AttributeError) as exc:
        return verdict(reason=f"needs_revalidation: {exc}")


def public_projection(body: Mapping, authoritative_verdict: Mapping | None = None) -> dict:
    """Use on detail/list/export; never mutates persisted historical evidence."""
    output = deepcopy(dict(body))
    current = {**verdict(), **dict(authoritative_verdict)} if authoritative_verdict is not None else verdict()
    output["execution_state"] = body.get("state", body.get("execution_state", "unknown"))
    output["unified_verdict"] = current
    output["proof_status"] = current["proof_status"]
    output["strict_acceptance"] = {"schema_version": POLICY_VERSION, "passed": current["accepted"], "status": current["status"]}
    for key in ("accepted", *ENDPOINTS, *MODELING_FIELDS):
        output[key] = current[key]
    for name in ("pipeline", "generation_pipeline"):
        if isinstance(output.get(name), dict):
            output[name]["accepted"] = current["accepted"]
            output[name]["unified_verdict"] = current
            for key in MODELING_FIELDS:
                output[name][key] = current[key]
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
    # Keep internal analysis diagnostics available to repair/stop decisions.
    # Only the out-of-band host verdict may grant a modeling acceptance label;
    # public_projection also replaces the diagnostic analysis/attack booleans.
    for key in ("modeling_accepted", "modeling_status", "modeling_reason"):
        material[key] = current[key]
    material["unified_verdict"] = current
    material["strict_acceptance"] = {"schema_version": POLICY_VERSION, "passed": current["accepted"], "status": current["status"]}
    material["strict_success_definition"] = "host-authenticated frozen task + current bound proof queue + allowlisted candidate/proof review + required isolation"
    material.pop("result_sha256", None)
    return {**material, "result_sha256": canonical_sha256(material)}
