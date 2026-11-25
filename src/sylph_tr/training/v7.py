"""V7 archival evidence and an explicitly unaccepted local candidate boundary."""
from __future__ import annotations

from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import struct
from typing import Mapping

from sylph_tr.hashing import canonical_sha256, text_sha256
from .release_artifacts import ArchiveSpec, sha256_file, verify_installation

ROOT = Path(__file__).resolve().parents[3]
V7_SPEC = ArchiveSpec(
    sha256="71987c31ff83038453102c99b6e189cdc552b9fa29e532ea0c4dfde37a210d1d",
    bytes=635718804,
    manifest_sha256="85a76880563293edc3fd5e2c327a470531f4581b4e1b24dc9b2aa356189ccd18",
)
GENERATION_SYSTEM = (
    "Compile the supplied native requirement_semantic_plan and semantic_action_plan into a complete Tamarin theory. "
    "Preserve roles, message bindings, cryptographic operations, state lifecycle and security goals. "
    "Output only Tamarin source, without Markdown or explanation."
)
REPAIR_SYSTEM = (
    "Repair the erroneous Tamarin model using the supplied native requirement and action plans and diagnostic. "
    "Preserve the protocol, key ownership, state lifecycle and all security goals. "
    "Output only the complete corrected Tamarin theory."
)


def load_release(root: Path = ROOT) -> dict:
    data = json.loads((root / "configs/training/v7-release.json").read_text(encoding="utf-8"))
    identity = data.get("release", {})
    if (data.get("schema_version") != "sylph-tr.v7-release/1" or identity.get("sha256") != V7_SPEC.sha256
            or identity.get("bytes") != V7_SPEC.bytes or identity.get("manifest_sha256") != V7_SPEC.manifest_sha256):
        raise ValueError("v7.release_identity_mismatch")
    return data


def evidence_summary(root: Path = ROOT) -> dict:
    config = load_release(root)
    for record in config["evidence"]:
        path = root / record["repository_path"]
        if (not path.resolve().is_relative_to(root.resolve()) or path.is_symlink()
                or path.stat().st_size != record["bytes"] or sha256_file(path) != record["sha256"]):
            raise ValueError("v7.archived_evidence_mismatch")
    original = json.loads((root / "benchmarks/lora-v7/evidence/evidence-summary.json").read_text(encoding="utf-8"))
    records, observed, ids = original["records"], {}, None
    for stage in ("base", "tuned", "learned_repair", "pipeline", "execution_probe"):
        rows = records[stage]
        identities = [r["id"] for r in rows]
        if len(identities) != len(set(identities)) or len(rows) != (1 if stage == "execution_probe" else 6):
            raise ValueError("v7.invalid_case_inventory")
        if stage != "execution_probe":
            if ids is not None and set(identities) != ids:
                raise ValueError("v7.unpaired_comparison")
            ids = set(identities)
        counts = {"n": len(rows), "parse": 0, "strict": 0, "all_expected_properties_verified": 0, "verified_lemmas": 0}
        for row in rows:
            checks, properties = row["checks"], row["properties"]
            parsed = checks.get("parse") == "completed"
            strict = parsed and checks.get("validate") == "completed"
            proved = strict and checks.get("prove") == "completed" and bool(properties) and all(p.get("result") == "verified" for p in properties)
            if row["all_expected_properties_verified"] is not bool(proved):
                raise ValueError("v7.inconsistent_historical_status")
            counts["parse"] += parsed
            counts["strict"] += strict
            counts["all_expected_properties_verified"] += proved
            counts["verified_lemmas"] += sum(p.get("result") == "verified" for p in properties)
        observed[stage] = counts
    if observed != original["aggregate"]:
        raise ValueError("v7.aggregate_does_not_match_records")
    decisions = records["decisions"]
    if len(decisions) != 6 or {r["id"] for r in decisions} != ids:
        raise ValueError("v7.invalid_fallback_inventory")
    fallback = sum(r.get("selected") == "compiler" and r.get("compiler_fallback") is True for r in decisions)
    return {"schema_version": "sylph-tr.v7-evidence-summary/1", "release": config["release"],
            "model": config["model"], "aggregate": observed, "compiler_fallback_cases": fallback,
            "generation_training": records["generation_training"], "repair_training": records["repair_training"],
            "evidence_kind": "imported_historical_release_not_current_execution", "fresh_model_calls": 0,
            "fresh_tamarin_runs": 0, "independent_protocol_generalization_established": False,
            "original_executability_coverage_incomplete": True, "current_final_acceptance": False,
            "scope": original["scope"], "base_revision_recorded": False}


def release_status(root: Path = ROOT) -> dict:
    """A cheap read-only report; presence cannot imply model/checkpoint verification."""
    summary = evidence_summary(root)
    imported_root = Path(os.environ.get("SYLPH_TR_V7_RELEASE_ROOT", str(root / ".local/lora/v7")))
    receipt = imported_root / "import-receipt.json"
    return {**summary, "local_artifact_receipt_present": receipt.is_file(), "adapter_loaded": False,
            "inference_runtime_verified": False, "checkpoint_verified_by_this_status": False,
            "production_workflow_enabled": False, "candidate_cli_available": True,
            "blockers": ["historical_base_revision_not_recorded", "local_base_snapshot_requires_explicit_identity",
                         "local_cuda_inference_not_validated", "current_candidate_checks_and_user_confirmation_required"],
            "accepted": False}


def inspect_adapter_header(path: Path, *, rank: int = 16) -> dict:
    """Inspect safetensors metadata without torch, pickle or tensor execution."""
    with path.open("rb") as stream:
        prefix = stream.read(8)
        if len(prefix) != 8:
            raise ValueError("v7.invalid_tensor_header")
        size = struct.unpack("<Q", prefix)[0]
        if not 1 <= size <= min(16 * 1024 * 1024, path.stat().st_size - 8):
            raise ValueError("v7.invalid_tensor_header")
        def unique(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError("v7.duplicate_tensor_metadata")
                result[key] = value
            return result
        header = json.loads(stream.read(size), object_pairs_hook=unique)
    offsets, names = [], []
    widths = {"F32": 4, "F16": 2, "BF16": 2}
    for name, tensor in header.items():
        if name == "__metadata__":
            continue
        if not name.endswith((".lora_A.weight", ".lora_B.weight")) or not isinstance(tensor, dict):
            raise ValueError("v7.unexpected_tensor")
        shape, span, width = tensor.get("shape"), tensor.get("data_offsets"), widths.get(tensor.get("dtype"))
        if (not isinstance(shape, list) or len(shape) != 2 or any(type(x) is not int or x <= 0 for x in shape)
                or not width or not isinstance(span, list) or len(span) != 2
                or any(type(x) is not int for x in span) or not 0 <= span[0] < span[1] <= path.stat().st_size - size - 8
                or span[1] - span[0] != shape[0] * shape[1] * width
                or (shape[0] if name.endswith(".lora_A.weight") else shape[1]) != rank):
            raise ValueError("v7.tensor_shape_or_span_mismatch")
        offsets.append(tuple(span)); names.append(name)
    offsets.sort()
    if not names or any(a[1] != b[0] for a, b in zip(offsets, offsets[1:])) or offsets[0][0] != 0 or offsets[-1][1] != path.stat().st_size - size - 8:
        raise ValueError("v7.tensor_data_inventory_mismatch")
    if {n.replace(".lora_A.weight", "").replace(".lora_B.weight", "") for n in names if n.endswith(".lora_A.weight")} != {n.replace(".lora_B.weight", "") for n in names if n.endswith(".lora_B.weight")}:
        raise ValueError("v7.unpaired_adapter_tensors")
    return {"tensor_count": len(names), "rank": rank, "safetensors_header_checked": True, "model_loaded": False}


def verify_adapters(destination: Path, root: Path = ROOT) -> dict:
    installation = verify_installation(destination, V7_SPEC)
    config, result = load_release(root), {}
    for label, descriptor in config["adapters"].items():
        directory = destination / descriptor["path"]
        actual_paths = {p.relative_to(destination).as_posix() for p in directory.rglob("*") if p.is_file()}
        if actual_paths != {r["path"] for r in descriptor["files"]}:
            raise ValueError("v7.adapter_file_inventory_mismatch")
        for row in descriptor["files"]:
            path = destination / row["path"]
            if sha256_file(path) != row["sha256"]:
                raise ValueError("v7.adapter_identity_mismatch")
        adapter = json.loads((directory / "adapter_config.json").read_text(encoding="utf-8"))
        if (adapter.get("peft_type") != "LORA" or adapter.get("r") != 16 or adapter.get("lora_alpha") != 32
                or set(adapter.get("target_modules", [])) != set(config["model"]["target_modules"])):
            raise ValueError("v7.adapter_config_mismatch")
        result[label] = inspect_adapter_header(directory / "adapter_model.safetensors")
    return {"installation": installation, "adapters": result, "base_revision_verified": False,
            "inference_runtime_verified": False, "accepted": False}


def prepare_candidate_input(payload: Mapping, *, generation_context=None) -> dict:
    """Use current elaboration/compiler/admission, and disclose no code target."""
    from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan, REQUIREMENT_SEMANTIC_PLAN_VERSION
    from sylph_tr.requirements.semantic_action_environment import validate_canonical_requirement_environment
    from sylph_tr.compiler.semantic_action_compilation import compile_semantic_action_plan
    from sylph_tr.verification.canonical_kernel_bridge import lower_candidate, checker_identity

    required = {"source_text", "requirement_semantic_plan", "semantic_action_plan"}
    optional = {"task", "erroneous_model", "diagnostic"}
    if not isinstance(payload, Mapping) or not required <= set(payload) or set(payload) - required - optional:
        raise ValueError("v7.input_fields")
    try:
        encoded = json.dumps(payload, ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError, RecursionError) as exc:
        raise ValueError("v7.finite_json_required") from exc
    if len(encoded.encode("utf-8")) > 256000:
        raise ValueError("v7.input_too_large")
    source = payload["source_text"]
    if not isinstance(source, str) or not source.strip():
        raise ValueError("v7.source_required")
    task = payload.get("task", "generation")
    if task not in ("generation", "repair"):
        raise ValueError("v7.invalid_task")
    if task == "generation" and (set(payload) & {"erroneous_model", "diagnostic"}):
        raise ValueError("v7.repair_fields_in_generation")
    if task == "repair" and any(not isinstance(payload.get(k), str) or not payload[k].strip() for k in ("erroneous_model", "diagnostic")):
        raise ValueError("v7.repair_fields_required")
    if (not isinstance(payload["requirement_semantic_plan"], Mapping)
            or payload["requirement_semantic_plan"].get("schema_version") != REQUIREMENT_SEMANTIC_PLAN_VERSION):
        raise ValueError("needs_clarification: v7.legacy_plan_requires_explicit_current_semantics")
    elaboration = elaborate_requirement_semantic_plan(payload["requirement_semantic_plan"], source_text=source)
    environment = validate_canonical_requirement_environment(elaboration["requirement_environment"], source_text=source).normalized
    projection = compile_semantic_action_plan(payload["semantic_action_plan"], environment)
    lower_candidate(environment, payload["semantic_action_plan"], projection=projection)
    model_input = {k: deepcopy(payload[k]) for k in ("requirement_semantic_plan", "semantic_action_plan")}
    if task == "repair":
        model_input.update({k: payload[k] for k in ("erroneous_model", "diagnostic")})
    messages = [{"role": "system", "content": GENERATION_SYSTEM if task == "generation" else REPAIR_SYSTEM},
                {"role": "user", "content": json.dumps(model_input, ensure_ascii=False, separators=(",", ":"))}]
    if generation_context is not None and task == 'generation':
        from .code_prompt import generation_messages
        messages = generation_messages(payload['requirement_semantic_plan'], payload['semantic_action_plan'], generation_context)
        model_input = json.loads(messages[1]['content'])
    result = {"schema_version": "sylph-tr.v7-candidate-input/1", "task": task, "messages": messages,
              "source_sha256": text_sha256(source), "requirement_sha256": canonical_sha256(environment),
              "action_plan_sha256": canonical_sha256(payload["semantic_action_plan"]),
              "model_input_sha256": canonical_sha256(model_input), "release_sha256": V7_SPEC.sha256,
              "support_check": "current_canonical_source_target_preflight", "user_confirmed": False,
              "accepted": False, "external_calls": 0, "ready": False}
    implementation = {p.relative_to(ROOT).as_posix(): sha256_file(p)
                      for p in sorted((ROOT / "src/sylph_tr").rglob("*.py"))}
    result["implementation_sha256"] = canonical_sha256({"python": implementation,
        "kernel": checker_identity(), "release_config": sha256_file(ROOT / "configs/training/v7-release.json")})
    result["prepared_sha256"] = canonical_sha256(result)
    return result


def audit_candidate(payload: Mapping, candidate: str, *, run_lean: bool = False, cancelled=None, generation_context=None) -> dict:
    """Check actual proposed model bytes; never substitute the compiler output."""
    from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan
    from sylph_tr.compiler.semantic_action_compilation import compile_semantic_action_plan
    from sylph_tr.verification.canonical_kernel_bridge import lower_candidate, check_canonical_kernel

    prepared = prepare_candidate_input(payload, generation_context=generation_context)
    if not isinstance(candidate, str) or not candidate.strip() or len(candidate.encode("utf-8")) > 512000:
        raise ValueError("v7.invalid_candidate_size")
    if cancelled and cancelled():
        return {"status": "cancelled", "accepted": False, "candidate_sha256": text_sha256(candidate)}
    environment = elaborate_requirement_semantic_plan(payload["requirement_semantic_plan"], source_text=payload["source_text"])["requirement_environment"]
    projection = compile_semantic_action_plan(payload["semantic_action_plan"], environment)
    projection["compiled_protocol"] = {**projection["compiled_protocol"], "model_spthy": candidate,
                                       "model_sha256": text_sha256(candidate), "external_model_candidate": True}
    report = {"schema_version": "sylph-tr.v7-candidate-audit/1", "candidate_sha256": text_sha256(candidate),
              "prepared_sha256": prepared["prepared_sha256"], "source_sha256": prepared["source_sha256"],
              "accepted": False, "user_confirmed": False, "protocol_security_proved": False,
              "full_refinement_proved": False, "compiler_fallback_used": False, "lean_executed": False,
              "lean_attempted": False,
              "status": "rejected", "blockers": ["user_confirmation_required", "fresh_tamarin_and_independent_fidelity_required", "remaining_refinement_obligations"]}
    try:
        lower_candidate(environment, payload["semantic_action_plan"], projection=projection)
        report["source_target_preflight_passed"] = True
        report["status"] = "preflight_passed_not_accepted"
        if run_lean:
            kernel = check_canonical_kernel(projection, environment, payload["semantic_action_plan"], cancelled=cancelled)
            real = kernel.get("kernel_authority") == "lean_kernel"
            calls = kernel.get("kernel_execution", {}).get("execution", {}).get("kernel_process_calls", 0)
            report.update(kernel=kernel, lean_attempted=True, lean_executed=real and calls > 0,
                          status=("kernel_checked_not_accepted" if real else "synthetic_kernel_checked_not_accepted")
                          if kernel["passed"] else kernel["status"])
    except (ValueError, KeyError, TypeError) as exc:
        report.update(source_target_preflight_passed=False,
                      status="unsupported" if getattr(exc, "unsupported", False) else "rejected",
                      diagnostics=[{"code": getattr(exc, "code", "candidate.invalid_structure"), "message": str(exc)}])
    return report
