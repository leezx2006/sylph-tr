"""Public candidate preparation with no model, Lean, Tamarin or network calls.

This is a compiler/gate dry-run, not an experiment runner or an authority
issuer. Configuration presence and cached environment evidence never make a
tool ready. The ordinary confirmed HTTP workflow remains the future runner.
"""
from __future__ import annotations

from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import platform
from typing import Any, Mapping

from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan
from sylph_tr.verification.canonical_formula_surface import actual_units
from sylph_tr.verification.canonical_kernel_bridge import lower_candidate
from sylph_tr.verification.canonical_source_obligations import BridgeRejected
from sylph_tr.verification.tamarin_surface_parser import crosscheck_codegen_surface, parse_tamarin_surface

VERSION = "sylph-tr.public-trace-pilot-dry-run/3.0"
_CONFIG_KEYS = frozenset({"SYLPH_TR_PUBLIC_RAG_CATALOG", "SYLPH_TR_PUBLIC_RAG_MANIFEST",
    "SYLPH_TR_ENV_FILE", "SYLPH_TR_LEAN_LAKE_PATH", "SYLPH_TR_LAKE_PATH", "TAMARIN_PROVER"})


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _local_path(value: str) -> bool:
    return bool(value) and not value.startswith(("\\\\", "//")) and "://" not in value


def _configuration(repository_root: Path, environ: Mapping[str, str]) -> dict[str, str]:
    """Mirror the host's set-if-absent env order without mutating os.environ.

    Read only allowlisted non-secret configuration; never print env files.
    No interpolation, execution, catalog loading or legacy fallback occurs.
    """
    values = {key: value for key, value in environ.items() if key in _CONFIG_KEYS}
    files = [repository_root / ".env", repository_root / ".env.local"]
    index = 0
    while index < len(files):
        path = files[index]
        index += 1
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError:
            lines = []
        for raw in lines:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip().lstrip("\ufeff")
            if key not in _CONFIG_KEYS or key in values:
                continue
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                value = value[1:-1]
            values[key] = value
        external = values.get("SYLPH_TR_ENV_FILE", "").strip()
        if index == 2 and _local_path(external):
            files.append(Path(external).expanduser())
    return values


def _wsl_inventory() -> dict[str, Any]:
    """Read registration only; do not start a distribution or subprocess."""
    if platform.system() != "Windows":
        return {"status": "not_windows", "distributions": []}
    try:
        import winreg
        entries = []
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Lxss") as root:
            for index in range(winreg.QueryInfoKey(root)[0]):
                with winreg.OpenKey(root, winreg.EnumKey(root, index)) as entry:
                    name = winreg.QueryValueEx(entry, "DistributionName")[0]
                    version = winreg.QueryValueEx(entry, "Version")[0]
                    entries.append({"distribution": name, "wsl_version": version})
        return {"status": "registry_read_only", "distributions": entries}
    except (ImportError, OSError):
        return {"status": "unavailable", "distributions": []}


def read_only_preflight(repository_root: Path, *, environ: Mapping[str, str] | None = None) -> dict[str, Any]:
    """Inventory presence only; intentionally cannot produce ready=True."""
    root = Path(repository_root).resolve()
    values = _configuration(root, os.environ if environ is None else environ)
    public = {}
    for kind, key in (("catalog", "SYLPH_TR_PUBLIC_RAG_CATALOG"), ("manifest", "SYLPH_TR_PUBLIC_RAG_MANIFEST")):
        value = values.get(key, "").strip()
        public[kind] = {"configured": bool(value),
            "path_exists": Path(value).expanduser().is_file() if _local_path(value) else False,
            "remote_location_not_inspected": bool(value) and not _local_path(value),
            "contents_loaded": False, "trusted": False}
    configured = all(item["configured"] for item in public.values())
    resource_log = root / ".cache/toolchains/resource-limit-probe.log"
    history = {"present": resource_log.is_file(), "authoritative_for_current_runtime": False}
    if resource_log.is_file():
        history["sha256"] = _sha(resource_log)
    wsl = _wsl_inventory()
    reasons = ["fresh_hard_memory_and_runtime_identity_probe_not_executed",
        "model_provider_and_account_not_probed", "human_requirement_confirmation_missing",
        "real_experiment_authorization_and_cost_cap_missing"]
    if any(row["wsl_version"] == 1 for row in wsl["distributions"]):
        reasons.append("registered_wsl1_is_not_an_approved_hard_bound_proof_runtime")
    if not configured:
        reasons.append("trusted_public_catalog_or_manifest_not_configured")
    return {"ready": False, "mode": "read_only_presence_inventory",
        "public_retrieval": {"configuration": public,
            "configuration_status": "configured_but_unvalidated" if configured else "missing_configuration",
            "effective_pilot_scope": "atomic_only", "legacy_catalog_loaded": False,
            "reason": "Public retrieval requires independent host trust validation; this preparation loads no catalog."},
        "wsl": wsl, "historical_memory_probe": history,
        "tool_configuration_present": {key: bool(values.get(key, "").strip())
            for key in ("SYLPH_TR_LEAN_LAKE_PATH", "SYLPH_TR_LAKE_PATH", "TAMARIN_PROVER")},
        "hard_memory_enforced": None, "fresh_runtime_probe_executed": False,
        "blockers": reasons, "network_calls": 0, "subprocess_calls": 0}


def _public_file(root: Path, name: Any) -> Path:
    if not isinstance(name, str) or not name or Path(name).is_absolute():
        raise ValueError("public input must be a relative file inside the case directory")
    result = (root / name).resolve()
    if not result.is_relative_to(root) or not result.is_file():
        raise ValueError("public input escapes its case directory or is missing")
    return result


def load_public_inputs(case_root: Path) -> dict[str, Any]:
    root = Path(case_root).resolve()
    manifest_path = _public_file(root, "manifest.json")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if (manifest.get("schema_version") != "sylph-tr.public-trace-pilot/3.0"
            or manifest.get("visibility") != "public_development_only"
            or manifest.get("hidden_evaluation_eligible") is not False
            or manifest.get("user_confirmed") is not False):
        raise ValueError("a public, unconfirmed v3 preparation manifest is required")
    cases = manifest.get("cases")
    if (not isinstance(cases, list) or len(cases) != 2
            or any(not isinstance(row, dict) for row in cases)):
        raise ValueError("exactly one positive and one distinct target-fault candidate are required")
    for row in cases:
        name = row.get("case_id")
        if not isinstance(name, str) or not name or any(c not in "abcdefghijklmnopqrstuvwxyz0123456789-" for c in name):
            raise ValueError("unsafe public case id")
        if row.get("variant") not in ("canonical", "persistent_target_state"):
            raise ValueError("unknown public pilot variant")
    if (len({row["case_id"] for row in cases}) != 2
            or {row["variant"] for row in cases} != {"canonical", "persistent_target_state"}):
        raise ValueError("exactly one positive and one distinct target-fault candidate are required")
    paths = {name: _public_file(root, manifest[name])
        for name in ("source", "requirement_draft", "action_plan", "result_template")}
    source = paths["source"].read_text(encoding="utf-8")
    if not source.strip():
        raise ValueError("public source text cannot be empty")
    result_template = json.loads(paths["result_template"].read_text(encoding="utf-8"))
    if (not isinstance(result_template, dict) or result_template.get("status") != "not_executed"
            or result_template.get("user_confirmed") is not False
            or result_template.get("strict_acceptance", {}).get("accepted") is not False):
        raise ValueError("result template must be an unexecuted, unconfirmed observation template")
    return {"manifest": manifest, "source": source,
        "requirement_draft": json.loads(paths["requirement_draft"].read_text(encoding="utf-8")),
        "action_plan": json.loads(paths["action_plan"].read_text(encoding="utf-8")),
        "result_template": result_template,
        "input_file_sha256": {str(p.relative_to(root)).replace("\\", "/"): _sha(p)
            for p in [manifest_path, *paths.values()]}}


def persistent_target_fault(projection: dict[str, Any], protocol_id: str) -> dict[str, Any]:
    """Mutate actual model + parsed metadata, keeping frozen source/IR intact.

    Regenerating codegen units and the model hash ensures rejection comes from
    semantic source/target disagreement, not a stale hash/metadata shortcut.
    The untouched complete compiler projection is separately saved.
    """
    candidate = deepcopy(projection)
    compiled = candidate["compiled_protocol"]
    original = compiled["model_spthy"]
    needle = "State_PendingChallenge("
    parsed = parse_tamarin_surface(original)
    facts = [f for rule in parsed["rules"] for section in ("premises", "actions", "conclusions")
        for f in rule[section] if f["name"] == "State_PendingChallenge"]
    if len(facts) != 2 or any(f["persistent"] for f in facts) or original.count(needle) != 2:
        raise ValueError("the public fault requires exactly two actual linear PendingChallenge facts")
    compiled["model_spthy"] = original.replace(needle, "!" + needle)
    compiled["model_sha256"] = text_sha256(compiled["model_spthy"])
    compiled["codegen_units"], _ = actual_units(compiled, protocol_id)
    # These objects are retained only as recorded pre-fault compiler outputs;
    # they are not source-target evidence. The gate parses model_spthy itself.
    crosscheck_codegen_surface(compiled)
    return candidate


def prepare_public_trace_pilot(repository_root: Path, *, case_root: Path | None = None,
        environ: Mapping[str, str] | None = None) -> dict[str, Any]:
    root = Path(repository_root).resolve()
    inputs = load_public_inputs(case_root or root / "benchmarks/public-trace-pilot-v3")
    elaboration = elaborate_requirement_semantic_plan(inputs["requirement_draft"], source_text=inputs["source"])
    environment = elaboration["requirement_environment"]
    plan = inputs["action_plan"]
    projection = compile_semantic_action_plan(plan, environment)
    source_identity = {"source_text_sha256": text_sha256(inputs["source"]),
        "requirement_draft_sha256": canonical_sha256(inputs["requirement_draft"]),
        "requirement_environment_sha256": canonical_sha256(environment), "action_plan_sha256": canonical_sha256(plan)}
    cases = []
    for declared in inputs["manifest"]["cases"]:
        variant = declared["variant"]
        if variant == "canonical":
            candidate = deepcopy(projection)
        elif variant == "persistent_target_state":
            candidate = persistent_target_fault(projection, environment["protocol_id"])
        else:
            raise ValueError("unknown public pilot variant")
        actual = crosscheck_codegen_surface(candidate["compiled_protocol"])
        try:
            lowered = lower_candidate(environment, plan, projection=candidate)
            gate = {"status": "passed", "code": None, "binding": lowered["binding"],
                "witness": lowered["witness"]}
        except BridgeRejected as exc:
            gate = {"status": "unsupported" if exc.unsupported else "rejected", "code": exc.code,
                "detail": exc.detail}
        matches = gate["status"] == declared["expected_source_target_gate"]
        if declared.get("expected_diagnostic"):
            matches = matches and gate["code"] == declared["expected_diagnostic"]
        cases.append({"case_id": declared["case_id"], "variant": variant, "expected": declared,
            "frozen_input_identity": source_identity, "actual_projection": candidate,
            "actual_model_sha256": candidate["compiled_protocol"]["model_sha256"],
            "actual_surface": {"syntax_checked": True, "metadata_crosschecked": actual["crosschecked"],
                "rule_count": actual["rule_count"]},
            "source_target_gate": gate, "matches_offline_expectation": matches,
            "user_confirmed": False, "ready": False, "accepted": False,
            "lean": {"status": "not_executed"}, "tamarin": {"status": "not_executed"},
            "semantic_fidelity": {"status": "not_reviewed"},
            "executability": {"status": "not_proved"}, "security": {"status": "not_proved"},
            "observed_cost": {"model_calls": 0, "lean_calls": 0, "tamarin_calls": 0,
                "network_calls": 0, "provider_tokens": None, "money": None}})
    return {"schema_version": VERSION, "mode": "offline_preparation_only",
        "prepared": True, "ready": False, "accepted": False, "user_confirmed": False,
        "real_execution_implemented": False, "actual_external_calls": 0,
        "all_offline_expectations_met": all(row["matches_offline_expectation"] for row in cases),
        "preflight": read_only_preflight(root, environ=environ), "inputs": inputs,
        "requirement_environment": environment, "original_compiler_projection": projection,
        "source_identity": source_identity, "cases": cases,
        "implementation_file_sha256": {str(path.relative_to(root)).replace("\\", "/"): _sha(path)
            for path in sorted([*root.glob("src/**/*.py"), *root.glob("formal/**/*.lean"),
                *root.glob("formal/lean-toolchain"), root / "tools/evaluation/prepare_public_trace_pilot.py"])
            if path.is_file() and ".lake" not in path.parts},
        "boundaries": ["Pure lowering success is not Lean verification or trace refinement.",
            "The negative is a target fault candidate of the same frozen source, not a second source protocol.",
            "Untouched rule_ast/scoped_ir and reports in the negative projection are pre-fault compiler records; actual model and parsed codegen units are the candidate target.",
            "The negative replay explanation is a hypothesis, not an observed Tamarin counterexample.",
            "No user confirmation, model evidence, proof receipt or final acceptance is minted.",
            "Both cases are public development data and cannot serve as hidden evaluation."]}


def write_preparation(report: dict[str, Any], output: Path) -> Path:
    """Create a new artifact directory; never overwrite earlier evidence."""
    destination = Path(output).resolve()
    destination.mkdir(parents=True, exist_ok=False)
    def write(name, value):
        (destination / name).write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    write("preparation.json", report)
    write("original-compiler-projection.json", report["original_compiler_projection"])
    write("requirement-environment-draft.json", report["requirement_environment"])
    for row in report["cases"]:
        name = row["case_id"]
        if not isinstance(name, str) or not name or any(c not in "abcdefghijklmnopqrstuvwxyz0123456789-" for c in name):
            raise ValueError("unsafe case id")
        (destination / (name + ".spthy")).write_text(row["actual_projection"]["compiled_protocol"]["model_spthy"], encoding="utf-8")
    write("artifact-sha256.json", {p.name: _sha(p) for p in sorted(destination.iterdir()) if p.is_file()})
    return destination
