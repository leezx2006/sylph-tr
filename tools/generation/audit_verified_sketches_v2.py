"""Fail-closed structural and certificate audit for verified_sketches-v2."""

from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
import subprocess
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_LIBRARY = ROOT / "knowledge_base" / "verified_sketches-v2"
CERTIFIER = ROOT / "tools" / "generation" / "certify_verified_sketches_v2.py"
CERTIFIER_V3 = ROOT / "tools" / "generation" / "certify_verified_sketches_v3.py"
REFINEMENT = ROOT / "src" / "sylph_tr" / "verification" / "imported_model_refinement.py"


def _load(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path} is not a JSON object")
    return value


def _canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _canonical_sha256(value: Any) -> str:
    return hashlib.sha256(_canonical_bytes(value)).hexdigest()


def _current_toolchain() -> dict[str, str]:
    def run(*args: str) -> str:
        completed = subprocess.run(
            ["wsl.exe", "-d", "Ubuntu-24.04", "--", *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
        if completed.returncode != 0:
            raise RuntimeError(f"toolchain audit failed: {args}: {completed.stderr[-1000:]}")
        return completed.stdout.strip()

    tamarin_version = run("/usr/local/bin/tamarin-prover", "--version").splitlines()[0]
    maude_version = run("/usr/local/bin/maude", "--version").splitlines()[0]
    tamarin_sha = run("sha256sum", "/usr/local/bin/tamarin-prover").split()[0]
    maude_path = run("readlink", "-f", "/usr/local/bin/maude")
    maude_sha = run("sha256sum", maude_path).split()[0]
    return {
        "tamarin_version": tamarin_version,
        "tamarin_binary_sha256": tamarin_sha,
        "maude_version": maude_version,
        "maude_binary_sha256": maude_sha,
    }


def _actual_bindings(library: Path, family_id: str, toolchain: dict[str, str]) -> dict[str, Any]:
    family = library / "families" / family_id
    variants = {
        name: _load(family / name / "protocol-ir.json")
        for name in ("correct", "mutant", "repair")
    }
    seals = {
        name: _load(family / name / "rule-seals.json")
        for name in ("correct", "mutant", "repair")
    }
    proofs = {
        "correct": _load(family / "correct" / "proof-report.json"),
        "mutant": _load(family / "mutant" / "attack-report.json"),
        "repair": _load(family / "repair" / "regression-report.json"),
    }
    suite_path = family / "mutation-suite.json"
    suite_rows: list[dict[str, Any]] = []
    certifier = CERTIFIER
    if suite_path.is_file():
        suite = _load(suite_path)
        raw_rows = suite.get("mutations")
        if not isinstance(raw_rows, list) or len(raw_rows) < 2:
            raise ValueError("invalid mutation suite")
        suite_rows = [dict(row) for row in raw_rows if isinstance(row, dict)]
        if len(suite_rows) != len(raw_rows):
            raise ValueError("invalid mutation suite row")
        certifier = CERTIFIER_V3
        for row in suite_rows[1:]:
            mutation_id = str(row["mutation_id"])
            mutant_dir = family / str(row["mutant_path"])
            repair_dir = family / str(row["repair_path"])
            variants[f"mutant:{mutation_id}"] = _load(mutant_dir / "protocol-ir.json")
            variants[f"repair:{mutation_id}"] = _load(repair_dir / "protocol-ir.json")
            seals[f"mutant:{mutation_id}"] = _load(mutant_dir / "rule-seals.json")
            seals[f"repair:{mutation_id}"] = _load(repair_dir / "rule-seals.json")
            proofs[f"mutant:{mutation_id}"] = _load(mutant_dir / "attack-report.json")
            proofs[f"repair:{mutation_id}"] = _load(repair_dir / "regression-report.json")
    family_spec = {
        "requirement_ast_sha256": _sha256(family / "requirement-ast.json"),
        "property_ast_sha256": _sha256(family / "property-ast.json"),
        "threat_model_sha256": _sha256(family / "threat-model.json"),
    }
    bindings = {
        "family_spec_sha256": _canonical_sha256(family_spec),
        "sketch_metadata_sha256": variants["correct"]["ir_sha256"],
        "builder_source_sha256": _sha256(certifier),
        "dsl_elaborator_sha256": _sha256(REFINEMENT),
        "ir_type_checker_sha256": _sha256(REFINEMENT),
        "property_ast_compiler_sha256": _sha256(REFINEMENT),
        "tamarin_codegen_sha256": _sha256(REFINEMENT),
        "correct_model_sha256": _sha256(family / "correct" / "model.spthy"),
        "vulnerable_model_sha256": _sha256(family / "mutant" / "model.spthy"),
        "repair_model_sha256": _sha256(family / "repair" / "model.spthy"),
        "property_ast_sha256": _sha256(family / "property-ast.json"),
        "threat_model_sha256": _sha256(family / "threat-model.json"),
        "scoped_ir_sha256": _canonical_sha256(
            {name: row["ir_sha256"] for name, row in variants.items()}
        ),
        "mutation_ast_diff_sha256": _sha256(family / "mutant" / "mutation.json"),
        "tamarin_binary_sha256": toolchain["tamarin_binary_sha256"],
        "tamarin_version": toolchain["tamarin_version"],
        "maude_version": toolchain["maude_version"],
        "maude_binary_sha256": toolchain["maude_binary_sha256"],
        "commands_sha256": _sha256(family / "commands-manifest.json"),
        "rule_seals_sha256": _canonical_sha256(
            {name: row["report_sha256"] for name, row in seals.items()}
        ),
        "lemma_outputs_sha256": _canonical_sha256(
            {name: row["raw_output_sha256"] for name, row in proofs.items()}
        ),
        "attack_trace_sha256": _sha256(family / "mutant" / "attack-trace.json"),
        "regression_report_sha256": _sha256(family / "repair" / "regression-report.json"),
        "semantic_preservation_report_sha256": _sha256(
            family / "repair" / "semantic-preservation-report.json"
        ),
        "source_manifest_sha256": _sha256(library / "source-manifest.json"),
        "benchmark_isolation_manifest_sha256": _sha256(
            library / "benchmark-isolation-manifest.json"
        ),
    }
    if suite_rows:
        bindings.update(
            {
                "literature_mapping_sha256": _sha256(family / "literature-mapping.json"),
                "provenance_sha256": _sha256(family / "PROVENANCE.json"),
                "upstream_license_sha256": _sha256(family / "UPSTREAM_LICENSE.txt"),
                "mutation_suite_sha256": _sha256(suite_path),
                "mutation_count": len(suite_rows),
                "mutation_models_sha256": _canonical_sha256(
                    {
                        str(row["mutation_id"]): _sha256(
                            family / str(row["mutant_path"]) / "model.spthy"
                        )
                        for row in suite_rows
                    }
                ),
                "repair_models_sha256": _canonical_sha256(
                    {
                        str(row["mutation_id"]): _sha256(
                            family / str(row["repair_path"]) / "model.spthy"
                        )
                        for row in suite_rows
                    }
                ),
                "repair_replay_evidence_sha256": _canonical_sha256(
                    {
                        str(row["mutation_id"]): _sha256(
                            family
                            / str(row["repair_path"])
                            / "repair-replay-evidence.json"
                        )
                        for row in suite_rows
                    }
                ),
            }
        )
    return bindings


def _verify_signature(certificate: dict[str, Any], trusted_keys: dict[str, str]) -> tuple[bool, str]:
    signature = certificate.get("signature")
    if not isinstance(signature, dict):
        return False, "certificate_signature_missing"
    if signature.get("algorithm") != "ed25519":
        return False, "certificate_signature_algorithm_not_ed25519"
    key_id = str(signature.get("key_id", ""))
    public_key_b64 = trusted_keys.get(key_id)
    if not public_key_b64:
        return False, "certificate_signer_not_trusted"
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        public_key = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64, validate=True))
        unsigned = {key: value for key, value in certificate.items() if key != "signature"}
        public_key.verify(base64.b64decode(str(signature["value"]), validate=True), _canonical_bytes(unsigned))
    except ImportError:
        return False, "ed25519_verifier_dependency_missing"
    except Exception:
        return False, "certificate_signature_invalid"
    return True, "ok"


def _certificate_violations(
    certificate: dict[str, Any],
    policy: dict[str, Any],
    trusted_keys: dict[str, str],
    *,
    family_id: str,
    actual_bindings: dict[str, Any],
) -> list[str]:
    violations: list[str] = []
    bindings = certificate.get("bindings")
    if not isinstance(bindings, dict):
        return ["certificate_bindings_missing"]
    for field in policy["required_certificate_bindings"]:
        if field not in bindings or bindings[field] is None or bindings[field] == "" or bindings[field] == [] or bindings[field] == {}:
            violations.append(f"certificate_binding_missing:{field}")
    if bindings.get("maude_version") not in set(policy["supported_maude_versions"]):
        violations.append("unsupported_maude_version")
    if certificate.get("issuer") in {None, "", "self_reported", "arbitrary_json"}:
        violations.append("trusted_issuer_missing")
    if certificate.get("status") != "certified_pair":
        violations.append("certificate_status_not_certified_pair")
    if certificate.get("family_id") != family_id:
        violations.append("certificate_family_id_mismatch")
    for field, actual in actual_bindings.items():
        if bindings.get(field) != actual:
            violations.append(f"certificate_binding_mismatch:{field}")
    accepted = certificate.get("acceptance")
    if not isinstance(accepted, dict):
        violations.append("certificate_acceptance_missing")
    else:
        for key in ("correct_formula_passed", "mutant_formula_passed", "repair_formula_passed"):
            if accepted.get(key) is not True:
                violations.append(f"certificate_acceptance_false:{key}")
        if accepted.get("fake_verifier") is not False:
            violations.append("fake_verifier_not_explicitly_rejected")
        if certificate.get("schema_version") == "sylph-tr.verified-sketch-certificate/2.1":
            if accepted.get("mutation_suite_passed") is not True:
                violations.append("certificate_mutation_suite_not_accepted")
            if not isinstance(accepted.get("mutation_count"), int) or accepted["mutation_count"] < 2:
                violations.append("certificate_mutation_count_too_small")
    ok, signature_reason = _verify_signature(certificate, trusted_keys)
    if not ok:
        violations.append(signature_reason)
    return violations


def audit(library: Path) -> dict[str, Any]:
    required_top = [
        "family-registry.json", "literature-matrix.json", "source-manifest.json",
        "family-distance-report.json", "mutation-taxonomy.json",
        "certification-policy.json", "public-llm-catalog.json", "BUILD_REPORT.json",
        "LITERATURE_GAPS.json", "TAMARIN_TIMEOUTS.json",
        "MUTATIONS_WITHOUT_ATTACK.json", "SEMANTIC_FIDELITY_GAPS.json",
        "EXISTING_RESOURCE_AUDIT.json", "FAILED_FAMILIES.json",
        "trusted-release-keys.json", "benchmark-isolation-manifest.json",
        "toolchain-lock.json",
    ]
    violations: list[dict[str, str]] = []
    for name in required_top:
        if not (library / name).is_file():
            violations.append({"code": "missing_top_level_file", "target": name})
    if violations:
        return {"passed": False, "violations": violations}

    registry = _load(library / "family-registry.json")
    literature = _load(library / "literature-matrix.json")
    sources = _load(library / "source-manifest.json")
    distance = _load(library / "family-distance-report.json")
    policy = _load(library / "certification-policy.json")
    catalog = _load(library / "public-llm-catalog.json")
    trusted_keys_path = library / "trusted-release-keys.json"
    trusted_keys_doc = _load(trusted_keys_path) if trusted_keys_path.is_file() else {"keys": {}}
    trusted_keys = trusted_keys_doc.get("keys", {}) if isinstance(trusted_keys_doc.get("keys"), dict) else {}
    try:
        current_toolchain = _current_toolchain()
    except Exception as exc:
        violations.append({"code": "toolchain_reinspection_failed", "target": str(exc)})
        current_toolchain = {}
    if current_toolchain:
        lock = _load(library / "toolchain-lock.json")
        locked_tamarin = lock.get("tamarin", {})
        locked_maude = lock.get("maude", {})
        expected_lock = {
            "tamarin_version": str(locked_tamarin.get("version", "")),
            "tamarin_binary_sha256": locked_tamarin.get("sha256"),
            "maude_version": str(locked_maude.get("version", "")),
            "maude_binary_sha256": locked_maude.get("active_binary_sha256"),
        }
        actual_lock = dict(current_toolchain)
        actual_lock["tamarin_version"] = actual_lock["tamarin_version"].split()[1].rstrip(",")
        if expected_lock != actual_lock:
            violations.append({"code": "toolchain_lock_mismatch", "target": "toolchain-lock.json"})

    families = registry.get("families", [])
    if len(families) != 24:
        violations.append({"code": "family_count_not_24", "target": str(len(families))})
    ids = [str(row.get("family_id", "")) for row in families if isinstance(row, dict)]
    if len(set(ids)) != len(ids) or "" in ids:
        violations.append({"code": "family_ids_not_unique", "target": "family-registry.json"})

    literature_ids = {str(row.get("family_id")) for row in literature.get("families", []) if isinstance(row, dict)}
    distance_ids = {str(row.get("family_id")) for row in distance.get("families", []) if isinstance(row, dict)}
    for family_id in ids:
        base = library / "families" / family_id
        for name in ("family.json", "literature-mapping.json"):
            if not (base / name).is_file():
                violations.append({"code": "candidate_metadata_missing", "target": f"{family_id}/{name}"})
        if family_id not in literature_ids:
            violations.append({"code": "literature_mapping_missing", "target": family_id})
        if family_id not in distance_ids:
            violations.append({"code": "distance_audit_missing", "target": family_id})

    for row in literature.get("families", []):
        if not isinstance(row, dict):
            continue
        if not any(row.get(key) for key in ("normative_sources", "formal_analysis_sources", "artifact_sources")):
            violations.append({"code": "family_has_no_primary_source", "target": str(row.get("family_id"))})
        for mapping in row.get("claim_mapping", []):
            if mapping.get("status") not in {"source_identified_pending_exact_text_review", "expert_reviewed"}:
                violations.append({"code": "invalid_claim_mapping_status", "target": str(row.get("family_id"))})

    for artifact in sources.get("local_artifacts", []):
        for file_row in artifact.get("files", []):
            if "sha256" not in file_row:
                continue
            source_map = {
                "tamarin-prover-official": "tamarin-prover-official",
                "anssi-tamarin-parser-models": "anssi-tamarin-parser",
                "bluetooth-pairing": "bluetooth-pairing-formal-verification",
                "wireguard": "soundverification-wireguard",
                "puf-model": "puf-model", "diodon-artifact": "diodon-artifact",
                "ikev2-models": "tamarin-ikev2", "v2x-self-revocation": "v2x-self-revocation",
                "cryptographic-domain-validation": "cryptographic-dv-tamarin-model",
                "openid4vci-holder-binding": "openid4vci-holder-binding",
            }
            path = ROOT / "knowledge_base" / "protocol_census" / "sources" / source_map[artifact["source_id"]] / file_row["path"]
            if not path.is_file():
                violations.append({"code": "pinned_source_missing", "target": str(path)})
            elif _sha256(path) != file_row["sha256"]:
                violations.append({"code": "pinned_source_hash_mismatch", "target": str(path)})

    valid_certified: set[str] = set()
    certificate_results: list[dict[str, Any]] = []
    for family_id in ids:
        cert_path = library / "families" / family_id / "certificate.json"
        if not cert_path.is_file():
            continue
        certificate = _load(cert_path)
        try:
            actual_bindings = _actual_bindings(library, family_id, current_toolchain)
        except Exception as exc:
            cert_violations = [f"certificate_evidence_recompute_failed:{type(exc).__name__}"]
        else:
            cert_violations = _certificate_violations(
                certificate,
                policy,
                trusted_keys,
                family_id=family_id,
                actual_bindings=actual_bindings,
            )
        certificate_results.append({"family_id": family_id, "passed": not cert_violations, "violations": cert_violations})
        if cert_violations:
            violations.extend({"code": code, "target": family_id} for code in cert_violations)
        else:
            valid_certified.add(family_id)

    catalog_ids = {str(row.get("family_id")) for row in catalog.get("certified_sketches", []) if isinstance(row, dict)}
    for row in catalog.get("certified_sketches", []):
        if not isinstance(row, dict):
            continue
        family_id = str(row.get("family_id", ""))
        cert_path = library / "families" / family_id / "certificate.json"
        if row.get("certificate_path") != f"families/{family_id}/certificate.json":
            violations.append({"code": "catalog_certificate_path_mismatch", "target": family_id})
        if not cert_path.is_file() or row.get("certificate_sha256") != _sha256(cert_path):
            violations.append({"code": "catalog_certificate_hash_mismatch", "target": family_id})
    leaked = sorted(catalog_ids - valid_certified)
    for family_id in leaked:
        violations.append({"code": "uncertified_family_in_llm_catalog", "target": family_id})
    if catalog_ids != valid_certified:
        violations.append({"code": "llm_catalog_certificate_set_mismatch", "target": ",".join(sorted(catalog_ids ^ valid_certified))})

    branch = catalog.get("selection_contract", {}).get("oneOf", [])
    has_no_applicable = any(
        isinstance(row, dict)
        and row.get("properties", {}).get("decision", {}).get("const") == "no_applicable_sketch"
        for row in branch
    )
    if not has_no_applicable:
        violations.append({"code": "no_applicable_sketch_branch_missing", "target": "public-llm-catalog.json"})

    return {
        "schema_version": "sylph-tr.verified-sketches-v2-audit/2.0",
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "passed": not violations,
        "counts": {
            "candidate_families": len(ids),
            "valid_certificates": len(valid_certified),
            "llm_catalog_entries": len(catalog_ids),
            "violations": len(violations),
        },
        "certificate_results": certificate_results,
        "violations": violations,
        "claim_boundary": "Passing this audit checks governance structure and certificate integrity; it does not itself prove a protocol property.",
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--library", type=Path, default=DEFAULT_LIBRARY)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    report = audit(args.library.resolve())
    output = args.output or args.library.resolve() / "AUDIT.json"
    output.write_text(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
