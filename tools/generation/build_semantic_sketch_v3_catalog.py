from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
from pathlib import Path
from typing import Any, Mapping


ROOT = Path(__file__).resolve().parents[2]
LIBRARY = ROOT / "knowledge_base" / "verified_sketches-v2"
SEMANTIC_LIBRARY = ROOT / "knowledge_base" / "semantic_sketches-v3"
SOURCE = SEMANTIC_LIBRARY / "profiles.json"
OUTPUT = SEMANTIC_LIBRARY / "catalog.json"


def _read(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"expected JSON object: {path}")
    return value


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _slug(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", value.lower()).strip("_")


def _property_contract(document: Mapping[str, Any]) -> list[str]:
    rows = document.get("properties", [])
    if not isinstance(rows, list):
        raise ValueError("property AST properties must be a list")
    result: list[str] = []
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        value = row.get("tamarin_lemma") or row.get("property_id") or row.get("name") or row.get("id")
        if value:
            result.append(str(value))
    if not result:
        raise ValueError("property AST exposes no named security contract")
    return sorted(set(result))


def _mutation_rows(family_dir: Path) -> list[dict[str, Any]]:
    suite_path = family_dir / "mutation-suite.json"
    if suite_path.exists():
        suite = _read(suite_path)
        rows = suite.get("mutations")
        if not isinstance(rows, list) or not rows:
            raise ValueError(f"empty mutation suite: {family_dir.name}")
        return [copy.deepcopy(dict(row)) for row in rows if isinstance(row, Mapping)]
    return [{
        "mutation_id": _read(family_dir / "mutant" / "mutation.json").get("mutation_id"),
        "fault_class": None,
        "mutant_path": "mutant",
        "repair_path": "repair",
    }]


def _diagnostics(profile: Mapping[str, Any], family_dir: Path) -> list[dict[str, Any]]:
    holes = profile.get("decision_holes")
    if not isinstance(holes, list) or len(holes) < 3:
        raise ValueError(f"{family_dir.name} must expose at least three semantic decisions")
    result: list[dict[str, Any]] = []
    seen_holes: set[str] = set()
    for suite_row in _mutation_rows(family_dir):
        mutant_path = str(suite_row.get("mutant_path", "mutant"))
        repair_path = str(suite_row.get("repair_path", "repair"))
        mutation = _read(family_dir / mutant_path / "mutation.json")
        fault_class = str(suite_row.get("fault_class") or mutation.get("fault_class") or mutation.get("classification") or "")
        candidates = [
            hole for hole in holes
            if isinstance(hole, Mapping) and fault_class in hole.get("diagnostic_fault_classes", [])
        ]
        if len(candidates) != 1:
            raise ValueError(
                f"{family_dir.name}/{mutation.get('mutation_id')} maps to {len(candidates)} decision holes"
            )
        hole = candidates[0]
        decision_id = str(hole["id"])
        if decision_id in seen_holes:
            raise ValueError(f"duplicate diagnostic decision mapping: {family_dir.name}/{decision_id}")
        seen_holes.add(decision_id)
        mutation_id = str(mutation.get("mutation_id") or suite_row.get("mutation_id") or "")
        if not mutation_id:
            raise ValueError(f"mutation id missing: {family_dir.name}/{mutant_path}")
        patch_path = SEMANTIC_LIBRARY / "repair-patches" / family_dir.name / f"{mutation_id}.json"
        if not patch_path.exists():
            raise ValueError(f"semantic v3 deterministic repair patch missing: {family_dir.name}/{mutation_id}")
        typed_path = mutation.get("typed_path")
        if not isinstance(typed_path, list) or not typed_path:
            typed_path = ["reviewed_variant", mutation_id]
        result.append({
            "diagnostic_id": mutation_id,
            "decision_id": decision_id,
            "fault_class": fault_class,
            "secure_value": hole["secure_value"],
            "fault_value": hole["fault_value"],
            "constraint_id": hole["constraint_id"],
            "mutation_operator": f"apply_{_slug(mutation_id)}",
            "repair_operator": f"repair_{_slug(mutation_id)}",
            "mutation_typed_path": copy.deepcopy(typed_path),
            "mutant_path": mutant_path,
            "repair_path": repair_path,
            "repair_patch_path": str(patch_path.relative_to(ROOT)).replace("\\", "/"),
            "repair_patch_sha256": _sha256(patch_path),
            "target_lemmas": copy.deepcopy(mutation.get("target_lemmas", [])),
            "expected_properties": copy.deepcopy(mutation.get("expected_properties", {})),
            "evidence_classification": mutation.get("classification"),
        })
    return sorted(result, key=lambda row: row["diagnostic_id"])


def build_catalog() -> dict[str, Any]:
    source = _read(SOURCE)
    if source.get("schema_version") != "sylph-tr.semantic-profile-source/3.1":
        raise ValueError("unsupported semantic profile source")
    registry = _read(LIBRARY / "family-registry.json")
    certified = {
        str(row["family_id"])
        for row in registry.get("families", [])
        if isinstance(row, Mapping) and row.get("status") == "certified_pair" and row.get("llm_eligible") is True
    }
    catalog_entries = {
        str(row["family_id"]): row
        for row in _read(LIBRARY / "public-llm-catalog.json").get("certified_sketches", [])
        if isinstance(row, Mapping)
    }
    profiles = source.get("profiles")
    if not isinstance(profiles, list):
        raise ValueError("semantic profiles must be a list")
    profile_ids = {str(row.get("family_id")) for row in profiles if isinstance(row, Mapping)}
    if profile_ids != certified or len(profiles) != len(certified) or len(certified) != 15:
        raise ValueError(
            f"semantic profiles must exactly cover 15 signed families; missing={sorted(certified-profile_ids)}, "
            f"extra={sorted(profile_ids-certified)}"
        )

    pilots: list[dict[str, Any]] = []
    for raw in profiles:
        if not isinstance(raw, Mapping):
            raise ValueError("malformed semantic profile")
        row = copy.deepcopy(dict(raw))
        family_id = str(row["family_id"])
        family_dir = LIBRARY / "families" / family_id
        entry = catalog_entries.get(family_id)
        if not isinstance(entry, Mapping):
            raise ValueError(f"signed public catalog entry missing: {family_id}")
        certificate_path = LIBRARY / str(entry["certificate_path"])
        requirements = family_dir / "requirement-ast.json"
        threat = family_dir / "threat-model.json"
        properties = family_dir / "property-ast.json"
        correct_model = family_dir / "correct" / "model.spthy"
        correct_ir = family_dir / "correct" / "protocol-ir.json"
        row["pilot_id"] = f"{family_id}/v3"
        row["security_contract"] = _property_contract(_read(properties))
        row["diagnostic_profiles"] = _diagnostics(row, family_dir)
        row["evidence_bindings"] = {
            "certificate_sha256": _sha256(certificate_path),
            "requirement_ast_sha256": _sha256(requirements),
            "threat_model_sha256": _sha256(threat),
            "property_ast_sha256": _sha256(properties),
            "correct_model_sha256": _sha256(correct_model),
            "correct_ir_sha256": _sha256(correct_ir),
            "signed_v2_catalog_authority": str(entry.get("authority")),
        }
        row["composition_policy"] = {
            "decision_count": len(row["decision_holes"]),
            "normal_generation_requires_each_choice_secure": True,
            "isolated_attack_allows_exactly_one_evidence_backed_fault": True,
            "unbacked_faults_are_online_diagnostics_only": True,
        }
        pilots.append(row)

    diagnostics = sum(len(row["diagnostic_profiles"]) for row in pilots)
    return {
        "schema_version": "sylph-tr.semantic-sketch-catalog/3.1",
        "authority": "semantic_design_evidence_only_fresh_tamarin_required",
        "claim_boundary": (
            "All fifteen entries are bound to signed v2 certified families. Semantic choices are host-validated; "
            "only evidence-backed diagnostic profiles map to reviewed mutant/repair variants, and every instance "
            "still requires fresh Tamarin verification."
        ),
        "coverage": {
            "certified_family_count": len(pilots),
            "decision_count": sum(len(row["decision_holes"]) for row in pilots),
            "evidence_backed_diagnostic_count": diagnostics,
            "all_signed_v2_families_covered": True,
        },
        "pilots": sorted(pilots, key=lambda row: row["pilot_id"]),
        "rag_views": {
            "public_generation": [
                "title", "message_fields", "field_producers", "authenticated_bindings",
                "transcript_components", "key_confirmation", "state_lifecycle", "compromise_policy",
                "security_contract", "decision_holes", "composition_policy"
            ],
            "benchmark_private": ["diagnostic_profiles", "evidence_bindings"],
            "forbidden_to_blind_generation_model": [
                "mutant/model.spthy", "repair/model.spthy", "attack-report.json", "patch.json",
                "diagnostic_profiles", "secure_value", "fault_value", "constraint_id"
            ],
        },
        "blind_test_policy": {
            "split_unit": "protocol_family",
            "target_family_rag_excluded": True,
            "target_secure_and_fault_labels_hidden": True,
            "mutant_repair_and_attack_artifacts_hidden": True,
            "host_only_response_schema_allowed": True,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    catalog = build_catalog()
    rendered = json.dumps(catalog, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    if args.check:
        if not OUTPUT.exists() or OUTPUT.read_text(encoding="utf-8") != rendered:
            raise SystemExit("semantic v3 catalog is stale; rebuild it")
    else:
        OUTPUT.write_text(rendered, encoding="utf-8", newline="\n")
    print(json.dumps(catalog["coverage"], ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
