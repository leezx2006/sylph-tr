from __future__ import annotations

import hashlib
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "knowledge_base" / "semantic_sketches-v3"
CATALOG = BASE / "catalog.json"


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
    pilots = sorted(catalog["pilots"], key=lambda row: row["family_id"])
    family_ids = [str(row["family_id"]) for row in pilots]
    leave_one_out = []
    oracle_tasks = []
    for pilot in pilots:
        family_id = str(pilot["family_id"])
        leave_one_out.append({
            "task_id": f"loo/{family_id}",
            "target_pilot_id": pilot["pilot_id"],
            "target_family_id": family_id,
            "excluded_rag_family_ids": [family_id],
            "eligible_rag_family_ids": [value for value in family_ids if value != family_id],
            "requirement_ast_sha256": pilot["evidence_bindings"]["requirement_ast_sha256"],
            "threat_model_sha256": pilot["evidence_bindings"]["threat_model_sha256"],
            "property_ast_sha256": pilot["evidence_bindings"]["property_ast_sha256"],
            "labels_exposed_to_model": False,
        })
        oracle_tasks.append({
            "task_id": f"loo/{family_id}",
            "target_pilot_id": pilot["pilot_id"],
            "secure_choices": {
                str(hole["id"]): hole["secure_value"] for hole in pilot["decision_holes"]
            },
            "diagnostic_ids": [row["diagnostic_id"] for row in pilot["diagnostic_profiles"]],
        })
    folds = []
    for fold_index in range(5):
        test = family_ids[fold_index * 3 : (fold_index + 1) * 3]
        train = [value for value in family_ids if value not in test]
        folds.append({
            "fold_id": f"family-fold-{fold_index + 1}",
            "test_family_ids": test,
            "retrieval_family_ids": train,
            "cross_family_only": True,
            "oracle_material_available_to_model": False,
        })
    oracle = {
        "schema_version": "sylph-tr.semantic-v3-blind-oracle/1.0",
        "authority": "host_evaluator_only_forbidden_to_generation_model",
        "tasks": oracle_tasks,
    }
    oracle_path = BASE / "blind-oracle.json"
    oracle_path.write_text(json.dumps(oracle, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    manifest = {
        "schema_version": "sylph-tr.semantic-v3-blind-splits/1.0",
        "split_unit": "protocol_family",
        "family_count": len(family_ids),
        "leave_one_family_out_tasks": leave_one_out,
        "five_fold_family_splits": folds,
        "isolation_invariants": [
            "target family is absent from retrieved RAG units",
            "secure and fault labels are absent from the LLM request",
            "mutant, repair, attack trace, patch, and diagnostic metadata are host-only",
            "scoring joins the oracle only after model output is frozen",
        ],
        "oracle_sha256": _sha(oracle_path),
        "oracle_authority": "host_only_not_an_llm_input",
    }
    manifest_path = BASE / "blind-splits.json"
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps({"families": len(family_ids), "loo_tasks": len(leave_one_out), "folds": len(folds)}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
