"""Fail-closed audit of the nine preregistered phase-five conditions."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    server = (ROOT / "src" / "sylph_tr" / "benchmark" / "server.py").read_text(encoding="utf-8")
    workflow = (ROOT / "src" / "sylph_tr" / "obligations" / "workflow.py").read_text(encoding="utf-8")
    hybrid = (ROOT / "src" / "sylph_tr" / "rag" / "hybrid.py").read_text(encoding="utf-8")
    rows = {
        "A_closed_book": {"implemented": '"closed_book"' in server, "control": "retrieval_mode=closed_book"},
        "B_bm25_only": {"implemented": '"bm25_only"' in server and '"bm25_only"' in hybrid, "control": "retrieval_mode=bm25_only"},
        "C_vector_only": {"implemented": '"vector_only"' in server and '"vector_only"' in hybrid, "control": "retrieval_mode=vector_only"},
        "D_hybrid_no_graph": {"implemented": '"hybrid_no_graph"' in server, "control": "retrieval_mode=hybrid_no_graph"},
        "E_hybrid_graph_no_obligation_guidance": {"implemented": "obligation_guidance_enabled" in server and "obligation_guidance_enabled" in workflow, "control": "retrieval_mode=hybrid; obligation_guidance_enabled=false; strict audit remains on"},
        "F_hybrid_graph_obligation_closure": {"implemented": "obligation_guidance_enabled" in server, "control": "retrieval_mode=hybrid; obligation_guidance_enabled=true; single_generation"},
        "G_full_without_search": {"implemented": '"single_generation"' in server, "control": "search_ablation=single_generation"},
        "H_full_without_governance": {"implemented": False, "control": None, "blocker": "No isolated ungoverned index/runtime exists; bypassing production governance would risk unauthorized leakage."},
        "I_full_system": {"implemented": '"full_verifier_guided_search"' in server, "control": "production defaults"},
    }
    report = {
        "schema_version": "sylph-tr.phase5-condition-audit/1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "conditions": rows,
        "implemented_count": sum(row["implemented"] for row in rows.values()),
        "formal_matrix_ready": all(row["implemented"] for row in rows.values()),
        "production_deployed": False,
        "deployment_blocker": "Phase-four serialized experiment is active; restarting the backend would invalidate its latency and recovery evidence.",
        "policy": "Unsupported or non-independent conditions stop the formal matrix; they are never aliased to another condition.",
    }
    args.output.resolve().parent.mkdir(parents=True, exist_ok=True)
    args.output.resolve().write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps({"output": str(args.output.resolve()), "implemented_count": report["implemented_count"], "formal_matrix_ready": report["formal_matrix_ready"]}, ensure_ascii=False))
    return 0 if report["formal_matrix_ready"] else 3


if __name__ == "__main__":
    raise SystemExit(main())
