"""Compare exact-source recovery with identical per-root context budgets, no LLM."""
import argparse
from collections import Counter
import importlib.util
import json
from pathlib import Path
import sqlite3
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from sylph_tr.rag.context_packages import ContextPackager


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--evaluation", type=Path, required=True)
    p.add_argument("--before", type=Path, required=True)
    p.add_argument("--recovered-manifest", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    spec = importlib.util.spec_from_file_location("sylph_tr.rag._frozen_context", args.before)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    baseline = module.ContextPackager(ROOT, "baseline")
    improved = ContextPackager(ROOT, "recovery", recovered_manifest=args.recovered_manifest)
    report = json.loads(args.evaluation.read_text(encoding="utf-8"))
    ids = [p["root"] for row in report["conditions"]["hybrid_no_graph"]["rows"] for p in row["packages"]]
    results = {}
    with sqlite3.connect(ROOT / "knowledge_base/active/tamarin_rag.sqlite3") as connection:
        for name, packager in (("before", baseline), ("recovered", improved)):
            rows = []
            for identifier in ids:
                metadata = json.loads(connection.execute("SELECT metadata_json FROM chunks WHERE chunk_id=?", (identifier,)).fetchone()[0])
                package = packager.package({**metadata, "context_type": "code_example"}, token_budget=6000)["context_package"]
                rows.append({"root": identifier, "eligible": package["eligible"], "status": package["status"],
                    "unresolved": package["unresolved_symbols"], "omitted": len(package["omitted_chunk_ids"]),
                    "fragments": len(package["fragment_or_mixed_unit_ids"]),
                    "recovered_units": sum("recovered_source_span" in u for u in package["units"])})
            results[name] = {"occurrences": len(rows), "status_counts": dict(Counter(r["status"] for r in rows)),
                "unresolved_occurrences": sum(len(r["unresolved"]) for r in rows),
                "omitted_occurrences": sum(r["omitted"] for r in rows), "fragment_occurrences": sum(r["fragments"] for r in rows),
                "recovered_unit_occurrences": sum(r["recovered_units"] for r in rows), "rows": rows}
    output = {"scope": "same 43 root occurrences; independent 6000 lexical-token budget per root; not global retrieval evaluation",
              "mechanism_adoption_approved": False, "conditions": results, "model_calls": 0, "proof_calls": 0}
    args.output.write_text(json.dumps(output, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({k: {f: v for f, v in r.items() if f != "rows"} for k, r in results.items()}))


if __name__ == "__main__":
    main()
