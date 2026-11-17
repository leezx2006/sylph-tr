"""Retrieve advisory cards for unreviewed RFC v5 inputs without model calls."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.rag.benchmark_rag_isolation import resolve_benchmark_rag_policy
from sylph_tr.rag.semantic_action_rag import build_ranked_semantic_action_retrieval


def read(path):
    return json.loads(path.read_text(encoding="utf8"))


def build_probe(root=ROOT, *, catalog_name="rfc-rag-development-catalog-v2.json"):
    if catalog_name not in {"rfc-rag-development-catalog.json",
                            "rfc-rag-development-catalog-v2.json"}:
        raise ValueError("unknown RFC development catalog")
    phase = root / "artifacts/layer1-handoff-20260923"
    snapshot = read(phase / catalog_name)
    assert snapshot["snapshot_sha256"] == canonical_sha256({k: v for k, v in snapshot.items() if k != "snapshot_sha256"})
    assert snapshot["reviewed_public_snapshot"] is False
    cases = {}
    for identity, task in (("rfc6238_fragment", "totp-development"),
                           ("rfc9449_fragment", "dpop-development")):
        request = read(phase / "real-source-review-v5" / f"{identity}-request.json")
        audit = read(phase / "real-source-review-v5" / f"{identity}-audit.json")
        source = request["natural_language"]
        assert text_sha256(source) == audit["source_sha256"]
        assert not audit["runtime_admission_granted"] and not audit["normal_generation_eligible"]
        policy = resolve_benchmark_rag_policy(task, host_manifest=snapshot["manifest"])
        evidence = build_ranked_semantic_action_retrieval(
            natural_language=source, trusted_catalog=snapshot["documents"],
            benchmark_policy=policy, ranking_mode="bm25_rrf", phase="initial")
        result = evidence["retrieval"]
        cases[identity] = {
            "task_id": task, "source_sha256": audit["source_sha256"],
            "proposal_sha256": audit["proposal_sha256"],
            "retrieval_sha256": result["retrieval_sha256"],
            "ranking_sha256": evidence["ranking"]["ranking_sha256"],
            "selected_document_ids": [row["document_id"] for row in result["retrieved_units"]],
            "excluded_by_topic": [key for key, value in evidence["ranking"]["compatibility"].items()
                                  if value.get("reason") == "retrieval_anchor_absent"],
            "excluded_by_family": result["isolation_audit"]["blocked_document_ids"],
            "retrieved_target_family": result["retrieved_target_family"],
            "retrieval": result, "ranking": evidence["ranking"],
        }
    body = {"schema_version": "sylph-tr.rfc-rag-development-probe/1.0",
            "status": "unreviewed_retrieval_only_no_quality_conclusion",
            "catalog_snapshot_sha256": snapshot["snapshot_sha256"],
            "cases": cases, "model_calls": 0, "prover_calls": 0,
            "normal_generation_eligible": False, "runtime_admission_granted": False}
    return {**body, "probe_sha256": canonical_sha256(body)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog-name", choices=("rfc-rag-development-catalog.json",
                        "rfc-rag-development-catalog-v2.json"),
                        default="rfc-rag-development-catalog-v2.json")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    probe = build_probe(catalog_name=args.catalog_name)
    output = args.output or ROOT / "artifacts/layer1-handoff-20260923" / (
        "rfc-rag-development-retrieval-v2.json"
        if args.catalog_name.endswith("-v2.json") else "rfc-rag-development-retrieval.json")
    content = json.dumps(probe, ensure_ascii=False, indent=2) + "\n"
    if output.exists() and output.read_text(encoding="utf8") != content:
        raise ValueError("Existing probe differs; choose a new output path")
    output.parent.mkdir(parents=True, exist_ok=True)
    if not output.exists():
        output.write_text(content, encoding="utf8")
    print(json.dumps({"cases": len(probe["cases"]), "selected": {
        key: value["selected_document_ids"] for key, value in probe["cases"].items()},
        "model_calls": 0, "prover_calls": 0, "output": str(output)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
