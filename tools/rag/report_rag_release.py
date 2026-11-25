"""Generate current RAG counts and qualification states from bound manifests."""
import argparse
from collections import Counter
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from sylph_tr.rag.deployment import load_release


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    release = load_release(ROOT, filename=str(args.release.resolve()) if args.release else None)
    if release is None:
        raise ValueError("no selected release")
    vector = json.loads((release["paths"]["vector_store"] / "manifest.json").read_text(encoding="utf-8"))
    catalog = json.loads(release["paths"]["public_catalog"].read_text(encoding="utf-8"))
    report = {"release_sha256": release["release_sha256"], "parent_documents": vector["document_count"],
        "document_types": vector["document_types"], "vectors": vector.get("vector_count", vector["document_count"]),
        "windows": vector.get("window_count"), "encoding_contract": vector.get("encoding_contract"),
        "public_references": len(catalog), "reference_roles": dict(Counter(r.get("knowledge", {}).get("reference_role", "legacy") for r in catalog)),
        "retrieval_defaults": release["retrieval_defaults"], "offline_validation": release["offline_validation"],
        "encoder_query_attested": False, "actual_model_delivery_attested": False,
        "mechanism_adoption_approved": False, "proof_authority": "none"}
    if args.output:
        args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
