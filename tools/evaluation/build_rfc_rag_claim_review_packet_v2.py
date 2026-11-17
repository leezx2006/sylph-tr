"""Make a new blank claim review packet for the source-separated v4 cards."""
import argparse
import importlib.util
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.knowledge_claim_review import claim_review_template


def _builder(root, name, function):
    path = root / "tools/evaluation" / name
    spec = importlib.util.spec_from_file_location(name.removesuffix(".py"), path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return getattr(module, function)(root)


def build_packet(root=ROOT):
    base = root / "artifacts/layer1-handoff-20260923"
    catalog = json.loads((base / "rfc-rag-development-catalog-v4.json").read_text(encoding="utf8"))
    previous = json.loads((base / "rfc-rag-claim-review-packet-v1.json").read_text(encoding="utf8"))
    if (catalog != _builder(root, "prepare_rfc_rag_development_catalog_v4.py", "build_snapshot")
            or previous != _builder(root, "build_rfc_rag_claim_review_packet.py", "build_packet")
            or catalog["reviewed_public_snapshot"] is not False
            or catalog["runtime_admission_granted"] is not False):
        raise ValueError("Exact pending v4 catalog and v1 packet are required")
    body = {
        "schema_version": "sylph-tr.rfc-rag-claim-review-packet/2.0",
        "status": "pending_independent_review",
        "catalog_snapshot_sha256": catalog["snapshot_sha256"],
        "previous_packet_sha256": previous["packet_sha256"],
        "claim_reviews": [claim_review_template(card) for card in catalog["documents"]],
    }
    return {**body, "packet_sha256": canonical_sha256(body)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT /
                        "artifacts/layer1-handoff-20260923/rfc-rag-claim-review-packet-v2.json")
    args = parser.parse_args()
    packet = build_packet()
    content = json.dumps(packet, ensure_ascii=False, indent=2) + "\n"
    if args.output.exists() and args.output.read_text(encoding="utf8") != content:
        raise ValueError("Existing packet differs; choose a new output path")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    if not args.output.exists():
        args.output.write_text(content, encoding="utf8")
    print(json.dumps({"cards": len(packet["claim_reviews"]),
                      "claims": sum(len(row["claims"]) for row in packet["claim_reviews"]),
                      "status": packet["status"], "output": str(args.output)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
