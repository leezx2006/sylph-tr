"""Freeze a blank, source-bound claim review packet for RFC development cards."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.knowledge_claim_review import claim_review_template


def build_packet(root=ROOT):
    catalog_path = root / "artifacts/layer1-handoff-20260923/rfc-rag-development-catalog-v3.json"
    catalog = json.loads(catalog_path.read_text(encoding="utf8"))
    if (catalog["schema_version"] != "sylph-tr.rfc-rag-development-snapshot/3.0"
            or catalog["snapshot_sha256"] != canonical_sha256({
                key: value for key, value in catalog.items() if key != "snapshot_sha256"})
            or catalog["reviewed_public_snapshot"] is not False
            or catalog["runtime_admission_granted"] is not False):
        raise ValueError("Expected exact pending v3 development catalog")
    body = {
        "schema_version": "sylph-tr.rfc-rag-claim-review-packet/1.0",
        "status": "pending_independent_review",
        "catalog_snapshot_sha256": catalog["snapshot_sha256"],
        "claim_reviews": [claim_review_template(card) for card in catalog["documents"]],
    }
    return {**body, "packet_sha256": canonical_sha256(body)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT /
                        "artifacts/layer1-handoff-20260923/rfc-rag-claim-review-packet-v1.json")
    args = parser.parse_args()
    packet = build_packet()
    content = json.dumps(packet, ensure_ascii=False, indent=2) + "\n"
    if args.output.exists() and args.output.read_text(encoding="utf8") != content:
        raise ValueError("Existing review packet differs; choose a new output path")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    if not args.output.exists():
        args.output.write_text(content, encoding="utf8")
    print(json.dumps({"cards": len(packet["claim_reviews"]),
                      "claims": sum(len(row["claims"]) for row in packet["claim_reviews"]),
                      "status": packet["status"], "output": str(args.output)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
