"""Update analyst source hints for v4 cards, without accepting any claim."""
import argparse
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.hashing import canonical_sha256


def _module(root, name):
    path = root / "tools/evaluation" / name
    spec = importlib.util.spec_from_file_location(name.removesuffix(".py"), path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def build_dossier(root=ROOT):
    base = root / "artifacts/layer1-handoff-20260923"
    catalog = json.loads((base / "rfc-rag-development-catalog-v4.json").read_text(encoding="utf8"))
    packet = json.loads((base / "rfc-rag-claim-review-packet-v2.json").read_text(encoding="utf8"))
    previous = json.loads((base / "rfc-rag-claim-evidence-dossier-v1.json").read_text(encoding="utf8"))
    old_module = _module(root, "build_rfc_rag_claim_evidence_dossier.py")
    if (catalog != _module(root, "prepare_rfc_rag_development_catalog_v4.py").build_snapshot(root)
            or packet != _module(root, "build_rfc_rag_claim_review_packet_v2.py").build_packet(root)
            or previous != old_module.build_dossier(root)):
        raise ValueError("Exact v4 card, packet, and v1 dossier parents are required")
    hints = deepcopy(old_module._SUGGESTIONS)
    hints["knowledge-jws-key-trust"]["/knowledge/reference_fragment"] = (
        "source_direct", (0, 1),
        "Both sentences paraphrase RFC 7515 sections 6 and 10.3; task-specific trust advice moved to usage_notes.")
    hints["knowledge-jws-key-trust"]["/knowledge/usage_notes"] = (
        "application_condition", (),
        "The task must supply its trust association, and host policy limits the card to advice.")
    hints["knowledge-tamarin-state-resources"]["/semantic_intent"] = (
        "source_direct", (0,), "The manual directly defines linear consumption and persistent availability.")
    hints["knowledge-tamarin-state-resources"]["/knowledge/reference_fragment"] = (
        "source_direct", (0,), "Only the manual's linear/persistent fact semantics remain in this field.")
    hints["knowledge-tamarin-state-resources"]["/knowledge/usage_notes"] = (
        "modeling_inference", (0,),
        "Ledger scope, initialization and proof obligations are model choices, not manual guarantees.")
    hints["knowledge-hotp-attempt-window"]["/knowledge/reference_fragment"] = (
        "source_direct", (0, 1, 2),
        "This field now paraphrases only RFC 4226 sections 7.2-7.3 and RFC 6238 section 4.2.")

    cards = {card["document_id"]: card for card in catalog["documents"]}
    if set(hints) != set(cards):
        raise ValueError("Analyst suggestions do not match the current cards")
    entries = []
    for review in packet["claim_reviews"]:
        identifier = review["document_id"]
        claims = review["claims"]
        if set(hints[identifier]) != {claim["field_path"] for claim in claims}:
            raise ValueError("Analyst suggestions do not cover current claims")
        sources = cards[identifier]["source_ids"]
        for claim in claims:
            kind, indexes, basis = hints[identifier][claim["field_path"]][:3]
            support = [sources[index] for index in indexes]
            if (kind not in {"source_direct", "modeling_inference", "application_condition"}
                    or (kind == "source_direct" and not support) or not basis):
                raise ValueError("Invalid analyst source suggestion")
            action = ("check_source_interpretation" if kind == "source_direct" else
                      "check_application_context" if kind == "application_condition" else
                      "check_modeling_scope")
            entries.append({
                "document_id": identifier, "claim_id": claim["claim_id"],
                "field_path": claim["field_path"], "suggested_evidence_type": kind,
                "support_source_ids": support, "basis": basis,
                "review_action": action, "review_status": "unassessed",
            })
    body = {
        "schema_version": "sylph-tr.rfc-rag-claim-evidence-dossier/2.0",
        "status": "analyst_suggestions_pending_independent_review",
        "catalog_snapshot_sha256": catalog["snapshot_sha256"],
        "review_packet_sha256": packet["packet_sha256"],
        "previous_dossier_sha256": previous["dossier_sha256"],
        "entries": entries,
    }
    return {**body, "dossier_sha256": canonical_sha256(body)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT /
                        "artifacts/layer1-handoff-20260923/rfc-rag-claim-evidence-dossier-v2.json")
    args = parser.parse_args()
    dossier = build_dossier()
    content = json.dumps(dossier, ensure_ascii=False, indent=2) + "\n"
    if args.output.exists() and args.output.read_text(encoding="utf8") != content:
        raise ValueError("Existing dossier differs; choose a new output path")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    if not args.output.exists():
        args.output.write_text(content, encoding="utf8")
    print(json.dumps({"claims": len(dossier["entries"]), "status": dossier["status"],
                      "output": str(args.output)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
