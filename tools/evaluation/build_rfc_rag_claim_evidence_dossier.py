"""Bind analyst source hints to each pending RFC knowledge-card claim.

This is a review aid, never an independent reviewer decision or public release.
"""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.knowledge_claim_review import claim_review_template


_FROZEN_CATALOG_V3_SHA256 = "bec22b0b8bef508ac21f21d7d03d8e8b4721e6310075b72a95ec709f49db3d69"


# Values: suggested type, indexes in the card's source_ids, rationale, action.
# A mixed field is conservatively a modeling inference until it is split and reviewed.
_SUGGESTIONS = {
    "knowledge-jws-key-trust": {
        "/semantic_intent": ("modeling_inference", (0, 1), "Synthesis of key selection in RFC 7515 section 6 and signer attribution in section 10.3."),
        "/knowledge/inputs/0": ("source_direct", (0,), "Section 6 is explicitly about the recipient of a JWS."),
        "/knowledge/inputs/1": ("source_direct", (0,), "Section 6 identifies a key, including via the jwk header parameter."),
        "/knowledge/inputs/2": ("application_condition", (), "The actual application trust criterion must come from the task, not from a JWS header."),
        "/knowledge/preconditions/0": ("source_direct", (0,), "Section 6 requires the recipient to determine the validation key."),
        "/knowledge/preconditions/1": ("source_direct", (1,), "Section 10.3 requires authenticated origin of the public key to identify the signing party."),
        "/knowledge/negative_conditions/0": ("modeling_inference", (0, 1), "A JWK can identify a key, while key-origin authentication is separately required for party attribution."),
        "/knowledge/negative_conditions/1": ("source_direct", (1,), "Section 10.3 says the signing party is unknown without authenticated key origin."),
        "/knowledge/abstractions/0": ("modeling_inference", (), "This is a boundary of the symbolic model, not an RFC 7515 assertion."),
        "/knowledge/reference_fragment": ("modeling_inference", (0, 1), "Combines two source summaries with an application-side trust requirement.", "split_mixed_claim"),
        "/knowledge/usage_notes": ("application_condition", (), "The advisory-use restriction is a host policy, not a JWS rule."),
    },
    "knowledge-tamarin-state-resources": {
        "/semantic_intent": ("modeling_inference", (0,), "Combines the manual's fact semantics with a once-only ledger design obligation.", "split_mixed_claim"),
        "/knowledge/inputs/0": ("application_condition", (), "The task must declare which state resource is being modeled."),
        "/knowledge/inputs/1": ("application_condition", (), "The task must supply the owner or access role; the manual does not choose one."),
        "/knowledge/inputs/2": ("application_condition", (), "The acceptance event is task-specific."),
        "/knowledge/preconditions/0": ("application_condition", (), "State identity and lifetime need an explicit task contract."),
        "/knowledge/preconditions/1": ("modeling_inference", (0,), "Checking and updating the same scoped resource is a proposed once-only pattern, not a manual theorem."),
        "/knowledge/state_effects/0": ("modeling_inference", (0,), "Linear consumption is defined by the manual; choosing it for acceptance is a model decision."),
        "/knowledge/negative_conditions/0": ("modeling_inference", (0,), "A never-removed persistent fact cannot by itself represent a consumed permission."),
        "/knowledge/negative_conditions/1": ("modeling_inference", (0,), "A newly created permission per attempt would permit another acceptance unless constrained elsewhere."),
        "/knowledge/abstractions/0": ("modeling_inference", (0,), "Fact syntax alone does not establish the stated security properties; a lemma and assumptions are needed."),
        "/knowledge/reference_fragment": ("modeling_inference", (0,), "Mixes direct manual semantics and a proposed state-transition use.", "split_mixed_claim"),
        "/knowledge/usage_notes": ("modeling_inference", (0,), "Mixes direct fact behavior with analyst ledger and replay caveats.", "split_mixed_claim"),
    },
    "knowledge-hotp-attempt-window": {
        "/semantic_intent": ("modeling_inference", (0, 1, 2), "Synthesis across HOTP validation/throttling and the distinct TOTP time factor."),
        "/knowledge/inputs/0": ("source_direct", (1,), "RFC 4226 section 7.3 describes per-HOTP-device throttling state."),
        "/knowledge/inputs/1": ("source_direct", (0, 1), "Sections 7.2 and 7.3 describe server counter and attempt state."),
        "/knowledge/inputs/2": ("source_direct", (1,), "Section 7.3 defines a maximum number of validation attempts."),
        "/knowledge/preconditions/0": ("application_condition", (), "The task must establish whether HOTP counter semantics apply; TOTP alone does not."),
        "/knowledge/state_effects/0": ("modeling_inference", (0, 1), "The card combines two possible server state changes; the selected task policy determines which transition to model."),
        "/knowledge/negative_conditions/0": ("modeling_inference", (0, 2), "The no-transfer warning follows from HOTP counter advancement versus TOTP time-step input."),
        "/knowledge/negative_conditions/1": ("modeling_inference", (1,), "A counter reset each session cannot implement the section 7.3 across-session requirement."),
        "/knowledge/abstractions/0": ("modeling_inference", (), "The symbolic ideal-term limitation is a modeling caveat, not a claim in these RFC sections."),
        "/knowledge/reference_fragment": ("modeling_inference", (0, 1, 2), "Mixes direct RFC summaries with the cross-protocol no-transfer inference.", "split_mixed_claim"),
        "/knowledge/usage_notes": ("modeling_inference", (0, 2), "Correctly labels the transfer warning as an analyst inference, which still needs independent review."),
    },
}


def build_dossier(root=ROOT):
    base = root / "artifacts/layer1-handoff-20260923"
    packet = json.loads((base / "rfc-rag-claim-review-packet-v1.json").read_text(encoding="utf8"))
    catalog = json.loads((base / "rfc-rag-development-catalog-v3.json").read_text(encoding="utf8"))
    if (packet["packet_sha256"] != canonical_sha256({
            key: value for key, value in packet.items() if key != "packet_sha256"})
            or catalog["snapshot_sha256"] != _FROZEN_CATALOG_V3_SHA256
            or catalog["snapshot_sha256"] != canonical_sha256({
                key: value for key, value in catalog.items() if key != "snapshot_sha256"})
            or packet["catalog_snapshot_sha256"] != catalog["snapshot_sha256"]
            or packet["status"] != "pending_independent_review"
            or packet["schema_version"] != "sylph-tr.rfc-rag-claim-review-packet/1.0"):
        raise ValueError("Frozen v3 catalog and pending review packet are required")
    cards = {card["document_id"]: card for card in catalog["documents"]}
    if set(_SUGGESTIONS) != set(cards):
        raise ValueError("Analyst hints do not cover the current cards")
    if packet["claim_reviews"] != [claim_review_template(card)
                                    for card in catalog["documents"]]:
        raise ValueError("Review packet differs from current frozen card claims")
    entries = []
    for review in packet["claim_reviews"]:
        identifier = review["document_id"]
        hints = _SUGGESTIONS[identifier]
        claims = review["claims"]
        if set(hints) != {claim["field_path"] for claim in claims}:
            raise ValueError("Analyst hints do not cover every current claim")
        sources = cards[identifier]["source_ids"]
        for claim in claims:
            field_path = claim["field_path"]
            data = hints[field_path]
            kind, indexes, basis = data[:3]
            action = data[3] if len(data) == 4 else (
                "check_source_interpretation" if kind == "source_direct" else
                "check_application_context" if kind == "application_condition" else
                "check_modeling_scope")
            support = [sources[index] for index in indexes]
            if (kind not in {"source_direct", "modeling_inference", "application_condition"}
                    or (kind == "source_direct" and not support) or not basis):
                raise ValueError("Invalid analyst hint")
            entries.append({
                "document_id": identifier, "claim_id": claim["claim_id"],
                "field_path": field_path, "suggested_evidence_type": kind,
                "support_source_ids": support, "basis": basis,
                "review_action": action, "review_status": "unassessed",
            })
    body = {
        "schema_version": "sylph-tr.rfc-rag-claim-evidence-dossier/1.0",
        "status": "analyst_suggestions_pending_independent_review",
        "catalog_snapshot_sha256": catalog["snapshot_sha256"],
        "review_packet_sha256": packet["packet_sha256"],
        "entries": entries,
    }
    return {**body, "dossier_sha256": canonical_sha256(body)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT /
                        "artifacts/layer1-handoff-20260923/rfc-rag-claim-evidence-dossier-v1.json")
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
