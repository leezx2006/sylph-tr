"""Prepare unscored v4 card judgments and separate lexical observations."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.ranking import rank_documents


CATALOG = ROOT / "artifacts/layer1-handoff-20260923/rfc-rag-development-catalog-v4.json"
QUERIES = (
    ("q01", "OTP lockout", "A counter-based HOTP service needs a lockout policy across login sessions."),
    ("q02", "HOTP counter advancement", "A HOTP server validates a submitted one-time password."),
    ("q03", "TOTP time-step factor versus HOTP counter", "A TOTP model must not silently inherit HOTP counter state."),
    ("q04", "JWS JWK signer attribution", "A JWS contains a candidate public key and the signer identity is in question."),
    ("q05", "authenticated origin of JWS verification key", "A verifier needs to attribute a valid signature to a party."),
    ("q06", "signature verification without trusted key", "A received JWS has a valid signature but key origin is not established."),
    ("q07", "linear state consumption on acceptance", "A symbolic one-time ticket is consumed when accepted."),
    ("q08", "persistent fact replay protection", "A modeler proposes a persistent fact to record one-time acceptance."),
    ("q09", "state owner lifetime", "A symbolic resource must retain owner and lifetime across steps."),
    ("q10", "one-use consumption", "A Tamarin rule should retire a permission after one successful use."),
    ("q11", "Diffie-Hellman ephemeral exponent", "An exponent must be retained across two DH message steps."),
    ("q12", "garbled circuit oblivious transfer", "A garbled-circuit protocol needs oblivious transfer semantics."),
)
LIMITATION_QUERIES = (
    ("q13", "fresh permission", "A modeler asks whether creating a fresh permission on every attempt enforces once-only acceptance."),
    ("q14", "JWK signer identity", "A verifier asks whether a JWK supplied with a JWS establishes which party signed without trusted key origin."),
)


def build_packet(*, with_limitation_queries=False):
    catalog = json.loads(CATALOG.read_text(encoding="utf8"))
    if catalog.get("snapshot_sha256") != canonical_sha256({
            key: value for key, value in catalog.items() if key != "snapshot_sha256"}):
        raise ValueError("development catalog snapshot mismatch")
    if catalog.get("reviewed_public_snapshot") is not False:
        raise ValueError("this diagnostic expects the unreviewed v4 development catalog")
    cards = sorted(catalog["documents"], key=lambda row: row["document_id"])
    if len(cards) != 3 or len({row["document_id"] for row in cards}) != 3:
        raise ValueError("v4 development card set changed")
    selected_queries = QUERIES + LIMITATION_QUERIES if with_limitation_queries else QUERIES
    queries = [{"query_id": identifier, "query": query, "scenario": scenario,
                "answer_in_corpus": None, "answer_evidence": None}
               for identifier, query, scenario in selected_queries]
    judgments = [{"query_id": query["query_id"], "document_id": card["document_id"],
                  "relevance": None, "applicability": None, "evidence_note": None,
                  "reviewer_id": None}
                 for query in queries for card in cards]
    body = {"schema_version": ("sylph-tr.public-card-relevance-review/1.1"
                               if with_limitation_queries else "sylph-tr.public-card-relevance-review/1.0"),
            "status": "unassessed_analyst_development_queries",
            "scope": "topical_retrieval_probe_not_protocol_or_model_quality_evaluation",
            "catalog_snapshot_sha256": catalog["snapshot_sha256"],
            "candidate_cards": cards, "queries": queries, "judgments": judgments}
    packet = {**body, "packet_sha256": canonical_sha256(body)}
    return packet, build_observations(packet)


def build_observations(packet, *, include_v12=False):
    """Keep reviewer judgments fixed while versioning algorithm output only."""
    revisions = ("1.0", "1.1", "1.2") if include_v12 else ("1.0", "1.1")
    cards = packet["candidate_cards"]
    observed = []
    for row in packet["queries"]:
        pair = {}
        for revision in revisions:
            ranking = rank_documents(query=row["query"], documents=cards,
                                     id_key="document_id", document_analysis_revision=revision)
            pair[revision] = {"ranking_schema": ranking["schema_version"],
                              "ordered_ids": ranking["ordered_ids"],
                              "positive_ids": [candidate["id"] for candidate in ranking["ranked_candidates"]
                                               if candidate["score"] > 0],
                              "scores": {candidate["id"]: candidate["score"]
                                         for candidate in ranking["ranked_candidates"]},
                              "ranking_sha256": canonical_sha256(ranking)}
        observed.append({"query_id": row["query_id"], "versions": pair})
    observation_body = {"schema_version": ("sylph-tr.public-card-lexical-observations/1.1"
                                           if include_v12 else "sylph-tr.public-card-lexical-observations/1.0"),
                        "status": "algorithm_output_not_reviewer_judgment",
                        "review_packet_sha256": packet["packet_sha256"],
                        "catalog_snapshot_sha256": packet["catalog_snapshot_sha256"],
                        "queries": observed, "model_calls": 0, "prover_calls": 0}
    observations = {**observation_body, "observations_sha256": canonical_sha256(observation_body)}
    return observations


def build_submission_template(packet):
    return {"schema_version": "sylph-tr.public-card-relevance-judgments/1.0",
            "packet_sha256": packet["packet_sha256"],
            "reviewer_id": None, "review_kind": None,
            "query_answers": [
                {"query_id": row["query_id"], "answer_in_corpus": None, "evidence_note": None}
                for row in packet["queries"]],
            "judgments": [
                {"query_id": row["query_id"], "document_id": row["document_id"],
                 "relevance": None, "applicability": None, "evidence_note": None}
                for row in packet["judgments"]]}


def write_unchanged_or_new(path: Path, value):
    content = json.dumps(value, ensure_ascii=False, indent=2) + "\n"
    if path.exists():
        if path.read_text(encoding="utf8") != content:
            raise ValueError(f"existing review material differs: {path}")
        return
    path.write_text(content, encoding="utf8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--with-v12-observations", action="store_true",
                        help="add a separate 1.0/1.1/1.2 ranking file; keep the blind packet unchanged")
    parser.add_argument("--with-limitation-queries", action="store_true",
                        help="create a separate 14-query blind review packet with two limitation-seeking cases")
    args = parser.parse_args()
    packet, observations = build_packet(with_limitation_queries=args.with_limitation_queries)
    template = build_submission_template(packet)
    output_dir = args.output_dir or (ROOT / "artifacts/layer1-handoff-20260923" /
                                    ("public-card-relevance-review-v2" if args.with_limitation_queries
                                     else "public-card-relevance-review-v1"))
    output_dir.mkdir(parents=True, exist_ok=True)
    packet_path = output_dir / "review-packet.json"
    observations_path = output_dir / "ranker-observations.json"
    template_path = output_dir / "review-submission-template.json"
    outputs = [(packet_path, packet), (observations_path, observations),
               (template_path, template)]
    if args.with_v12_observations:
        outputs.append((output_dir / "ranker-observations-v12.json",
                        build_observations(packet, include_v12=True)))
    # Check both outputs before writing either, so a resumed run cannot
    # silently replace a reviewer's edits or split the paired evidence.
    for path, value in outputs:
        if path.exists() and path.read_text(encoding="utf8") != json.dumps(value, ensure_ascii=False, indent=2) + "\n":
            raise ValueError(f"existing review material differs: {path}")
    for path, value in outputs:
        write_unchanged_or_new(path, value)
    print(json.dumps({"queries": len(packet["queries"]), "blank_judgments": len(packet["judgments"]),
                      "model_calls": 0, "prover_calls": 0, "output_dir": str(output_dir)},
                     ensure_ascii=False))


if __name__ == "__main__":
    main()
