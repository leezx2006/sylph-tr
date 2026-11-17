"""Score complete external card judgments against frozen lexical observations."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from build_public_card_relevance_review_packet import build_observations, build_packet

from sylph_tr.hashing import canonical_sha256


SCHEMA = "sylph-tr.public-card-relevance-judgments/1.0"
APPLICABILITY = {"ready", "needs_dependency", "unknown", "conflict", "not_relevant"}


def _keys(value, expected, description):
    if not isinstance(value, dict) or set(value) != set(expected):
        raise ValueError(f"{description} fields differ from the review contract")


def _note(value, description):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{description} requires a non-empty evidence note")


def validate_submission(packet, observations, submission):
    packet_schema = packet.get("schema_version") if isinstance(packet, dict) else None
    frozen_packet, frozen_observations = build_packet(
        with_limitation_queries=packet_schema == "sylph-tr.public-card-relevance-review/1.1")
    observation_schema = observations.get("schema_version") if isinstance(observations, dict) else None
    if observation_schema == "sylph-tr.public-card-lexical-observations/1.1":
        frozen_observations = build_observations(frozen_packet, include_v12=True)
    if packet != frozen_packet or observations != frozen_observations:
        raise ValueError("review packet or lexical observations differ from frozen development evidence")
    _keys(submission, {"schema_version", "packet_sha256", "reviewer_id", "review_kind",
                       "query_answers", "judgments"}, "submission")
    if submission["schema_version"] != SCHEMA or submission["packet_sha256"] != packet["packet_sha256"]:
        raise ValueError("review submission is not bound to the current packet")
    if not isinstance(submission["reviewer_id"], str) or not submission["reviewer_id"].strip():
        raise ValueError("reviewer identity must be stated")
    if submission["review_kind"] not in {"analyst_development", "independent_review"}:
        raise ValueError("unknown review kind")
    if not isinstance(submission["query_answers"], list) or not isinstance(submission["judgments"], list):
        raise ValueError("review decisions must be lists")
    query_ids = {row["query_id"] for row in packet["queries"]}
    card_ids = {row["document_id"] for row in packet["candidate_cards"]}
    answers = {}
    for row in submission["query_answers"]:
        _keys(row, {"query_id", "answer_in_corpus", "evidence_note"}, "query answer")
        identifier = row["query_id"]
        if identifier not in query_ids or identifier in answers or type(row["answer_in_corpus"]) is not bool:
            raise ValueError("query answer is missing, duplicated or unassessed")
        _note(row["evidence_note"], "query answer")
        answers[identifier] = row
    if set(answers) != query_ids:
        raise ValueError("every query needs an answer-in-corpus judgment")
    judgments = {}
    for row in submission["judgments"]:
        _keys(row, {"query_id", "document_id", "relevance", "applicability", "evidence_note"},
              "query-card judgment")
        pair = (row["query_id"], row["document_id"])
        if (pair[0] not in query_ids or pair[1] not in card_ids or pair in judgments
                or type(row["relevance"]) is not int or row["relevance"] not in {0, 1, 2}
                or row["applicability"] not in APPLICABILITY):
            raise ValueError("query-card relevance or applicability is missing, duplicated or invalid")
        if (row["relevance"] == 0) != (row["applicability"] == "not_relevant"):
            raise ValueError("not_relevant applicability must match zero topical relevance")
        _note(row["evidence_note"], "query-card judgment")
        judgments[pair] = row
    expected_pairs = {(query_id, card_id) for query_id in query_ids for card_id in card_ids}
    if set(judgments) != expected_pairs:
        raise ValueError("every query-card pair requires a judgment")
    for query_id in query_ids:
        direct_answer_present = any(judgments[query_id, card_id]["relevance"] == 2
                                    for card_id in card_ids)
        if answers[query_id]["answer_in_corpus"] != direct_answer_present:
            raise ValueError("answer-in-corpus and direct-answer judgments disagree")
    return answers, judgments


def score_review(packet, observations, submission):
    answers, judgments = validate_submission(packet, observations, submission)
    versions = {}
    revisions = (("1.0", "1.1", "1.2") if observations["schema_version"] ==
                 "sylph-tr.public-card-lexical-observations/1.1" else ("1.0", "1.1"))
    for revision in revisions:
        per_query = []
        for observed in observations["queries"]:
            query_id = observed["query_id"]
            positive = observed["versions"][revision]["positive_ids"]
            direct = {card_id for (qid, card_id), row in judgments.items()
                      if qid == query_id and row["relevance"] == 2}
            ready = {card_id for (qid, card_id), row in judgments.items()
                     if qid == query_id and row["relevance"] == 2
                     and row["applicability"] == "ready"}
            per_query.append({"query_id": query_id,
                              "answer_in_corpus": answers[query_id]["answer_in_corpus"],
                              "positive_lexical_ids": positive,
                              "direct_answer_hit_at_3": bool(direct.intersection(positive[:3])),
                              "ready_answer_available": bool(ready),
                              "ready_answer_hit_at_3": bool(ready.intersection(positive[:3]))})
        versions[revision] = {
            "query_count": len(per_query),
            "answer_queries": sum(row["answer_in_corpus"] for row in per_query),
            "direct_answer_hits_at_3": sum(row["direct_answer_hit_at_3"] for row in per_query
                                           if row["answer_in_corpus"]),
            "ready_answer_queries": sum(row["ready_answer_available"] for row in per_query),
            "ready_answer_hits_at_3": sum(row["ready_answer_hit_at_3"] for row in per_query
                                          if row["ready_answer_available"]),
            "no_answer_queries": sum(not row["answer_in_corpus"] for row in per_query),
            "no_answer_queries_with_lexical_hit": sum(bool(row["positive_lexical_ids"])
                                                       for row in per_query if not row["answer_in_corpus"]),
            "queries": per_query,
        }
    body = {"schema_version": ("sylph-tr.public-card-lexical-review-report/1.1"
                               if "1.2" in revisions else "sylph-tr.public-card-lexical-review-report/1.0"),
            "scope": "raw_lexical_ranker_only_no_source_or_model_quality_claim",
            "review_kind": submission["review_kind"],
            "reviewer_identity_status": "self_reported_not_authenticated",
            "reviewer_id": submission["reviewer_id"],
            "catalog_status": "analyst_development_pending_independent_card_review",
            "review_packet_sha256": packet["packet_sha256"],
            "observations_sha256": observations["observations_sha256"],
            "submission_sha256": canonical_sha256(submission),
            "versions": versions}
    return {**body, "report_sha256": canonical_sha256(body)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("packet", "observations", "submission", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    args = parser.parse_args()
    packet = json.loads(args.packet.read_text(encoding="utf8"))
    observations = json.loads(args.observations.read_text(encoding="utf8"))
    submission = json.loads(args.submission.read_text(encoding="utf8"))
    report = score_review(packet, observations, submission)
    content = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output.exists():
        raise ValueError("refusing to overwrite an existing lexical review report")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(content, encoding="utf8")
    print(json.dumps({"review_kind": report["review_kind"], "queries": len(packet["queries"]),
                      "output": str(args.output)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
