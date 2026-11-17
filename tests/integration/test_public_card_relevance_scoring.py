"""Review decisions stay outside the model and cannot silently become scores."""
import json
from pathlib import Path
import subprocess
import sys

from sylph_tr.hashing import canonical_sha256


ROOT = Path(__file__).resolve().parents[2]
MATERIAL = ROOT / "artifacts/layer1-handoff-20260923/public-card-relevance-review-v1"
SCRIPT = ROOT / "tools/evaluation/score_public_card_relevance_review.py"
BUILDER = ROOT / "tools/evaluation/build_public_card_relevance_review_packet.py"


def test_complete_development_labels_score_body_recall_without_claiming_source_review(tmp_path):
    packet = json.loads((MATERIAL / "review-packet.json").read_text(encoding="utf8"))
    submission = {
        "schema_version": "sylph-tr.public-card-relevance-judgments/1.0",
        "packet_sha256": packet["packet_sha256"],
        "reviewer_id": "synthetic-test-reviewer",
        "review_kind": "analyst_development",
        "query_answers": [{"query_id": row["query_id"],
                           "answer_in_corpus": row["query_id"] == "q01",
                           "evidence_note": "Synthetic scoring fixture, not a source judgment."}
                          for row in packet["queries"]],
        "judgments": [{"query_id": row["query_id"], "document_id": row["document_id"],
                       "relevance": 2 if (row["query_id"], row["document_id"]) ==
                       ("q01", "knowledge-hotp-attempt-window") else 0,
                       "applicability": "ready" if (row["query_id"], row["document_id"]) ==
                       ("q01", "knowledge-hotp-attempt-window") else "not_relevant",
                       "evidence_note": "Synthetic scoring fixture, not a source judgment."}
                      for row in packet["judgments"]],
    }
    submission_path = tmp_path / "submission.json"
    output_path = tmp_path / "scores.json"
    submission_path.write_text(json.dumps(submission), encoding="utf8")
    command = [sys.executable, str(SCRIPT), "--packet", str(MATERIAL / "review-packet.json"),
               "--observations", str(MATERIAL / "ranker-observations.json"),
               "--submission", str(submission_path), "--output", str(output_path)]
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    report = json.loads(output_path.read_text(encoding="utf8"))
    assert report["review_kind"] == "analyst_development"
    assert report["scope"] == "raw_lexical_ranker_only_no_source_or_model_quality_claim"
    assert report["versions"]["1.0"]["ready_answer_hits_at_3"] == 0
    assert report["versions"]["1.1"]["ready_answer_hits_at_3"] == 1
    assert report["versions"]["1.0"]["ready_answer_queries"] == 1
    assert report["versions"]["1.1"]["ready_answer_queries"] == 1


def test_incomplete_or_algorithm_contaminated_review_cannot_be_scored(tmp_path):
    packet = json.loads((MATERIAL / "review-packet.json").read_text(encoding="utf8"))
    submission = {"schema_version": "sylph-tr.public-card-relevance-judgments/1.0",
                  "packet_sha256": packet["packet_sha256"],
                  "reviewer_id": "synthetic-test-reviewer", "review_kind": "analyst_development",
                  "query_answers": [], "judgments": []}
    path = tmp_path / "submission.json"
    path.write_text(json.dumps(submission), encoding="utf8")
    command = [sys.executable, str(SCRIPT), "--packet", str(MATERIAL / "review-packet.json"),
               "--observations", str(MATERIAL / "ranker-observations.json"),
               "--submission", str(path), "--output", str(tmp_path / "scores.json")]
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    assert result.returncode != 0
    assert not (tmp_path / "scores.json").exists()
    submission["ranked_candidates"] = []
    path.write_text(json.dumps(submission), encoding="utf8")
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    assert result.returncode != 0
    assert not (tmp_path / "scores.json").exists()


def test_v12_observations_reuse_blind_packet_and_score_three_frozen_versions(tmp_path):
    built = subprocess.run([sys.executable, str(BUILDER), "--output-dir", str(tmp_path),
                            "--with-v12-observations"], cwd=ROOT, capture_output=True, text=True)
    assert built.returncode == 0, built.stderr
    assert (tmp_path / "review-packet.json").read_bytes() == (MATERIAL / "review-packet.json").read_bytes()
    assert (tmp_path / "ranker-observations.json").read_bytes() == (MATERIAL / "ranker-observations.json").read_bytes()
    observations = json.loads((tmp_path / "ranker-observations-v12.json").read_text(encoding="utf8"))
    assert observations["schema_version"] == "sylph-tr.public-card-lexical-observations/1.1"
    assert all(set(row["versions"]) == {"1.0", "1.1", "1.2"} for row in observations["queries"])
    q06 = next(row for row in observations["queries"] if row["query_id"] == "q06")
    assert "knowledge-hotp-attempt-window" in q06["versions"]["1.1"]["positive_ids"]
    assert "knowledge-hotp-attempt-window" not in q06["versions"]["1.2"]["positive_ids"]

    packet = json.loads((tmp_path / "review-packet.json").read_text(encoding="utf8"))
    submission = {
        "schema_version": "sylph-tr.public-card-relevance-judgments/1.0",
        "packet_sha256": packet["packet_sha256"],
        "reviewer_id": "synthetic-test-reviewer", "review_kind": "analyst_development",
        "query_answers": [{"query_id": row["query_id"], "answer_in_corpus": row["query_id"] == "q01",
                           "evidence_note": "Synthetic scoring fixture."} for row in packet["queries"]],
        "judgments": [{"query_id": row["query_id"], "document_id": row["document_id"],
                       "relevance": 2 if (row["query_id"], row["document_id"]) ==
                       ("q01", "knowledge-hotp-attempt-window") else 0,
                       "applicability": "ready" if (row["query_id"], row["document_id"]) ==
                       ("q01", "knowledge-hotp-attempt-window") else "not_relevant",
                       "evidence_note": "Synthetic scoring fixture."} for row in packet["judgments"]],
    }
    path = tmp_path / "submission.json"
    path.write_text(json.dumps(submission), encoding="utf8")
    output = tmp_path / "v12-scores.json"
    command = [sys.executable, str(SCRIPT), "--packet", str(tmp_path / "review-packet.json"),
               "--observations", str(tmp_path / "ranker-observations-v12.json"),
               "--submission", str(path), "--output", str(output)]
    scored = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    assert scored.returncode == 0, scored.stderr
    report = json.loads(output.read_text(encoding="utf8"))
    assert report["schema_version"] == "sylph-tr.public-card-lexical-review-report/1.1"
    assert set(report["versions"]) == {"1.0", "1.1", "1.2"}
    assert report["versions"]["1.2"]["ready_answer_hits_at_3"] == 1

    observations["queries"][0]["versions"]["1.2"]["positive_ids"] = []
    observations["observations_sha256"] = canonical_sha256({
        key: value for key, value in observations.items() if key != "observations_sha256"})
    (tmp_path / "ranker-observations-v12.json").write_text(json.dumps(observations), encoding="utf8")
    rejected = subprocess.run([*command[:-1], str(tmp_path / "tampered-scores.json")],
                              cwd=ROOT, capture_output=True, text=True)
    assert rejected.returncode != 0
    assert not (tmp_path / "tampered-scores.json").exists()


def test_limitation_queries_get_a_new_blind_packet_without_rewriting_v1(tmp_path):
    built = subprocess.run([sys.executable, str(BUILDER), "--output-dir", str(tmp_path),
                            "--with-limitation-queries", "--with-v12-observations"],
                           cwd=ROOT, capture_output=True, text=True)
    assert built.returncode == 0, built.stderr
    old = json.loads((MATERIAL / "review-packet.json").read_text(encoding="utf8"))
    packet = json.loads((tmp_path / "review-packet.json").read_text(encoding="utf8"))
    assert packet["schema_version"] == "sylph-tr.public-card-relevance-review/1.1"
    assert packet["queries"][:12] == old["queries"]
    assert len(packet["queries"]) == 14
    assert len(packet["judgments"]) == 42
    assert all(row["relevance"] is None for row in packet["judgments"])
    assert packet["packet_sha256"] != old["packet_sha256"]
    observations = json.loads((tmp_path / "ranker-observations-v12.json").read_text(encoding="utf8"))
    q13 = next(row for row in observations["queries"] if row["query_id"] == "q13")
    q14 = next(row for row in observations["queries"] if row["query_id"] == "q14")
    assert "knowledge-tamarin-state-resources" in q13["versions"]["1.1"]["positive_ids"]
    assert "knowledge-tamarin-state-resources" not in q13["versions"]["1.2"]["positive_ids"]
    assert "knowledge-jws-key-trust" in q14["versions"]["1.1"]["positive_ids"]
    assert "knowledge-jws-key-trust" not in q14["versions"]["1.2"]["positive_ids"]

    direct = {("q13", "knowledge-tamarin-state-resources"),
              ("q14", "knowledge-jws-key-trust")}
    submission = {
        "schema_version": "sylph-tr.public-card-relevance-judgments/1.0",
        "packet_sha256": packet["packet_sha256"],
        "reviewer_id": "synthetic-test-reviewer", "review_kind": "analyst_development",
        "query_answers": [{"query_id": row["query_id"],
                           "answer_in_corpus": row["query_id"] in {"q13", "q14"},
                           "evidence_note": "Synthetic scoring fixture."} for row in packet["queries"]],
        "judgments": [{"query_id": row["query_id"], "document_id": row["document_id"],
                       "relevance": 2 if (row["query_id"], row["document_id"]) in direct else 0,
                       "applicability": "ready" if (row["query_id"], row["document_id"]) in direct
                       else "not_relevant", "evidence_note": "Synthetic scoring fixture."}
                      for row in packet["judgments"]],
    }
    path = tmp_path / "submission.json"
    path.write_text(json.dumps(submission), encoding="utf8")
    output = tmp_path / "scores.json"
    scored = subprocess.run([sys.executable, str(SCRIPT), "--packet", str(tmp_path / "review-packet.json"),
                             "--observations", str(tmp_path / "ranker-observations-v12.json"),
                             "--submission", str(path), "--output", str(output)],
                            cwd=ROOT, capture_output=True, text=True)
    assert scored.returncode == 0, scored.stderr
    report = json.loads(output.read_text(encoding="utf8"))
    assert report["versions"]["1.1"]["ready_answer_hits_at_3"] == 2
    assert report["versions"]["1.2"]["ready_answer_hits_at_3"] == 0
    submission["packet_sha256"] = old["packet_sha256"]
    path.write_text(json.dumps(submission), encoding="utf8")
    rejected_output = tmp_path / "cross-packet-scores.json"
    rejected = subprocess.run([sys.executable, str(SCRIPT), "--packet", str(tmp_path / "review-packet.json"),
                               "--observations", str(tmp_path / "ranker-observations-v12.json"),
                               "--submission", str(path), "--output", str(rejected_output)],
                              cwd=ROOT, capture_output=True, text=True)
    assert rejected.returncode != 0
    assert not rejected_output.exists()
