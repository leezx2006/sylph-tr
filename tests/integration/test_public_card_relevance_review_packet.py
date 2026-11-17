"""The reviewer receives source material and blank judgments, not ranker output."""
import json
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools/evaluation/build_public_card_relevance_review_packet.py"


def test_development_review_packet_keeps_labels_and_rankings_separate(tmp_path):
    result = subprocess.run([sys.executable, str(SCRIPT), "--output-dir", str(tmp_path)],
                            cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    packet = json.loads((tmp_path / "review-packet.json").read_text(encoding="utf8"))
    observations = json.loads((tmp_path / "ranker-observations.json").read_text(encoding="utf8"))
    template = json.loads((tmp_path / "review-submission-template.json").read_text(encoding="utf8"))
    assert len(packet["queries"]) == 12
    assert len(packet["candidate_cards"]) == 3
    assert len(packet["judgments"]) == 36
    assert all(row["relevance"] is None and row["applicability"] is None
               for row in packet["judgments"])
    assert all(row["answer_in_corpus"] is None for row in packet["queries"])
    assert "ranked_candidates" not in json.dumps(packet)
    assert "ordered_ids" not in json.dumps(packet)
    assert observations["review_packet_sha256"] == packet["packet_sha256"]
    assert len(observations["queries"]) == 12
    assert observations["model_calls"] == observations["prover_calls"] == 0
    assert template["packet_sha256"] == packet["packet_sha256"]
    assert len(template["query_answers"]) == 12
    assert len(template["judgments"]) == 36
    assert all(row["answer_in_corpus"] is None for row in template["query_answers"])
    assert all(row["relevance"] is None and row["applicability"] is None
               for row in template["judgments"])
    assert "ordered_ids" not in json.dumps(template)


def test_review_packet_rebuild_does_not_overwrite_changed_labels(tmp_path):
    command = [sys.executable, str(SCRIPT), "--output-dir", str(tmp_path)]
    first = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    assert first.returncode == 0, first.stderr
    path = tmp_path / "review-packet.json"
    packet = json.loads(path.read_text(encoding="utf8"))
    packet["judgments"][0]["relevance"] = 2
    path.write_text(json.dumps(packet, ensure_ascii=False), encoding="utf8")
    second = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    assert second.returncode != 0
    assert json.loads(path.read_text(encoding="utf8"))["judgments"][0]["relevance"] == 2
