"""Evaluation review packets keep source, query, and blank decisions bound."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys

from sylph_tr.hashing import canonical_sha256


TOOL = Path(__file__).resolve().parents[2] / "tools" / "rag" / "validate_evaluation_query_review_packet.py"
MODULES = ("participants", "cryptography", "initial_trust", "interaction", "state_and_threat", "goals")


def _write(path: Path, payload: dict) -> None:
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _fixture(tmp_path: Path) -> tuple[Path, Path, list[Path], Path]:
    ledgers = []
    hashes = {}
    for number in (1, 2):
        path = tmp_path / f"source-{number}.json"
        _write(path, {
            "schema_version": "sylph-tr.rag-source-ledger/1.0",
            "retrieval_admission_granted": False,
            "sources": [{"source_id": f"source-{number}", "passages": [
                {"passage_id": f"passage-{number}"},
            ]}],
        })
        ledgers.append(path)
        hashes[f"source-{number}"] = hashlib.sha256(path.read_bytes()).hexdigest()
    queries = [{
        "query_id": f"q{number}",
        "module": module,
        "related_modules": [],
        "query_text": f"Question {number}?",
        "source_passage_ids": [f"passage-{number % 2 + 1}"],
        "case_intent": "review_boundary",
    } for number, module in enumerate(MODULES)]
    draft = tmp_path / "draft.json"
    _write(draft, {
        "schema_version": "sylph-tr.rag-unranked-multisource-query-drafts/1.0",
        "status": "machine_authored_unranked_unadjudicated_not_gold",
        "source_ledger_file_sha256_by_source": hashes,
        "strict_ood_eligible": False,
        "ranking_run_for_these_drafts": False,
        "queries": queries,
    })
    worksheet = tmp_path / "worksheet.json"
    _write(worksheet, {
        "schema_version": "sylph-tr.rag-independent-query-review-worksheet/1.0",
        "status": "pending_independent_review_not_gold_or_frozen_spec",
        "source_ledger_file_sha256_by_source": hashes,
        "query_draft_file_sha256": hashlib.sha256(draft.read_bytes()).hexdigest(),
        "independent_reviewer_id": None,
        "frozen_split": None,
        "queries": [{
            "query_id": query["query_id"],
            "query_sha256": canonical_sha256(query["query_text"]),
            "module": query["module"],
            "source_passage_ids": query["source_passage_ids"],
            "decision_status": "pending_independent_review",
            "decision": {"answer_in_corpus": None, "reviewer_id": None},
        } for query in queries],
    })
    return draft, worksheet, ledgers, tmp_path / "report.json"


def _run(draft: Path, worksheet: Path, ledgers: list[Path], report: Path, *, check: bool = False) -> subprocess.CompletedProcess[str]:
    argv = [sys.executable, str(TOOL), "--draft", str(draft), "--worksheet", str(worksheet)]
    for ledger in ledgers:
        argv.extend(("--ledger", str(ledger)))
    argv.extend(("--report", str(report)))
    if check:
        argv.append("--check")
    return subprocess.run(argv, capture_output=True, text=True, check=False)


def test_accepts_bound_multisource_packet_without_granting_gold(tmp_path: Path) -> None:
    draft, worksheet, ledgers, report = _fixture(tmp_path)

    result = _run(draft, worksheet, ledgers, report)

    assert result.returncode == 0, result.stderr
    saved = json.loads(report.read_text(encoding="utf-8"))
    assert saved["ok"] is True
    assert saved["query_count"] == 6
    assert saved["source_count"] == 2
    assert saved["decisions_complete"] == 0
    assert saved["strict_ood_eligible"] is False
    assert _run(draft, worksheet, ledgers, report, check=True).returncode == 0


def test_rejects_query_reference_to_missing_source_passage(tmp_path: Path) -> None:
    draft, worksheet, ledgers, report = _fixture(tmp_path)
    data = json.loads(draft.read_text(encoding="utf-8"))
    data["queries"][0]["source_passage_ids"] = ["unregistered-passage"]
    _write(draft, data)
    review = json.loads(worksheet.read_text(encoding="utf-8"))
    review["query_draft_file_sha256"] = hashlib.sha256(draft.read_bytes()).hexdigest()
    review["queries"][0]["source_passage_ids"] = ["unregistered-passage"]
    _write(worksheet, review)

    result = _run(draft, worksheet, ledgers, report)

    assert result.returncode != 0
    assert "unregistered-passage" in report.read_text(encoding="utf-8")


def test_rejects_filled_decision_and_admitted_source(tmp_path: Path) -> None:
    draft, worksheet, ledgers, report = _fixture(tmp_path)
    review = json.loads(worksheet.read_text(encoding="utf-8"))
    review["queries"][0]["decision"]["answer_in_corpus"] = True
    _write(worksheet, review)
    result = _run(draft, worksheet, ledgers, report)
    assert result.returncode != 0
    assert "filled decision" in report.read_text(encoding="utf-8")

    report.unlink()
    review["queries"][0]["decision"]["answer_in_corpus"] = None
    _write(worksheet, review)
    ledger = json.loads(ledgers[0].read_text(encoding="utf-8"))
    ledger["retrieval_admission_granted"] = True
    _write(ledgers[0], ledger)
    draft_data = json.loads(draft.read_text(encoding="utf-8"))
    draft_data["source_ledger_file_sha256_by_source"]["source-1"] = hashlib.sha256(ledgers[0].read_bytes()).hexdigest()
    _write(draft, draft_data)
    review["source_ledger_file_sha256_by_source"] = draft_data["source_ledger_file_sha256_by_source"]
    review["query_draft_file_sha256"] = hashlib.sha256(draft.read_bytes()).hexdigest()
    _write(worksheet, review)
    result = _run(draft, worksheet, ledgers, report)
    assert result.returncode != 0
    assert "source admitted" in report.read_text(encoding="utf-8")
