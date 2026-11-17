"""An OSCORE holdout cannot be declared unseen from an exact-term scan alone."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys


TOOL = Path(__file__).resolve().parents[2] / "tools" / "rag" / "audit_oscore_prior_exposure.py"


def _write(root: Path, relative: str, content: str) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _audit(tmp_path: Path, *, related: bool) -> dict:
    repository = tmp_path / "repo"
    _write(repository, "benchmark/reproduction/upstream/AutoSM-c0fd243/README.md",
           "EDHOC benchmark case\n" if related else "Unrelated benchmark case\n")
    _write(repository, "benchmark/reproduction/upstream/AutoSM-c0fd243/benchmark/EDHOC.txt",
           "An OSCORE message can confirm the EDHOC exchange.\n" if related else "Unrelated text.\n")
    source_path = "knowledge_base/protocol_census/sources/tamarin-prover-official/examples/lake-edhoc.spthy"
    model = {"source_path": source_path, "model_id": "edhoc-model",
             "retrieval": {"trusted_for_generation": True}}
    chunk = {"source_path": source_path, "chunk_id": "edhoc-chunk"}
    governance = {"source_path": source_path, "document_id": "model:edhoc-model"}
    for relative, row in (
        ("knowledge_base/active/models.jsonl", model),
        ("knowledge_base/active/chunks.jsonl", chunk),
        ("knowledge_base/governance/documents.jsonl", governance),
    ):
        _write(repository, relative, json.dumps(row) + "\n" if related else "")
    ledger = tmp_path / "ledger.json"
    ledger.write_text(json.dumps({"sources": [{"source_id": "rfc8613-evaluation-ood-candidate",
                                               "protocol_family": "oscore-coap"}]}), encoding="utf-8")
    queries = tmp_path / "queries.json"
    queries.write_text('{"source_id":"rfc8613-evaluation-ood-candidate","queries":[]}\n',
                       encoding="utf-8")
    report = tmp_path / "report.json"
    argv = [sys.executable, str(TOOL), "--repository-root", str(repository),
            "--candidate-ledger", str(ledger), "--query-drafts", str(queries),
            "--report", str(report)]
    built = subprocess.run(argv, capture_output=True, text=True, check=False)
    assert built.returncode == 0, built.stderr
    checked = subprocess.run([*argv, "--check"], capture_output=True, text=True, check=False)
    assert checked.returncode == 0, checked.stderr
    return json.loads(report.read_text(encoding="utf-8"))


def test_edhoc_benchmark_and_active_records_flag_oscore_near_family(tmp_path: Path) -> None:
    report = _audit(tmp_path, related=True)

    assert report["prior_exposure"]["explicit_oscore_benchmark_lines"] == 1
    assert report["prior_exposure"]["related_active_models"] == 1
    assert report["prior_exposure"]["related_active_chunks"] == 1
    assert report["evidence"]["active_models"]["matches"][0]["source_path"].endswith(
        "lake-edhoc.spthy")
    assert report["evidence"]["active_models"]["matches"][0]["trusted_for_generation_recorded"] is True
    assert report["disposition"]["status"] == "near_family_prior_exposure_requires_independent_review"
    assert report["disposition"]["strict_ood_eligible"] is False


def test_no_match_in_bounded_scan_does_not_certify_ood(tmp_path: Path) -> None:
    report = _audit(tmp_path, related=False)

    assert report["prior_exposure"]["related_active_models"] == 0
    assert report["disposition"]["status"] == "no_related_exposure_found_in_bounded_scan"
    assert report["disposition"]["strict_ood_eligible"] is False
