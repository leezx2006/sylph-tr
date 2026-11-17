"""A prior model/benchmark exposure must disqualify an unseen RAG holdout."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys


TOOL = Path(__file__).resolve().parents[2] / "tools" / "rag" / "audit_holdout_exposure.py"
PKCE_MODEL = "knowledge_base/sources/sylph-tr-phase2-models/oauth_pkce_fixed.spthy"


def _write(root: Path, relative: str, contents: str) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(contents, encoding="utf-8")


def _run_audit(tmp_path: Path, *, exposed: bool) -> dict:
    repository = tmp_path / "repo"
    model = "// Derived from RFC 7636.\n" if exposed else "// unrelated model\n"
    benchmark = '("O01", "OAuth PKCE verifier")\n' if exposed else '("X01", "unrelated")\n'
    _write(repository, PKCE_MODEL, model)
    _write(repository, "tools/rag/build_model_retrieval_benchmark.py", benchmark)
    model_row = {"source_path": PKCE_MODEL, "retrieval": {"trusted_for_generation": True}}
    chunk_row = {"source_path": PKCE_MODEL, "chunk_id": "pkce-chunk"}
    governance_row = {"source_path": PKCE_MODEL, "governance_reasons": ["benchmark_or_oracle_excluded"]}
    for relative, row in (
        ("knowledge_base/active/models.jsonl", model_row),
        ("knowledge_base/active/chunks.jsonl", chunk_row),
        ("knowledge_base/governance/documents.jsonl", governance_row),
    ):
        _write(repository, relative, json.dumps(row) + "\n" if exposed else "")
    _write(repository, "knowledge_base/rag_sources/source_ledger_candidate-53.json", '{"source_id":"rfc9449"}\n')
    _write(repository, "knowledge_base/rag_cards/development/candidate-53.json", '{"card":"DPoP"}\n')
    ledger = tmp_path / "candidate-ledger.json"
    ledger.write_text(json.dumps({"sources": [
        {"source_id": "rfc7636-evaluation-holdout", "protocol_family": "oauth-pkce"},
        {"source_id": "rfc8628-evaluation-holdout", "protocol_family": "oauth-device-grant"},
    ]}), encoding="utf-8")
    queries = tmp_path / "development-queries.json"
    queries.write_text('{"queries": []}\n', encoding="utf-8")
    report = tmp_path / "audit.json"
    completed = subprocess.run(
        [sys.executable, str(TOOL), "--repository-root", str(repository),
         "--candidate-ledger", str(ledger), "--development-queries", str(queries),
         "--report", str(report)],
        capture_output=True, text=True, check=False,
    )
    assert completed.returncode == 0, completed.stderr
    return json.loads(report.read_text(encoding="utf-8"))


def test_prior_pkce_model_and_benchmark_exposure_blocks_unseen_holdout(tmp_path: Path) -> None:
    report = _run_audit(tmp_path, exposed=True)

    pkce = report["dispositions"]["rfc7636-evaluation-holdout"]
    assert pkce["status"] == "prior_exposure_confirmed"
    assert pkce["eligible_as_unseen_confirmation_or_ood"] is False
    assert report["prior_exposure"]["active_model_count"] == 1
    assert report["prior_exposure"]["active_chunk_count"] == 1
    assert report["prior_exposure"]["benchmark_query_count"] == 1
    assert report["prior_exposure"]["governance_exclusion_count"] == 1
    assert report["dispositions"]["rfc8628-evaluation-holdout"]["strict_ood_eligible"] is False


def test_absence_in_scanned_files_does_not_certify_novelty(tmp_path: Path) -> None:
    report = _run_audit(tmp_path, exposed=False)

    pkce = report["dispositions"]["rfc7636-evaluation-holdout"]
    assert pkce["status"] == "no_prior_exposure_found_in_limited_scan"
    assert pkce["eligible_as_unseen_confirmation_or_ood"] is False
