from __future__ import annotations

import json
import hashlib
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.formal_retrieval_eval import evaluate_frozen_retrieval
from sylph_tr.rag.release_switch import activate_config, rollback_config
from unit._rag_frozen_acceptance_fixture import write_frozen_retrieval_evidence


LEDGER = Path(__file__).resolve().parents[2] / "knowledge_base/rag_sources/source_ledger_candidate-53.json"


@pytest.fixture(autouse=True)
def _isolate_unrelated_real_end_to_end_gate(request, monkeypatch):
    """Switch mechanics use synthetic inputs; one test exercises the real gate."""
    if request.node.name != (
        "test_activation_rejects_unstructured_actual_end_to_end_evidence_despite_passed_gate"
    ):
        monkeypatch.setattr(
            "sylph_tr.rag.actual_end_to_end_acceptance.validate_actual_end_to_end",
            lambda path, config: {"synthetic_switch_test_only": True},
        )


def _config(release: str) -> dict:
    ledger = json.loads(LEDGER.read_text(encoding="utf-8"))
    return {"backend": "bm25_dense_rrf", "expected_release_sha256": release,
            "source_ledger_path": str(LEDGER),
            "expected_source_ledger_sha256": canonical_sha256(ledger),
            "expected_index_manifest_sha256": "c" * 64,
            "expected_encoder_fingerprint_sha256": "d" * 64}


def _acceptance(tmp_path: Path, release: str) -> dict:
    tmp_path.mkdir(parents=True, exist_ok=True)
    evidence = {}
    ledger = json.loads(LEDGER.read_text(encoding="utf-8"))
    for name in ("independent_claim_review", "frozen_gold_retrieval",
                 "actual_end_to_end", "source_provenance", "isolation_and_revocation"):
        path = (write_frozen_retrieval_evidence(tmp_path / "frozen", _config(release))
                if name == "frozen_gold_retrieval" else tmp_path / f"{name}.json")
        if name == "source_provenance":
            value = {"schema_version": "sylph-tr.rag-source-rights-review/1.0",
                     "source_ledger_sha256": canonical_sha256(ledger),
                     "use_scope": "local_sylph_tr_rag_runtime",
                     "author_id": "synthetic-source-author",
                     "reviewer_id": "synthetic-rights-reviewer",
                     "sources": [{"source_id": source["source_id"],
                                  "raw_sha256": source["raw_sha256"],
                                  "license": source["license"],
                                  "redistribution": source["redistribution"],
                                  "decision": "accepted_for_local_runtime",
                                  "basis_url": source["url"],
                                  "notice_locator": "Synthetic rights example only",
                                  "review_notes": "Synthetic contract test, not a real rights decision."}
                                 for source in ledger["sources"]]}
        elif name != "frozen_gold_retrieval":
            value = {"synthetic_test_evidence": name}
        if name != "frozen_gold_retrieval":
            path.write_text(json.dumps(value), encoding="utf-8")
        evidence[name] = {"path": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
    return {"schema_version": "sylph-tr.rag-release-acceptance/1.0",
            "release_sha256": release,
            "source_ledger_sha256": canonical_sha256(ledger),
            "index_manifest_sha256": "c" * 64,
            "encoder_fingerprint_sha256": "d" * 64,
            "gates": {name: "passed" for name in (
                "independent_claim_review", "frozen_gold_retrieval",
                "actual_end_to_end", "source_provenance", "isolation_and_revocation")},
            "evidence": evidence}


def _replace_frozen_file(acceptance: dict, name: str, value: dict) -> None:
    bundle_path = Path(acceptance["evidence"]["frozen_gold_retrieval"]["path"])
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    path = Path(bundle["files"][name]["path"])
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    bundle["files"][name]["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    bundle_path.write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")
    acceptance["evidence"]["frozen_gold_retrieval"]["sha256"] = hashlib.sha256(
        bundle_path.read_bytes()).hexdigest()


def test_activation_rejects_unstructured_frozen_gold_evidence_despite_passed_gate(tmp_path: Path):
    active = tmp_path / "active.json"
    active.write_text(json.dumps(_config("e" * 64)), encoding="utf-8")
    candidate = tmp_path / "candidate.json"
    candidate.write_text(json.dumps(_config("a" * 64)), encoding="utf-8")
    acceptance = _acceptance(tmp_path, "a" * 64)
    frozen_path = Path(acceptance["evidence"]["frozen_gold_retrieval"]["path"])
    frozen_path.write_text(json.dumps({"synthetic_test_evidence": "frozen_gold_retrieval"}),
                           encoding="utf-8")
    acceptance["evidence"]["frozen_gold_retrieval"]["sha256"] = hashlib.sha256(
        frozen_path.read_bytes()).hexdigest()

    with pytest.raises(ValueError, match="frozen retrieval"):
        activate_config(candidate, active_path=active,
                        previous_path=tmp_path / "previous.json",
                        acceptance=acceptance,
                        preflight=lambda path: SimpleNamespace(
                            config=json.loads(path.read_text(encoding="utf-8"))))
    assert json.loads(active.read_text(encoding="utf-8"))["expected_release_sha256"] == "e" * 64


def test_activation_rejects_unstructured_actual_end_to_end_evidence_despite_passed_gate(
    tmp_path: Path,
) -> None:
    active = tmp_path / "active.json"
    active.write_text(json.dumps(_config("e" * 64)), encoding="utf-8")
    candidate = tmp_path / "candidate.json"
    candidate.write_text(json.dumps(_config("a" * 64)), encoding="utf-8")
    acceptance = _acceptance(tmp_path, "a" * 64)

    with pytest.raises(ValueError, match="end-to-end"):
        activate_config(candidate, active_path=active,
                        previous_path=tmp_path / "previous.json",
                        acceptance=acceptance,
                        preflight=lambda path: SimpleNamespace(
                            config=json.loads(path.read_text(encoding="utf-8"))))
    assert json.loads(active.read_text(encoding="utf-8"))["expected_release_sha256"] == "e" * 64
    assert not (tmp_path / "previous.json").exists()


def test_activation_rejects_frozen_gold_with_malformed_host_config_pins(tmp_path: Path):
    active = tmp_path / "active.json"
    active.write_text(json.dumps(_config("e" * 64)), encoding="utf-8")
    candidate = tmp_path / "candidate.json"
    candidate.write_text(json.dumps(_config("a" * 64)), encoding="utf-8")
    acceptance = _acceptance(tmp_path, "a" * 64)
    bundle = json.loads(Path(acceptance["evidence"]["frozen_gold_retrieval"]["path"])
                        .read_text(encoding="utf-8"))
    spec_path = Path(bundle["files"]["run_spec"]["path"])
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    spec["host_config_sha256"] = "malformed"
    _replace_frozen_file(acceptance, "run_spec", spec)

    with pytest.raises(ValueError, match="frozen retrieval"):
        activate_config(candidate, active_path=active,
                        previous_path=tmp_path / "previous.json",
                        acceptance=acceptance,
                        preflight=lambda path: SimpleNamespace(
                            config=json.loads(path.read_text(encoding="utf-8"))))
    assert not (tmp_path / "previous.json").exists()


def test_activation_rejects_ood_failure_even_when_pooled_thresholds_pass(tmp_path: Path):
    active = tmp_path / "active.json"
    active.write_text(json.dumps(_config("e" * 64)), encoding="utf-8")
    candidate = tmp_path / "candidate.json"
    candidate.write_text(json.dumps(_config("a" * 64)), encoding="utf-8")
    acceptance = _acceptance(tmp_path, "a" * 64)
    bundle = json.loads(Path(acceptance["evidence"]["frozen_gold_retrieval"]["path"])
                        .read_text(encoding="utf-8"))
    files = bundle["files"]
    spec = json.loads(Path(files["run_spec"]["path"]).read_text(encoding="utf-8"))
    gold = json.loads(Path(files["gold"]["path"]).read_text(encoding="utf-8"))
    results = json.loads(Path(files["results"]["path"]).read_text(encoding="utf-8"))
    selected = _config("a" * 64)["backend"]
    for ordinal in (80, 82, 84):
        results["queries"][ordinal]["channels"][selected] = {
            "status": "no_match", "ranked_document_ids": [],
            "delivered_document_ids": [], "ready_document_ids": [],
            "warning_present_document_ids": [], "latency_ms": 1.0}
    report = evaluate_frozen_retrieval(spec, gold, results)
    assert report["threshold_checks_all_queries"][selected] is True
    assert report["threshold_assessment_by_group"]["ood"][selected]["recall_at_20"]["status"] == "fail"
    _replace_frozen_file(acceptance, "results", results)
    updated_bundle = json.loads(Path(acceptance["evidence"]["frozen_gold_retrieval"]["path"])
                                .read_text(encoding="utf-8"))
    report["input_files_sha256"] = {name: updated_bundle["files"][name]["sha256"]
                                    for name in ("run_spec", "gold", "results")}
    report["evaluation_scope"] = "offline_scoring_only_not_release_admission"
    _replace_frozen_file(acceptance, "report", report)

    with pytest.raises(ValueError, match="frozen retrieval thresholds"):
        activate_config(candidate, active_path=active,
                        previous_path=tmp_path / "previous.json",
                        acceptance=acceptance,
                        preflight=lambda path: SimpleNamespace(
                            config=json.loads(path.read_text(encoding="utf-8"))))
    assert not (tmp_path / "previous.json").exists()


def test_official_scorer_bundle_can_be_revalidated_at_activation(tmp_path: Path):
    config = _config("a" * 64)
    source_bundle = write_frozen_retrieval_evidence(tmp_path / "raw", config)
    source_files = json.loads(source_bundle.read_text(encoding="utf-8"))["files"]
    scorer = Path(__file__).resolve().parents[2] / "tools/rag/evaluate_frozen_retrieval.py"
    report_path = tmp_path / "official-report.json"
    bundle_path = tmp_path / "official-bundle.json"
    command = [sys.executable, str(scorer),
               "--run-spec", source_files["run_spec"]["path"],
               "--expected-run-spec-sha256", source_files["run_spec"]["sha256"],
               "--gold", source_files["gold"]["path"],
               "--expected-gold-sha256", source_files["gold"]["sha256"],
               "--results", source_files["results"]["path"],
               "--expected-results-sha256", source_files["results"]["sha256"],
               "--report", str(report_path),
               "--acceptance-bundle", str(bundle_path),
               "--selected-backend", config["backend"]]
    completed = subprocess.run(command, capture_output=True, text=True, check=False)
    assert completed.returncode == 0, completed.stderr
    acceptance = _acceptance(tmp_path / "acceptance", "a" * 64)
    acceptance["evidence"]["frozen_gold_retrieval"] = {
        "path": str(bundle_path), "sha256": hashlib.sha256(bundle_path.read_bytes()).hexdigest()}
    candidate = tmp_path / "candidate.json"
    candidate.write_text(json.dumps(config), encoding="utf-8")
    active = tmp_path / "active.json"
    activate_config(candidate, active_path=active,
                    previous_path=tmp_path / "previous.json",
                    acceptance=acceptance,
                    preflight=lambda path: SimpleNamespace(
                        config=json.loads(path.read_text(encoding="utf-8"))))
    assert json.loads(active.read_text(encoding="utf-8")) == config


def test_activation_rejects_unassessed_source_rights_even_with_matching_file_hash(tmp_path: Path):
    active = tmp_path / "active.json"
    active.write_text(json.dumps(_config("e" * 64)), encoding="utf-8")
    candidate = tmp_path / "candidate.json"
    candidate.write_text(json.dumps(_config("a" * 64)), encoding="utf-8")
    acceptance = _acceptance(tmp_path, "a" * 64)
    rights_path = Path(acceptance["evidence"]["source_provenance"]["path"])
    rights = json.loads(rights_path.read_text(encoding="utf-8"))
    rights["sources"][0]["decision"] = "unassessed"
    rights_path.write_text(json.dumps(rights), encoding="utf-8")
    acceptance["evidence"]["source_provenance"]["sha256"] = hashlib.sha256(
        rights_path.read_bytes()).hexdigest()
    with pytest.raises(ValueError, match="rights|source provenance"):
        activate_config(candidate, active_path=active,
                        previous_path=tmp_path / "previous.json",
                        acceptance=acceptance,
                        preflight=lambda path: SimpleNamespace(
                            config=json.loads(path.read_text(encoding="utf-8"))))
    assert json.loads(active.read_text(encoding="utf-8"))["expected_release_sha256"] == "e" * 64


@pytest.mark.parametrize("mutation", ("malformed_source_id", "same_reviewer_with_spaces"))
def test_activation_rejects_invalid_rights_review_identity_and_source_id(
    tmp_path: Path, mutation: str,
):
    active = tmp_path / "active.json"
    active.write_text(json.dumps(_config("e" * 64)), encoding="utf-8")
    candidate = tmp_path / "candidate.json"
    candidate.write_text(json.dumps(_config("a" * 64)), encoding="utf-8")
    acceptance = _acceptance(tmp_path, "a" * 64)
    rights_path = Path(acceptance["evidence"]["source_provenance"]["path"])
    rights = json.loads(rights_path.read_text(encoding="utf-8"))
    if mutation == "malformed_source_id":
        rights["sources"][0]["source_id"] = []
    else:
        rights["author_id"] = " synthetic-rights-reviewer "
    rights_path.write_text(json.dumps(rights), encoding="utf-8")
    acceptance["evidence"]["source_provenance"]["sha256"] = hashlib.sha256(
        rights_path.read_bytes()).hexdigest()
    with pytest.raises(ValueError, match="rights"):
        activate_config(candidate, active_path=active,
                        previous_path=tmp_path / "previous.json",
                        acceptance=acceptance,
                        preflight=lambda path: SimpleNamespace(
                            config=json.loads(path.read_text(encoding="utf-8"))))
    assert json.loads(active.read_text(encoding="utf-8"))["expected_release_sha256"] == "e" * 64


def test_activation_requires_frozen_acceptance_before_changing_active_config(tmp_path: Path):
    old = tmp_path / "active.json"
    old.write_text(json.dumps(_config("e" * 64)), encoding="utf-8")
    new = tmp_path / "candidate.json"
    new.write_text(json.dumps(_config("a" * 64)), encoding="utf-8")
    previous = tmp_path / "previous.json"
    acceptance = _acceptance(tmp_path, "a" * 64)
    acceptance["gates"]["actual_end_to_end"] = "pending"
    with pytest.raises(ValueError, match="acceptance"):
        activate_config(new, active_path=old, previous_path=previous,
            acceptance=acceptance, preflight=lambda p: SimpleNamespace(config=json.loads(p.read_text())))
    assert json.loads(old.read_text())["expected_release_sha256"] == "e" * 64
    assert not previous.exists()


def test_rollback_rejects_pending_previous_acceptance_before_switch(tmp_path: Path):
    active = tmp_path / "active.json"
    active.write_text(json.dumps(_config("a" * 64)), encoding="utf-8")
    previous = tmp_path / "previous.json"
    previous.write_text(json.dumps(_config("e" * 64)), encoding="utf-8")
    evidence_dir = tmp_path / "previous-evidence"
    evidence_dir.mkdir()
    acceptance = _acceptance(evidence_dir, "e" * 64)
    acceptance["gates"]["source_provenance"] = "pending"
    with pytest.raises(ValueError, match="acceptance"):
        rollback_config(previous, active_path=active,
                        retired_path=tmp_path / "retired.json",
                        acceptance=acceptance,
                        preflight=lambda path: SimpleNamespace(
                            config=json.loads(path.read_text(encoding="utf-8"))))
    assert json.loads(active.read_text(encoding="utf-8"))["expected_release_sha256"] == "a" * 64


def test_activation_and_rollback_revalidate_candidates(tmp_path: Path):
    active = tmp_path / "active.json"
    active.write_text(json.dumps(_config("e" * 64)), encoding="utf-8")
    candidate = tmp_path / "candidate.json"
    candidate.write_text(json.dumps(_config("a" * 64)), encoding="utf-8")
    previous = tmp_path / "previous.json"
    retired = tmp_path / "retired.json"
    verified = []
    def preflight(path):
        value = json.loads(path.read_text(encoding="utf-8"))
        verified.append(value["expected_release_sha256"])
        return SimpleNamespace(config=value)
    activate_config(candidate, active_path=active, previous_path=previous,
        acceptance=_acceptance(tmp_path, "a" * 64), preflight=preflight)
    assert verified == ["a" * 64]
    assert json.loads(active.read_text())["expected_release_sha256"] == "a" * 64
    assert json.loads(previous.read_text())["expected_release_sha256"] == "e" * 64
    previous_evidence_dir = tmp_path / "previous-evidence"
    previous_evidence_dir.mkdir()
    previous_acceptance = _acceptance(previous_evidence_dir, "e" * 64)
    with pytest.raises(ValueError, match="revoked"):
        rollback_config(previous, active_path=active, retired_path=retired,
            acceptance=previous_acceptance,
            preflight=lambda p: (_ for _ in ()).throw(ValueError("revoked release")))
    assert json.loads(active.read_text())["expected_release_sha256"] == "a" * 64
    rollback_config(previous, active_path=active, retired_path=retired,
        acceptance=previous_acceptance, preflight=preflight)
    assert verified[-1] == "e" * 64
    assert json.loads(active.read_text())["expected_release_sha256"] == "e" * 64
    assert json.loads(retired.read_text())["expected_release_sha256"] == "a" * 64
