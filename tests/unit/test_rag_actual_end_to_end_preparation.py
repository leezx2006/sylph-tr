"""A native comparison spec must be prepared before Layer1 submission."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.knowledge_claim_review import claim_review_template
from unit.test_knowledge_claim_review import release_v2
from unit.test_layer1_outline import payload


SCRIPT = Path(__file__).resolve().parents[2] / "tools/rag/prepare_actual_end_to_end_run_spec.py"
ROOT = Path(__file__).resolve().parents[2]


def _write(path: Path, value: object) -> str:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _inputs(tmp_path: Path) -> tuple[list[Path], list[str], Path, list[dict]]:
    release = release_v2()
    passage_ids = {
        "knowledge-jws-key-trust": "rfc7515-section-6-key-identification",
        "knowledge-tamarin-state-resources": "tamarin-manual-005-linear-persistent-facts",
    }
    for card, card_review, registry in zip(
        release["documents"], release["reviews"], release["manifest"]["documents"]
    ):
        if card["document_id"] == "knowledge-tamarin-state-resources":
            pinned_manual_url = (
                "https://github.com/tamarin-prover/tamarin-prover/blob/"
                "ef3f0468f6f12b81f43289aa64f5d1b9e53eaf59/manual/src/"
                "005_protocol-specification-rules.md")
            card["source_ids"] = [pinned_manual_url]
            card["knowledge"]["provenance"]["source_url"] = pinned_manual_url
            card_review["source_ids"] = registry["source_ids"] = [pinned_manual_url]
        card["knowledge"]["provenance"]["source_passage_ids"] = [
            passage_ids[card["document_id"]]]
        card_review["content_sha256"] = registry["content_sha256"] = canonical_sha256(card)
        claim_review = claim_review_template(card)
        claim_review["reviewer_id"] = card_review["reviewer_id"]
        for claim in claim_review["claims"]:
            claim["decision"] = "accepted"
            claim["evidence_type"] = "source_direct"
            claim["support_source_ids"] = [card["source_ids"][0]]
            claim["review_notes"] = "Synthetic source check for contract testing only."
        release["claim_reviews"][release["documents"].index(card)] = claim_review
    release["release_sha256"] = canonical_sha256({
        key: value for key, value in release.items() if key != "release_sha256"})
    release_path = tmp_path / "release.json"
    _write(release_path, release)
    source_path = ROOT / "knowledge_base/rag_sources/source_ledger.json"
    source = json.loads(source_path.read_text(encoding="utf-8"))
    revocations_path = tmp_path / "revocations.json"
    _write(revocations_path, {"schema_version": "sylph-tr.rag-revocations/1.0",
                              "revoked_release_sha256": []})
    selected = {
        "schema_version": "sylph-tr.reviewed-card-runtime/1.1",
        "backend": "bm25",
        "release_path": str(release_path),
        "expected_release_sha256": release["release_sha256"],
        "source_ledger_path": str(source_path),
        "expected_source_ledger_sha256": canonical_sha256(source),
        "revocations_path": str(revocations_path),
        "index_path": None,
        "expected_index_manifest_sha256": None,
        "model_cache_path": None,
        "expected_encoder_fingerprint_sha256": None,
        "layer1_query_strategy": "A",
        "layer1_query_revision": "1.8",
        "query_analysis_revision": "1.1",
        "document_analysis_revision": "1.2",
        "candidate_limit": 20,
        "delivery_token_budget": 2048,
        "min_dense_score": 0.0,
        "fallback": "error",
    }
    bm25 = {**selected, "backend": "bm25", "index_path": None,
            "expected_index_manifest_sha256": None, "model_cache_path": None,
            "expected_encoder_fingerprint_sha256": None}
    selected_path = tmp_path / "selected.json"
    bm25_path = tmp_path / "bm25.json"
    selected_sha, bm25_sha = _write(selected_path, selected), _write(bm25_path, bm25)
    requests = [{**payload(), "natural_language": payload()["natural_language"] +
                 f"\nCase {index:02d}."} for index in range(12)]
    plan = {
        "schema_version": "sylph-tr.rag-actual-end-to-end-preparation/1.0",
        "tasks": [{"task_id": f"task-{index:02d}", "source_request": request}
                  for index, request in enumerate(requests)],
        "repetitions": [0, 1, 2],
        "sampling_seed_control": "provider_seed_unavailable_repeated_runs",
        "provider": "deepseek", "model": "synthetic-model",
        "model_call_budget": 2, "tamarin_call_budget": 12,
        "common_workflow_options": {"provider": "deepseek", "model": "synthetic-model",
                                    "task_mode": "synthesize_new",
                                    "model_call_budget": 2, "tamarin_call_budget": 12},
    }
    plan_path = tmp_path / "plan.json"
    plan_sha = _write(plan_path, plan)
    host_root = tmp_path / "host-artifacts"
    trust_root = host_root / "host-trust-v1"
    trust_root.mkdir(parents=True)
    (trust_root / ".host-evidence-key").write_bytes(b"k" * 32)  # Synthetic host credential.
    return [plan_path, selected_path, bm25_path], [plan_sha, selected_sha, bm25_sha], host_root, requests


def _prepare(paths: list[Path], hashes: list[str], host_root: Path, output: Path):
    from sylph_tr.rag.actual_end_to_end_preparation import prepare_actual_end_to_end_run_spec

    return prepare_actual_end_to_end_run_spec(
        paths[0], hashes[0], paths[1], hashes[1], paths[2], hashes[2],
        host_root, output)


def test_preparation_binds_requests_host_configs_and_key_without_claiming_freeze(tmp_path: Path):
    paths, hashes, host_root, requests = _inputs(tmp_path)
    output = tmp_path / "prepared"

    report = _prepare(paths, hashes, host_root, output)

    spec_path = output / "run-spec.json"
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    from sylph_tr.rag.actual_end_to_end_capture import _SPEC_FIELDS
    assert set(spec) == _SPEC_FIELDS
    assert spec["tasks"] == [
        {"task_id": f"task-{index:02d}", "source_request_sha256": canonical_sha256(request)}
        for index, request in enumerate(requests)]
    assert spec["host_config_sha256"] == canonical_sha256(
        json.loads(paths[1].read_text(encoding="utf-8")))
    assert spec["bm25_host_config_sha256"] == canonical_sha256(
        json.loads(paths[2].read_text(encoding="utf-8")))
    assert spec["host_evidence_key_sha256"] == hashlib.sha256(
        (host_root / "host-trust-v1" / ".host-evidence-key").read_bytes()).hexdigest()
    assert spec["arms"] == ["no_rag", "bm25", "selected"]
    assert report["run_spec_sha256"] == hashlib.sha256(spec_path.read_bytes()).hexdigest()
    assert report["cell_count"] == 108
    assert report["external_freeze_verified"] is False
    assert report["source_ledger_verified"] is True
    assert report["runtime_preflight_verified"] is True
    assert report["formal_release_activated"] is False
    assert (output / "source-requests.json").read_bytes() == paths[0].read_bytes()
    assert not (output / ".host-evidence-key").exists()


@pytest.mark.parametrize("mutation", ["plan_changed", "duplicate_request", "bm25_mismatch",
                                    "budget_bool", "review_pending"])
def test_preparation_rejects_unusable_or_changed_inputs_without_output(
    tmp_path: Path, mutation: str,
):
    paths, hashes, host_root, _ = _inputs(tmp_path)
    if mutation == "plan_changed":
        paths[0].write_bytes(paths[0].read_bytes() + b" ")
    elif mutation == "duplicate_request":
        plan = json.loads(paths[0].read_text(encoding="utf-8"))
        plan["tasks"][1]["source_request"] = plan["tasks"][0]["source_request"]
        hashes[0] = _write(paths[0], plan)
    elif mutation == "bm25_mismatch":
        bm25 = json.loads(paths[2].read_text(encoding="utf-8"))
        bm25["delivery_token_budget"] = 1024
        hashes[2] = _write(paths[2], bm25)
    elif mutation == "budget_bool":
        plan = json.loads(paths[0].read_text(encoding="utf-8"))
        plan["model_call_budget"] = True
        plan["common_workflow_options"]["model_call_budget"] = True
        hashes[0] = _write(paths[0], plan)
    else:
        release = json.loads((tmp_path / "release.json").read_text(encoding="utf-8"))
        release["claim_reviews"][0]["claims"][0]["decision"] = "unassessed"
        release["release_sha256"] = canonical_sha256({
            key: value for key, value in release.items() if key != "release_sha256"})
        _write(tmp_path / "release.json", release)
        selected = json.loads(paths[1].read_text(encoding="utf-8"))
        selected["expected_release_sha256"] = release["release_sha256"]
        hashes[1] = _write(paths[1], selected)
        bm25 = json.loads(paths[2].read_text(encoding="utf-8"))
        bm25["expected_release_sha256"] = release["release_sha256"]
        hashes[2] = _write(paths[2], bm25)
    output = tmp_path / "prepared"

    with pytest.raises(ValueError):
        _prepare(paths, hashes, host_root, output)
    assert not output.exists()


def test_preparation_cli_help_and_reject_exit_code(tmp_path: Path):
    help_result = subprocess.run([sys.executable, str(SCRIPT), "--help"],
                                 capture_output=True, text=True, check=False)
    assert help_result.returncode == 0
    assert "--expected-plan-sha256" in help_result.stdout
    result = subprocess.run([sys.executable, str(SCRIPT), "--plan", str(tmp_path / "absent")],
                            capture_output=True, text=True, check=False)
    assert result.returncode != 0


def test_preparation_cli_writes_the_same_pinned_spec(tmp_path: Path):
    paths, hashes, host_root, requests = _inputs(tmp_path)
    output = tmp_path / "cli-prepared"
    completed = subprocess.run([
        sys.executable, str(SCRIPT),
        "--plan", str(paths[0]), "--expected-plan-sha256", hashes[0],
        "--selected-config", str(paths[1]),
        "--expected-selected-config-sha256", hashes[1],
        "--bm25-config", str(paths[2]),
        "--expected-bm25-config-sha256", hashes[2],
        "--host-artifacts-root", str(host_root), "--output-dir", str(output),
    ], capture_output=True, text=True, check=False)

    assert completed.returncode == 0, completed.stderr
    report = json.loads(completed.stdout)
    assert report["run_spec_sha256"] == hashlib.sha256(
        (output / "run-spec.json").read_bytes()).hexdigest()
    spec = json.loads((output / "run-spec.json").read_text(encoding="utf-8"))
    assert spec["tasks"][0]["source_request_sha256"] == canonical_sha256(requests[0])
    assert report["external_freeze_verified"] is False


def test_preparation_rejects_hash_correct_but_unverifiable_source_ledger(tmp_path: Path):
    paths, hashes, host_root, _ = _inputs(tmp_path)
    fake_source = {"synthetic": "hash correct but no source files or passages"}
    fake_path = tmp_path / "fake-source.json"
    _write(fake_path, fake_source)
    for index in (1, 2):
        config = json.loads(paths[index].read_text(encoding="utf-8"))
        config["source_ledger_path"] = str(fake_path)
        config["expected_source_ledger_sha256"] = canonical_sha256(fake_source)
        hashes[index] = _write(paths[index], config)

    output = tmp_path / "prepared"
    with pytest.raises(ValueError, match="source ledger"):
        _prepare(paths, hashes, host_root, output)
    assert not output.exists()


def test_preparation_rejects_selected_backend_without_a_loadable_index(tmp_path: Path):
    paths, hashes, host_root, _ = _inputs(tmp_path)
    selected = json.loads(paths[1].read_text(encoding="utf-8"))
    selected.update(backend="bm25_dense_rrf", index_path=str(tmp_path / "missing-index"),
                    expected_index_manifest_sha256="1" * 64,
                    model_cache_path=str(tmp_path / "missing-model"),
                    expected_encoder_fingerprint_sha256="2" * 64)
    hashes[1] = _write(paths[1], selected)

    output = tmp_path / "prepared"
    with pytest.raises((ValueError, FileNotFoundError)):
        _prepare(paths, hashes, host_root, output)
    assert not output.exists()


@pytest.mark.parametrize("changed", ["plan", "host_key"])
def test_preparation_rechecks_pinned_inputs_before_publication(
    tmp_path: Path, monkeypatch, changed: str,
):
    from sylph_tr.rag import actual_end_to_end_preparation as prep

    paths, hashes, host_root, _ = _inputs(tmp_path)
    original = prep._validate_plan

    def change_after_validation(plan):
        result = original(plan)
        if changed == "plan":
            paths[0].write_bytes(paths[0].read_bytes() + b" ")
        else:
            (host_root / "host-trust-v1" / ".host-evidence-key").write_bytes(
                b"a different key after validation")
        return result

    monkeypatch.setattr(prep, "_validate_plan", change_after_validation)
    output = tmp_path / "prepared"
    with pytest.raises(ValueError, match="changed|differs"):
        _prepare(paths, hashes, host_root, output)
    assert not output.exists()


@pytest.mark.parametrize("key_bytes", [b"", b"synthetic host key", b"k" * 31, b"k" * 33],
                         ids=["empty", "old-18-byte-fixture", "short", "long"])
def test_preparation_rejects_invalid_host_key_contract_without_publishing(tmp_path: Path, key_bytes: bytes):
    """A prepared spec must never pin a key the real evaluation host rejects."""
    paths, hashes, host_root, _ = _inputs(tmp_path)
    key_path = host_root / "host-trust-v1/.host-evidence-key"
    key_path.write_bytes(key_bytes)
    output = tmp_path / "prepared"

    with pytest.raises(ValueError, match="evidence key.*32 bytes"):
        _prepare(paths, hashes, host_root, output)

    assert not output.exists()
    assert key_path.read_bytes() == key_bytes


def test_preparation_valid_host_key_contract_is_accepted_by_all_experiment_arms(tmp_path: Path):
    from sylph_tr.rag.actual_end_to_end_evaluation_host import validate_evaluation_host_binding

    paths, hashes, host_root, _ = _inputs(tmp_path)
    key_path = host_root / "host-trust-v1/.host-evidence-key"
    key_path.write_bytes(b"v" * 32)  # Explicitly synthetic test credential.
    output = tmp_path / "prepared"
    report = _prepare(paths, hashes, host_root, output)
    for arm in ("no_rag", "bm25", "selected"):
        binding = validate_evaluation_host_binding(
            run_spec_path=output / "run-spec.json",
            expected_run_spec_sha256=report["run_spec_sha256"],
            selected_config_path=paths[1], expected_selected_config_sha256=hashes[1],
            bm25_config_path=paths[2], expected_bm25_config_sha256=hashes[2],
            host_artifacts_root=host_root, arm=arm, bind_host="127.0.0.1",
            console_token="synthetic-key-contract-token-not-a-live-secret")
        assert binding.formal_release_activated is False
        binding.revalidate()
    assert key_path.read_bytes() == b"v" * 32
