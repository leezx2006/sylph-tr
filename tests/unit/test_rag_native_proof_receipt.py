"""A believable prover transcript is not enough without the host proof queue."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.native_proof_receipt import (
    NativeProofValidationBatch, verify_native_proof_manifest,
    verify_native_proof_queue,
)
from sylph_tr.verification.resumable_proofs import (
    ResumableProofConfig, ResumableProofQueue,
)
from unit.test_resumable_proofs import PROPERTIES, _result


def _ref(path: Path, value: object | None = None) -> dict[str, str]:
    if value is not None:
        path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8")
    return {"path": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}


def test_real_host_queue_authentication_binds_raw_proof_jobs(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(
        "sylph_tr.verification.resumable_proofs.collect_proof_toolchain_fingerprint",
        lambda _: {"verified_identity": True, "runtime": {
            "tamarin_version": "1.12.0", "maude_version": "3.2.1"}})
    monkeypatch.setattr(
        "sylph_tr.verification.resumable_proofs.run_proof",
        lambda path, lemma, quantifier, config: _result(
            lemma, quantifier, "verified", path, config))
    host_root = tmp_path / "host-artifacts"
    trust_root = host_root / "host-trust-v1"
    trust_root.mkdir(parents=True)
    store = host_root / "canonical-proof-store-v1"
    queue = ResumableProofQueue(ResumableProofConfig(
        tamarin=sys.executable, store_dir=store, timeout_seconds=10))
    queue.create_or_load(run_id="native-proof", model_source="theory X\nbegin\nend\n",
                         properties=PROPERTIES, attempt_budget_group="native",
                         max_group_attempts=2)
    manifest = queue.resume("native-proof", attempt_budget_group="native",
                            max_group_attempts=2)
    rows = [{**row["result"], "property_kind": row["property_kind"]}
            for row in manifest["lemmas"]]
    private = {"proof_queue": manifest, "proof_queue_store_dir": str(store),
               "proofs": rows}
    workflow = {"workflow_id": "native", "options": {"tamarin_call_budget": 2},
                "model_sha256": manifest["model_sha256"], "proofs": rows,
                "_semantic_action_result": {
                    "schema_version": "sylph-tr.semantic-action-result-snapshot/1.0",
                    "result": private, "sha256": canonical_sha256(private)}}
    jobs = []
    for index, row in enumerate(manifest["lemmas"]):
        raw = row["result"]
        jobs.append({"model": _ref(Path(raw["snapshot_path"])),
                     "result": _ref(tmp_path / f"proof-{index}.json", raw)})
    assert verify_native_proof_manifest(workflow, trust_root) == len(jobs)
    assert verify_native_proof_queue(workflow, jobs, trust_root) == len(jobs)
    workflow["options"]["tamarin_call_budget"] = 3
    with pytest.raises(ValueError, match="queue budget"):
        verify_native_proof_queue(workflow, jobs, trust_root)
    workflow["options"]["tamarin_call_budget"] = 2
    changed = dict(manifest["lemmas"][0]["result"])
    changed["stdout"] = "summary of summaries:\n  executability (exists-trace): verified\n"
    jobs[0]["result"] = _ref(tmp_path / "proof-0.json", changed)
    with pytest.raises(ValueError, match="proof queue|authenticated"):
        verify_native_proof_queue(workflow, jobs, trust_root)
    jobs[0]["result"] = _ref(tmp_path / "proof-0.json", manifest["lemmas"][0]["result"])
    queue_file = store / "jobs" / "native-proof" / "queue.json"
    body = json.loads(queue_file.read_text(encoding="utf-8"))
    body["state"] = "interrupted"
    queue_file.write_text(json.dumps(body), encoding="utf-8")
    with pytest.raises(ValueError, match="proof queue|authenticated"):
        verify_native_proof_queue(workflow, jobs, trust_root)


def test_batch_rechecks_live_toolchain_at_session_end_not_every_proof(
    tmp_path: Path, monkeypatch,
) -> None:
    identity = {"verified_identity": True, "runtime": {
        "tamarin_version": "1.12.0", "maude_version": "3.2.1"}}
    monkeypatch.setattr(
        "sylph_tr.verification.resumable_proofs.collect_proof_toolchain_fingerprint",
        lambda _: identity)
    monkeypatch.setattr(
        "sylph_tr.verification.resumable_proofs.run_proof",
        lambda path, lemma, quantifier, config: _result(
            lemma, quantifier, "verified", path, config))
    trust = tmp_path / "host-artifacts/host-trust-v1"
    trust.mkdir(parents=True)
    store = trust.parent / "canonical-proof-store-v1"
    queue = ResumableProofQueue(ResumableProofConfig(
        tamarin=sys.executable, store_dir=store, timeout_seconds=10))
    queue.create_or_load(run_id="batch", model_source="theory X\nbegin\nend\n",
                         properties=PROPERTIES)
    manifest = queue.resume("batch")
    proofs = [{**row["result"], "property_kind": row["property_kind"]}
              for row in manifest["lemmas"]]
    result = {"proof_queue": manifest, "proof_queue_store_dir": str(store),
              "proofs": proofs}
    workflow = {"model_sha256": manifest["model_sha256"], "proofs": proofs,
                "_semantic_action_result": {
                    "schema_version": "sylph-tr.semantic-action-result-snapshot/1.0",
                    "result": result, "sha256": canonical_sha256(result)}}
    jobs = [{"model": _ref(Path(row["result"]["snapshot_path"])),
             "result": _ref(tmp_path / f"batch-result-{index}.json", row["result"])}
            for index, row in enumerate(manifest["lemmas"])]
    observed = []
    def fingerprint(_):
        observed.append(1)
        return identity
    monkeypatch.setattr(
        "sylph_tr.verification.resumable_proofs.collect_proof_toolchain_fingerprint",
        fingerprint)
    batch = NativeProofValidationBatch()
    for _ in range(8):
        assert verify_native_proof_queue(
            workflow, jobs, trust, validation_batch=batch) == 2
    assert len(observed) == 1
    batch.finish()
    assert len(observed) == 2
    tampering = NativeProofValidationBatch()
    assert verify_native_proof_queue(
        workflow, jobs, trust, validation_batch=tampering) == 2
    raw_path = Path(jobs[0]["result"]["path"])
    original_bytes = raw_path.read_bytes()
    raw_path.write_bytes(original_bytes + b" ")
    with pytest.raises(ValueError, match="reference|bytes changed"):
        tampering.finish()
    raw_path.write_bytes(original_bytes)
    drifting = NativeProofValidationBatch()
    assert verify_native_proof_queue(
        workflow, jobs, trust, validation_batch=drifting) == 2
    monkeypatch.setattr(
        "sylph_tr.verification.resumable_proofs.collect_proof_toolchain_fingerprint",
        lambda _: {"verified_identity": False})
    with pytest.raises(ValueError, match="toolchain"):
        drifting.finish()
