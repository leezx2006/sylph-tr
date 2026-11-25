"""Adversarial queue tests: actual persistence, fake external prover only."""
from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path
import sys

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.verification.proofs import ProofResult
from sylph_tr.verification.bounded_process import execution_runtime_identity
from sylph_tr.verification.resumable_proofs import (
    ResumableProofConfig, ResumableProofQueue, proof_endpoint_from_queue,
)


MODEL = "theory Evidence\nbegin\nrule Start: [ Fr(~n) ] --[ Done(~n) ]-> []\nlemma Reach: exists-trace \"Ex n #i. Done(n)@i\"\nlemma Unique: \"All n #i #j. Done(n)@i & Done(n)@j ==> #i = #j\"\nend\n"
PROPERTIES = [{"id": "Reach", "kind": "exists_trace"}, {"id": "Unique", "kind": "trace_property"}]
FINGERPRINT = {
    "schema_version": "sylph-tr.proof-toolchain-fingerprint/1.0",
    "verified_identity": True, "adapter": "test-external-process",
    "launcher_chain": [{"path": sys.executable, "sha256": "1" * 64}],
    "runtime": {"tamarin_binary": "/test/tamarin", "tamarin_binary_sha256": "2" * 64,
                "tamarin_version": "Tamarin 1.12.0", "maude_binary": "/test/maude",
                "maude_binary_sha256": "3" * 64, "maude_version": "3.2.1"},
    "diagnostics": [],
}


def write_json(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")


@pytest.fixture
def harness(tmp_path, monkeypatch):
    import sylph_tr.verification.resumable_proofs as module
    calls = []
    monkeypatch.setattr(module, "get_tamarin_version", lambda _: "Tamarin 1.12.0")
    monkeypatch.setattr(module, "collect_toolchain_fingerprint", lambda _: deepcopy(FINGERPRINT))
    monkeypatch.setattr(module, "collect_proof_toolchain_fingerprint", lambda _: deepcopy(FINGERPRINT), raising=False)

    def prover(path, lemma, quantifier, config):
        calls.append({"path": Path(path), "model": Path(path).read_bytes(), "lemma": lemma})
        return ProofResult(lemma=lemma, trace_quantifier=quantifier, status="verified",
            return_code=0, duration_seconds=0.1, steps=1,
            command=[config.tamarin, Path(path).name, f"--prove={lemma}", "--quit-on-warning", *config.extra_args],
            diagnostic=f"{lemma}: verified", stdout=f"{lemma} ({quantifier}): verified (1 steps)\n",
            stderr="", output_truncated=False, runtime_identity=execution_runtime_identity(config.tamarin),
            execution_command=[config.tamarin, Path(path).name, f"--prove={lemma}", "--quit-on-warning", *config.extra_args])

    monkeypatch.setattr(module, "run_proof", prover)
    queue = ResumableProofQueue(ResumableProofConfig(tamarin=sys.executable, store_dir=tmp_path, timeout_seconds=10))
    queue.create_or_load(run_id="first", model_source=MODEL, properties=PROPERTIES)
    return queue, calls, module, prover


def rejected(call):
    try:
        result = call()
    except (ValueError, RuntimeError):
        return
    assert result.get("state") not in {"verified", "running"}, result
    assert all(row.get("state") != "verified" for row in result.get("lemmas", [])), result


def test_verified_resume_rejects_changed_model(harness):
    queue, calls, _, _ = harness
    queue.resume("first")
    (queue.jobs_dir / "first/model.spthy").write_text("theory Other\nbegin\nend\n", encoding="utf-8")
    rejected(lambda: queue.resume("first"))
    assert len(calls) == 2


def test_create_or_load_rechecks_disk_model(harness):
    queue, _, _, _ = harness
    (queue.jobs_dir / "first/model.spthy").write_text("changed", encoding="utf-8")
    with pytest.raises(ValueError):
        queue.create_or_load(run_id="first", model_source=MODEL, properties=PROPERTIES)


@pytest.mark.parametrize("field,value", [("lemma", "Different"), ("trace_quantifier", "exists-trace"), ("property_kind", "exists_trace")])
def test_resume_rejects_changed_obligation(harness, field, value):
    queue, _, _, _ = harness
    queue.resume("first")
    path = queue.jobs_dir / "first/queue.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    manifest["lemmas"][1][field] = value
    write_json(path, manifest)
    rejected(lambda: queue.resume("first"))


@pytest.mark.parametrize("corruption", ["checksum", "inner_status", "exit_code", "missing_result", "lemma", "schema", "output"])
def test_cache_cannot_promote_invalid_evidence(harness, corruption):
    queue, _, _, _ = harness
    first = queue.resume("first")
    cache = queue.cache_dir / (first["lemmas"][0]["proof_key"] + ".json")
    data = json.loads(cache.read_text(encoding="utf-8"))
    if corruption == "checksum":
        data["cache_record_sha256"] = "0" * 64
    else:
        if corruption == "inner_status":
            data["result"]["status"] = "tool_error"
        elif corruption == "exit_code":
            data["result"]["return_code"] = 1
        elif corruption == "missing_result":
            data.pop("result")
        elif corruption == "lemma":
            data["result"]["lemma"] = "Different"
        elif corruption == "schema":
            data.pop("schema_version")
        else:
            data["result"]["stdout"] = "Reach (exists-trace): analysis incomplete\n"
        data["cache_record_sha256"] = canonical_sha256({k: v for k, v in data.items() if k != "cache_record_sha256"})
    write_json(cache, data)
    queue.create_or_load(run_id="second", model_source=MODEL, properties=PROPERTIES)
    rejected(lambda: queue.resume("second"))


def test_untrusted_manifest_booleans_do_not_grant_endpoint(harness):
    queue, _, _, _ = harness
    manifest = queue.resume("first")
    manifest["lemmas"][0]["result"]["status"] = "tool_error"
    assert proof_endpoint_from_queue(manifest)["proof_endpoint_passed"] is False


def test_recheck_model_after_progress_callback(harness):
    queue, calls, _, _ = harness
    def mutate(row):
        if row["state"] == "running":
            (queue.jobs_dir / "first/model.spthy").write_text("changed", encoding="utf-8")
    rejected(lambda: queue.resume("first", on_progress=mutate))
    assert not calls


def test_recheck_model_after_prover_returns(harness, monkeypatch):
    queue, _, module, prover = harness
    def mutate(path, lemma, quantifier, config):
        proof = prover(path, lemma, quantifier, config)
        (queue.jobs_dir / "first/model.spthy").write_text("changed", encoding="utf-8")
        return proof
    monkeypatch.setattr(module, "run_proof", mutate)
    rejected(lambda: queue.resume("first"))
    assert not list(queue.cache_dir.glob("*.json"))


def test_unknown_toolchain_rejected(harness, monkeypatch, tmp_path):
    _, _, module, _ = harness
    monkeypatch.setattr(module, "collect_proof_toolchain_fingerprint", lambda _: {"verified_identity": False}, raising=False)
    monkeypatch.setattr(module, "collect_toolchain_fingerprint", lambda _: {"tamarin_version_full": "unknown"})
    with pytest.raises(ValueError):
        ResumableProofQueue(ResumableProofConfig(tamarin=sys.executable, store_dir=tmp_path / "unknown"))


def test_verified_rows_recheck_live_toolchain(harness, monkeypatch):
    queue, _, module, _ = harness
    queue.resume("first")
    changed = deepcopy(FINGERPRINT)
    changed["runtime"]["maude_binary_sha256"] = "9" * 64
    monkeypatch.setattr(module, "collect_proof_toolchain_fingerprint", lambda _: changed, raising=False)
    rejected(lambda: queue.resume("first"))


def test_proof_output_must_agree_with_claimed_status(harness, monkeypatch):
    queue, _, module, prover = harness
    def inconsistent(path, lemma, quantifier, config):
        return replace(prover(path, lemma, quantifier, config), stdout=f"{lemma} ({quantifier}): falsified (1 steps)\n")
    monkeypatch.setattr(module, "run_proof", inconsistent)
    rejected(lambda: queue.resume("first"))


def test_verified_cache_key_includes_frozen_property_set(harness):
    queue, _, _, _ = harness
    first = queue.resume("first")
    changed = deepcopy(PROPERTIES)
    changed[1]["requirement"] = "different frozen property specification"
    second = queue.create_or_load(run_id="different_properties", model_source=MODEL, properties=changed)
    assert first["lemmas"][0]["proof_key"] != second["lemmas"][0]["proof_key"]


def test_new_evidence_body_changes_proof_identity_even_with_same_model(harness):
    from unit.test_authentication_evidence import abstract_evidence
    queue, _, _, _ = harness
    original = queue.resume("first")
    properties = deepcopy(PROPERTIES)
    properties[-1]["kind"] = "authentication_evidence"
    properties[-1]["evidence"] = abstract_evidence()
    new = queue.create_or_load(run_id="evidence", model_source=MODEL, properties=properties)
    assert all(a["proof_key"] != b["proof_key"] for a, b in zip(original["lemmas"], new["lemmas"]))
    changed = deepcopy(properties)
    changed[-1]["evidence"]["alternatives"][0]["order"] = []
    drift = queue.create_or_load(run_id="changed_evidence", model_source=MODEL, properties=changed)
    assert all(a["proof_key"] != b["proof_key"] for a, b in zip(new["lemmas"], drift["lemmas"]))
    # This tests identity only; the synthetic fixture is NOT a host-admitted proof.
    assert not proof_endpoint_from_queue(drift, queue=queue)["proof_endpoint_passed"]


def test_valid_signed_evidence_reuses_without_new_proofs(harness):
    queue, calls, _, _ = harness
    first = queue.resume("first")
    assert proof_endpoint_from_queue(first, queue=queue)["proof_endpoint_passed"] is True
    assert proof_endpoint_from_queue(first)["proof_endpoint_passed"] is False
    queue.create_or_load(run_id="second", model_source=MODEL, properties=PROPERTIES)
    second = queue.resume("second")
    assert proof_endpoint_from_queue(second, queue=queue)["proof_endpoint_passed"] is True
    assert len(calls) == 2
    assert all(row["cache_hit"] for row in second["lemmas"])
    assert all(row["model"] == MODEL.encode() for row in calls)
    assert all(row["path"].parent.name.startswith("attempt-") for row in calls)


def test_endpoint_rechecks_model_even_without_resume(harness):
    queue, _, _, _ = harness
    manifest = queue.resume("first")
    assert proof_endpoint_from_queue(manifest, queue=queue)["proof_endpoint_passed"] is True
    (queue.jobs_dir / "first/model.spthy").write_bytes(b"changed")
    assert proof_endpoint_from_queue(manifest, queue=queue)["proof_endpoint_passed"] is False


@pytest.mark.parametrize("corruption", ["internal_result", "empty_rows", "checksum", "legacy_schema"])
def test_authenticated_but_inconsistent_manifest_rejected(harness, corruption):
    queue, _, _, _ = harness
    manifest = queue.resume("first")
    if corruption == "internal_result":
        manifest["lemmas"][0]["result"]["return_code"] = 1
    elif corruption == "empty_rows":
        manifest["lemmas"] = []
    elif corruption == "legacy_schema":
        manifest["schema_version"] = "sylph-tr.resumable-proof-queue/1.0"
    else:
        manifest["identity_sha256"] = "0" * 64
    # Simulate a buggy trusted writer: real integrity envelope, invalid content.
    signed = queue._persist(queue.jobs_dir / "first/queue.json", manifest)
    assert proof_endpoint_from_queue(signed, queue=queue)["proof_endpoint_passed"] is False
    rejected(lambda: queue.resume("first"))


@pytest.mark.parametrize("corruption", ["status", "exit", "raw_output", "target", "execution_command", "logical_command"])
def test_authenticated_cache_still_requires_consistent_result(harness, corruption):
    from sylph_tr.verification.resumable_proofs import CACHE_SCHEMA_VERSION
    queue, _, _, _ = harness
    first = queue.resume("first")
    cache = queue.cache_dir / (first["lemmas"][0]["proof_key"] + ".json")
    data = json.loads(cache.read_text(encoding="utf-8"))
    if corruption == "status":
        data["result"]["status"] = "tool_error"
    elif corruption == "exit":
        data["result"]["return_code"] = 1
    elif corruption == "raw_output":
        data["result"]["stdout"] = "Reach (exists-trace): analysis incomplete\n"
    elif corruption == "target":
        data["result"]["lemma"] = "Wrong"
    elif corruption == "execution_command":
        data["result"]["execution_command"] = ["not-the-prover", "different-model"]
    else:
        data["result"]["command"] = ["not-the-prover", "different-model"]
    data.pop("cache_authentication")
    data.pop("cache_record_sha256")
    data["cache_record_sha256"] = canonical_sha256(data)
    data["cache_authentication"] = queue._tag(data, CACHE_SCHEMA_VERSION)
    write_json(cache, data)
    queue.create_or_load(run_id="second", model_source=MODEL, properties=PROPERTIES)
    rejected(lambda: queue.resume("second"))


def test_last_progress_cancellation_cannot_be_overwritten_by_verified(harness):
    queue, _, _, _ = harness
    result = queue.resume("first", on_progress=lambda row:
                         queue.cancel("first") if row["lemma"] == "Unique" and row["state"] == "verified" else None)
    assert result["state"] == "cancelled"
    assert proof_endpoint_from_queue(result, queue=queue)["proof_endpoint_passed"] is False


def test_changed_config_cannot_reuse_existing_job(harness, tmp_path):
    queue, _, _, _ = harness
    queue.resume("first")
    changed = ResumableProofQueue(replace(queue.config, max_output_chars=1234))
    rejected(lambda: changed.resume("first"))


def test_changed_execution_snapshot_not_published(harness, monkeypatch):
    queue, _, module, prover = harness
    def mutate(path, lemma, quantifier, config):
        proof = prover(path, lemma, quantifier, config)
        Path(path).write_bytes(b"changed during proof")
        return proof
    monkeypatch.setattr(module, "run_proof", mutate)
    rejected(lambda: queue.resume("first"))
    assert not list(queue.cache_dir.glob("*.json"))


def test_second_worker_cannot_resume_live_run(harness, monkeypatch):
    queue, calls, module, prover = harness
    attempted = []
    def reentrant(path, lemma, quantifier, config):
        if not attempted:
            attempted.append(True)
            with pytest.raises(ValueError, match="busy"):
                queue.resume("first")
        return prover(path, lemma, quantifier, config)
    monkeypatch.setattr(module, "run_proof", reentrant)
    manifest = queue.resume("first")
    assert proof_endpoint_from_queue(manifest, queue=queue)["proof_endpoint_passed"] is True
    assert len(calls) == 2


def test_queue_rejects_unlocked_versions(harness, monkeypatch, tmp_path):
    _, _, module, _ = harness
    wrong = deepcopy(FINGERPRINT)
    wrong["runtime"]["maude_version"] = "3.5.0"
    monkeypatch.setattr(module, "collect_proof_toolchain_fingerprint", lambda _: wrong)
    with pytest.raises(ValueError, match="version"):
        ResumableProofQueue(ResumableProofConfig(tamarin=sys.executable, store_dir=tmp_path / "other"))


def test_atomic_evidence_write_retries_transient_windows_sharing_failure(tmp_path, monkeypatch):
    from sylph_tr.verification.resumable_proofs import _atomic_json
    target = tmp_path / "queue.json"
    write_json(target, {"old": True})
    replace_path = Path.replace
    failures = []
    def sharing_violation(path, destination):
        if not failures:
            failures.append(True)
            raise PermissionError("temporary file sharing violation")
        return replace_path(path, destination)
    monkeypatch.setattr(Path, "replace", sharing_violation)
    _atomic_json(target, {"new": True})
    assert json.loads(target.read_text()) == {"new": True}
    assert len(list(tmp_path.iterdir())) == 1


def test_queue_binds_direct_adapter_nested_snapshot_and_effective_deadline(harness, monkeypatch):
    """The real run_proof adapter snapshots once more; receipt cwd must follow it."""
    from sylph_tr.evaluation.execution_budget import ExecutionBudget, execution_budget_scope
    from sylph_tr.verification import proofs
    from sylph_tr.verification.bounded_process import BoundedResult
    queue, _, module, _ = harness
    runtime = queue.execution_runtime
    def command_for(command, *, cwd, timeout_seconds, **kwargs):
        return [str(cwd), str(timeout_seconds), *command]
    monkeypatch.setattr(module, "execution_command_for", command_for)
    calls = []
    def bounded(command, *, cwd, timeout_seconds, **kwargs):
        calls.append((cwd, timeout_seconds))
        lemma = command[2].split("=", 1)[1]
        quantifier = "exists-trace" if lemma == "Reach" else "all-traces"
        return BoundedResult(0, f"{lemma} ({quantifier}): verified (1 steps)\n", "", None, .01,
            tuple(command_for(command, cwd=cwd, timeout_seconds=timeout_seconds)), runtime)
    monkeypatch.setattr(proofs, "run_bounded", bounded)
    monkeypatch.setattr(module, "run_proof", proofs.run_proof)
    with execution_budget_scope(ExecutionBudget("workflow", 3, 0, 2)):
        result = queue.resume("first")
    assert result["state"] == "verified"
    assert proof_endpoint_from_queue(result, queue=queue)["proof_endpoint_passed"]
    for row, (cwd, timeout) in zip(result["lemmas"], calls):
        record = row["result"]
        assert Path(record["snapshot_path"]).parent == cwd
        assert record["queue_snapshot_path"] != record["snapshot_path"]
        assert record["source_sha256"] == result["model_sha256"]
        assert record["timeout_seconds"] == timeout < 3
        assert Path(record["queue_snapshot_path"]).is_file()


def test_queue_rejects_direct_adapter_wrong_source_binding(harness, monkeypatch):
    queue, _, module, prover = harness
    def wrong_source(path, lemma, quantifier, config):
        return replace(prover(path, lemma, quantifier, config),
            execution_snapshot_path=str(path), source_sha256="0" * 64)
    monkeypatch.setattr(module, "run_proof", wrong_source)
    rejected(lambda: queue.resume("first"))
    assert not list(queue.cache_dir.glob("*.json"))
