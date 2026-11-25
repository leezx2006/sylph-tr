"""Archival identity, current admission and bounded local candidate regressions."""
from copy import deepcopy
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import tarfile
from types import SimpleNamespace
import pytest

from sylph_tr.training.release_artifacts import ArchiveSpec, inspect_archive, install_archive, verify_installation
from sylph_tr.training import v7
from sylph_tr.training import local_candidate as local

ROOT = Path(__file__).resolve().parents[2]


def public_request():
    return json.loads((ROOT / "examples/lora-v7/request.json").read_text(encoding="utf-8"))


def candidate(request):
    from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan
    from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan
    env = elaborate_requirement_semantic_plan(request["requirement_semantic_plan"], source_text=request["source_text"])["requirement_environment"]
    return compile_semantic_action_plan(request["semantic_action_plan"], env)["compiled_protocol"]["model_spthy"]


def make_archive(tmp_path, *, name="experiment/input.txt", manifest_hash=None, member_type=None, duplicate=False):
    data = b"original public artifact"
    manifest = json.dumps({"files": [{"path": name, "bytes": len(data),
        "sha256": manifest_hash or hashlib.sha256(data).hexdigest()}]}).encode()
    archive = tmp_path / "bundle.tar.gz"
    with tarfile.open(archive, "w:gz") as bundle:
        row = tarfile.TarInfo(name)
        row.size = len(data)
        if member_type:
            row.type = member_type
            row.linkname = "../outside"
        bundle.addfile(row, io.BytesIO(data))
        if duplicate:
            bundle.addfile(row, io.BytesIO(data))
        row = tarfile.TarInfo("backup_manifest.json")
        row.size = len(manifest)
        bundle.addfile(row, io.BytesIO(manifest))
    spec = ArchiveSpec(hashlib.sha256(archive.read_bytes()).hexdigest(), archive.stat().st_size,
                       hashlib.sha256(manifest).hexdigest())
    return archive, spec


def test_archive_rehashes_manifest_and_retains_no_proof_authority(tmp_path):
    archive, spec = make_archive(tmp_path)
    destination = tmp_path / "installed"
    report = install_archive(archive, destination, spec)
    assert (destination / "experiment/input.txt").read_bytes() == b"original public artifact"
    assert not report["accepted"] and not report["model_loaded"] and not report["source_snapshot_merged"]
    assert verify_installation(destination, spec)["verified"]
    # A forged receipt is never used to establish original file identity.
    (destination / "experiment/input.txt").write_bytes(b"modified public artifact")
    (destination / "import-receipt.json").write_text('{"verified":true}')
    with pytest.raises(ValueError, match="content_mismatch"):
        verify_installation(destination, spec)


@pytest.mark.parametrize("name", ["../outside", "/absolute", "C:/escaped", "experiment/../escaped", "experiment/CON", "experiment/trailing.", "experiment\\escaped"])
def test_unsafe_archive_rejected_before_destination_exists(tmp_path, name):
    archive, spec = make_archive(tmp_path, name=name)
    destination = tmp_path / "installed"
    with pytest.raises(ValueError):
        install_archive(archive, destination, spec)
    assert not destination.exists()


@pytest.mark.parametrize("options", [{"member_type": tarfile.SYMTYPE}, {"member_type": tarfile.LNKTYPE},
                                     {"duplicate": True}, {"manifest_hash": "0" * 64}])
def test_changed_members_links_and_duplicates_are_not_imported(tmp_path, options):
    archive, spec = make_archive(tmp_path, **options)
    destination = tmp_path / "installed"
    with pytest.raises(ValueError):
        install_archive(archive, destination, spec)
    assert not destination.exists()


def test_archive_outer_hash_limits_and_existing_output_fail_closed(tmp_path):
    from dataclasses import replace
    archive, spec = make_archive(tmp_path)
    for invalid in [replace(spec, sha256="0" * 64), replace(spec, bytes=1),
                    replace(spec, member_limit=1), replace(spec, unpacked_limit=1)]:
        with pytest.raises(ValueError):
            inspect_archive(archive, invalid)
    output = tmp_path / "existing"
    output.mkdir()
    with pytest.raises(ValueError, match="destination_exists"):
        install_archive(archive, output, spec)


def test_import_does_not_merge_bundled_old_repository_or_execute_tools(tmp_path):
    archive, spec = make_archive(tmp_path, name="repository/src/old.py")
    output = tmp_path / "installed"
    report = install_archive(archive, output, spec)
    assert not (output / "repository").exists() and report["files"] == []
    assert not report["bundled_tools_executed"]


def test_private_archive_metadata_rejected_without_opening_or_creating_hidden_answer(tmp_path):
    archive, spec = make_archive(tmp_path, name="experiment/blind-oracle.json")
    with pytest.raises(ValueError, match="private_member"):
        install_archive(archive, tmp_path / "installed", spec)
    assert not (tmp_path / "installed").exists()


def test_released_results_are_recomputed_and_compiler_attribution_retained(tmp_path):
    report = v7.evidence_summary()
    assert report["aggregate"]["base"]["parse"] == 0
    assert report["aggregate"]["tuned"]["parse"] == 3
    assert report["aggregate"]["tuned"]["strict"] == 1
    assert report["aggregate"]["learned_repair"] == report["aggregate"]["tuned"]
    assert report["compiler_fallback_cases"] == 6
    assert report["aggregate"]["pipeline"]["verified_lemmas"] == 31
    assert report["original_executability_coverage_incomplete"]
    assert not report["current_final_acceptance"] and not report["base_revision_recorded"]
    # Tamper even a self-consistent summary: frozen source bytes still reject it.
    import shutil
    config = v7.load_release()
    for row in config["evidence"]:
        target = tmp_path / row["repository_path"]
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / row["repository_path"], target)
    (tmp_path / "configs/training").mkdir(parents=True)
    (tmp_path / "configs/training/v7-release.json").write_text(json.dumps(config))
    path = tmp_path / "benchmarks/lora-v7/evidence/evidence-summary.json"
    data = json.loads(path.read_text())
    data["aggregate"]["tuned"]["parse"] = 6
    path.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="archived_evidence_mismatch"):
        v7.evidence_summary(tmp_path)


def test_preparation_uses_actual_compiler_and_never_includes_target_or_test_answers():
    request = public_request()
    result = v7.prepare_candidate_input(request)
    wire = json.loads(result["messages"][1]["content"])
    assert set(wire) == {"requirement_semantic_plan", "semantic_action_plan"}
    assert wire["semantic_action_plan"] == request["semantic_action_plan"]
    assert result["messages"][0]["content"] == v7.GENERATION_SYSTEM
    assert not result["accepted"] and not result["user_confirmed"] and result["external_calls"] == 0
    repaired = v7.prepare_candidate_input({**request, "task": "repair", "erroneous_model": "theory Bad begin end", "diagnostic": "missing verification"})
    assert repaired["messages"][0]["content"] == v7.REPAIR_SYSTEM
    assert set(json.loads(repaired["messages"][1]["content"])) == {"requirement_semantic_plan", "semantic_action_plan", "erroneous_model", "diagnostic"}


@pytest.mark.parametrize("patch", [{"accepted": True}, {"task": "other"}, {"task": "repair"},
                                  {"source_text": ""}, {"erroneous_model": "unexpected"},
                                  {"source_text": "x" * 256001}, {"semantic_action_plan": {}},
                                  {"requirement_semantic_plan": {}}])
def test_invalid_and_unconfirmed_authority_cannot_pass_preparation(patch):
    with pytest.raises((ValueError, KeyError, TypeError)):
        v7.prepare_candidate_input({**public_request(), **patch})


def test_legacy_v7_inputs_need_new_explicit_semantics_not_automatic_migration():
    request = public_request()
    request["requirement_semantic_plan"] = json.loads(
        (ROOT / "benchmarks/public-trace-pilot-v3/requirement-draft.json").read_text())
    with pytest.raises(ValueError, match="needs_clarification"):
        v7.prepare_candidate_input(request)


def test_current_source_target_checker_audits_actual_candidate_without_fallback():
    request = public_request()
    text = candidate(request)
    positive = v7.audit_candidate(request, text)
    assert positive["source_target_preflight_passed"] and not positive["accepted"]
    assert not positive["lean_executed"] and not positive["compiler_fallback_used"]
    # Keep the old malformed spelling as a distinct parse-boundary control.
    malformed_text = text.replace("PendingChallenge(", "!PendingChallenge(")
    assert "State_!PendingChallenge(" in malformed_text
    malformed = v7.audit_candidate(request, malformed_text)
    assert malformed["status"] == "unsupported" and not malformed["source_target_preflight_passed"]
    assert malformed["diagnostics"][0]["code"] == "surface.unparsed_representation"
    assert not malformed["lean_attempted"] and not malformed["lean_executed"]
    assert not malformed["compiler_fallback_used"] and not malformed["accepted"]

    # Change the complete fact's persistence, preserving valid target syntax.
    # The public audit must first reject stale compiler metadata for these bytes.
    assert "State_PendingChallenge(" in text
    persistent_text = text.replace("State_PendingChallenge(", "!State_PendingChallenge(")
    negative = v7.audit_candidate(request, persistent_text)
    assert negative["status"] == "rejected" and not negative["source_target_preflight_passed"]
    assert negative["diagnostics"][0]["code"] == "model.units"
    assert not negative["lean_attempted"] and not negative["lean_executed"]
    assert not negative["compiler_fallback_used"] and not negative["accepted"]
    assert positive["candidate_sha256"] != negative["candidate_sha256"]

    # Even coherent metadata parsed from the changed candidate cannot authorize
    # persistence drift. Reach the source-state obligation beyond model.units.
    from candidate_matrix import rebind_target
    from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan
    from sylph_tr.compiler.semantic_action_compilation import compile_semantic_action_plan
    from sylph_tr.verification.canonical_kernel_bridge import lower_candidate, BridgeRejected
    environment = elaborate_requirement_semantic_plan(request["requirement_semantic_plan"],
        source_text=request["source_text"])["requirement_environment"]
    projection = compile_semantic_action_plan(request["semantic_action_plan"], environment)
    rebind_target(projection["compiled_protocol"], persistent_text, environment["protocol_id"])
    with pytest.raises(BridgeRejected) as caught:
        lower_candidate(environment, request["semantic_action_plan"], projection=projection)
    assert caught.value.code == "source.event_compilation"
    assert "event_compilation.state_routes" in str(caught.value)
    assert v7.audit_candidate(request, text, cancelled=lambda: True)["status"] == "cancelled"


@pytest.mark.real_lean
def test_actual_lean_audit_never_grants_protocol_security_or_final_acceptance():
    request = public_request()
    result = v7.audit_candidate(request, candidate(request), run_lean=True)
    assert result["lean_executed"] and result["kernel"]["passed"], result
    assert result["kernel"]["kernel_authority"] == "lean_kernel"
    assert result["kernel"]["kernel_execution"]["execution"]["kernel_process_calls"] > 0
    assert result["kernel"]["proof_authority"] == "none"  # No protocol-level proof is issued.
    assert not result["accepted"] and not result["protocol_security_proved"] and not result["full_refinement_proved"]


def test_safetensors_metadata_inspection_rejects_changed_rank_and_overlapping_data(tmp_path):
    path = tmp_path / "adapter_model.safetensors"
    header = {"layer.lora_A.weight": {"dtype": "F32", "shape": [16, 2], "data_offsets": [0, 128]},
              "layer.lora_B.weight": {"dtype": "F32", "shape": [2, 16], "data_offsets": [128, 256]}}
    def save():
        raw = json.dumps(header).encode()
        path.write_bytes(struct.pack("<Q", len(raw)) + raw + b"\0" * 256)
    save()
    assert v7.inspect_adapter_header(path)["tensor_count"] == 2
    with pytest.raises(ValueError):
        v7.inspect_adapter_header(path, rank=32)
    header["layer.lora_B.weight"]["data_offsets"] = [0, 128]
    save()
    with pytest.raises(ValueError):
        v7.inspect_adapter_header(path)


@pytest.mark.parametrize("outcome", ["success", "timeout", "cancelled", "failed", "truncated", "malformed", "changed_source", "kernel_dependency_unavailable"])
def test_local_process_statuses_remain_unaccepted_and_network_disabled(tmp_path, monkeypatch, outcome):
    request = public_request()
    text = candidate(request)
    monkeypatch.setattr(local, "verify_adapters", lambda _: None)
    monkeypatch.setattr(local, "verify_local_base", lambda *args: {"files_sha256": "a" * 64})
    monkeypatch.setattr(local, "runtime_packages", lambda: {"versions_match": True})
    def process(argv, **kwargs):
        assert "-I" in argv and kwargs["env"]["HF_HUB_OFFLINE"] == "1"
        wire = json.loads(kwargs["input"])
        assert set(json.loads(wire["messages"][1]["content"])) == {"requirement_semantic_plan", "semantic_action_plan"}
        if outcome == "timeout":
            raise subprocess.TimeoutExpired(argv, 2)
        return SimpleNamespace(returncode=1 if outcome == "failed" else 0,
            cancelled=outcome == "cancelled", stderr="", stdout="invalid json" if outcome == "malformed" else json.dumps(
                {"candidate": text, "usage": {"hit_token_limit": outcome == "truncated"}}))
    monkeypatch.setattr(local, "run_cancellable_process", process)
    original_audit = local.audit_candidate
    if outcome in {"changed_source", "kernel_dependency_unavailable"}:
        def altered_audit(*args, **kwargs):
            report = original_audit(*args, **kwargs)
            if outcome == "changed_source":
                report["prepared_sha256"] = "0" * 64
            else:
                report["status"] = "dependency_unavailable"
            return report
        monkeypatch.setattr(local, "audit_candidate", altered_audit)
    result = local.run_local_candidate(request, artifacts=tmp_path, base_model=tmp_path,
        base_manifest={}, output=tmp_path / "output", timeout=2)
    expected = {"success": "candidate_generated_not_accepted", "timeout": "timeout", "cancelled": "cancelled",
                "failed": "tool_error", "truncated": "token_budget_exhausted", "malformed": "tool_error",
                "changed_source": "source_changed_during_inference", "kernel_dependency_unavailable": "dependency_unavailable"}
    assert result["status"] == expected[outcome]
    assert not result["accepted"] and not result["user_confirmed"] and not result["compiler_fallback_used"]
    assert result["provider_calls"] == result["tamarin_runs"] == 0
    assert result['max_new_tokens']==8192 and result['timeout_seconds']==2 and result['cpu_threads']==8
    assert json.loads((tmp_path/'output/request.json').read_text(encoding='utf-8'))==request
    prepared=json.loads((tmp_path/'output/prepared-input.json').read_text(encoding='utf-8'))
    assert prepared['prepared_sha256']==result['prepared_sha256']
    assert json.loads((tmp_path/'output/worker-request.json').read_text(encoding='utf-8'))['messages']==prepared['messages']


def test_local_budget_and_revision_errors_precede_model_loading(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("must not load or verify models for invalid admission")
    monkeypatch.setattr(local, "verify_adapters", forbidden)
    for invalid in (0, True, 8193, "10"):
        with pytest.raises(ValueError, match="token_budget"):
            local.run_local_candidate(public_request(), artifacts=tmp_path, base_model=tmp_path,
                base_manifest={}, output=tmp_path / "output", max_new_tokens=invalid)
    with pytest.raises(ValueError, match="immutable_base_revision"):
        local.bind_local_base(tmp_path, "main")


def test_base_binding_checks_exact_metadata_and_all_shards_without_claiming_historical_revision(tmp_path, monkeypatch):
    directory = tmp_path / "base"
    directory.mkdir()
    bodies = {"config.json": b'{"model_type":"qwen2"}', "tokenizer.json": b'{}',
              "model.safetensors.index.json": b'{"weight_map":{"layer":"model-00001.safetensors"}}'}
    for name, body in bodies.items():
        (directory / name).write_bytes(body)
    (directory / "model-00001.safetensors").write_bytes(b"test stand-in, never loaded")
    config = {"model": {"id": "Qwen/Qwen2.5-Coder-7B-Instruct"}, "base_metadata_files": [
        {"path": "base_model_metadata/" + name, "sha256": hashlib.sha256(body).hexdigest()}
        for name, body in bodies.items()]}
    monkeypatch.setattr(local, "load_release", lambda *args: config)
    bound = local.bind_local_base(directory, "a" * 40)
    assert not bound["historical_training_base_identity_proved"] and not bound["revision_server_verification_performed"]
    assert len(bound["files"]) == 4
    assert local.verify_local_base(directory, bound) == bound
    (directory / "model-00001.safetensors").write_bytes(b"changed bytes")
    with pytest.raises(ValueError, match="snapshot_changed"):
        local.verify_local_base(directory, bound)
    (directory / "tokenizer.json").write_bytes(b'{"changed":true}')
    with pytest.raises(ValueError, match="metadata_mismatch"):
        local.bind_local_base(directory, "a" * 40)
