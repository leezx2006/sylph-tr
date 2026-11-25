"""Actual execution adapters replaced; no external model/proof is launched."""
import hashlib
import importlib.util
from pathlib import Path
import subprocess

import pytest

from sylph_tr.verification import checker, proofs
from sylph_tr.verification.bounded_process import BoundedResult


@pytest.mark.parametrize("kind", ["check", "proof"])
@pytest.mark.parametrize("mutation", ["original", "snapshot", "delete_original", "include"])
def test_changed_input_never_becomes_positive_evidence(tmp_path, monkeypatch, kind, mutation):
    source = tmp_path / "model.spthy"
    (tmp_path / "modules").mkdir()
    included = tmp_path / "modules" / "rules.spthy"
    included.write_text("rule Start: [] --> []")
    body = b'theory Test\nbegin\n#include "modules/rules.spthy"\nend\n'
    source.write_bytes(body)
    module = checker if kind == "check" else proofs
    snapshots = []
    def bounded(command, *, cwd, **kwargs):
        snapshot = cwd / command[1]
        snapshots.append(snapshot)
        assert snapshot != source
        assert snapshot.read_bytes() == body
        assert (cwd / "modules/rules.spthy").read_bytes() == included.read_bytes()
        if mutation == "original":
            source.write_bytes(b"changed")
        elif mutation == "snapshot":
            snapshot.write_bytes(b"changed")
        elif mutation == "delete_original":
            source.unlink()
        else:
            included.write_bytes(b"changed")
        return BoundedResult(0, "Reach (exists-trace): verified (1 steps)", "", None, .01)
    monkeypatch.setattr(module, "run_bounded", bounded)
    if kind == "check":
        result = checker.check_file(source, checker.CheckConfig("fake"))
    else:
        result = proofs.run_proof(source, "Reach", "exists-trace", proofs.ProofConfig("fake"))
    assert result.status == "tool_error"
    assert result.source_sha256 == hashlib.sha256(body).hexdigest()
    assert not snapshots[0].exists()


def test_include_escape_rejected_without_starting_process(tmp_path, monkeypatch):
    source = tmp_path / "model.spthy"
    source.write_text('theory Test\nbegin\n#include "../secret.spthy"\nend\n')
    monkeypatch.setattr(proofs, "run_bounded", lambda *a, **k: pytest.fail("unbound includes must never execute"))
    assert proofs.run_proof(source, "Reach", "exists-trace", proofs.ProofConfig("fake")).status == "tool_error"


@pytest.mark.parametrize("arguments", [("other.spthy",), ("--prove=Other",), ("--oracle=unbound.py",)])
def test_direct_proof_cannot_override_bound_input_or_target(tmp_path, monkeypatch, arguments):
    source = tmp_path / "model.spthy"
    source.write_text("theory Test\nbegin\nend\n")
    monkeypatch.setattr(proofs, "run_bounded", lambda *a, **k: pytest.fail("unsupported arguments must never execute"))
    result = proofs.run_proof(source, "Reach", "exists-trace", proofs.ProofConfig("fake", extra_args=arguments))
    assert result.status == "tool_error"
    assert "unsupported verifier parameter" in result.diagnostic


@pytest.mark.parametrize('arguments', [('+RTS','-N1','-RTS'),
    ('--heuristic=s','+RTS','-N2','-M1G','-xr2G','-RTS')])
def test_closed_runtime_resource_flags_preserve_bound_inputs(arguments):
    from sylph_tr.verification.source_snapshot import validate_bound_arguments
    validate_bound_arguments(arguments, proof=True)


@pytest.mark.parametrize('arguments', [('+RTS','-N','-RTS'),('+RTS','-N99','-RTS'),
    ('+RTS','-M0','-RTS'),('+RTS','-xr0','-RTS'),('+RTS','--oracle=bad','-RTS'),
    ('+RTS','other.spthy','-RTS'),('+RTS','-N1'),('+RTS','-N1','-RTS','--prove=Other'),
    ('+RTS','-N1','-N2','-RTS'),('+RTS','-N1','+RTS','-RTS'),('-RTS',)])
def test_rts_block_cannot_hide_input_overrides_or_unbounded_settings(arguments):
    from sylph_tr.verification.source_snapshot import validate_bound_arguments
    with pytest.raises(ValueError, match='unsupported verifier parameter'):
        validate_bound_arguments(arguments, proof=True)


def test_cancelled_summary_keeps_denominator():
    cancelled = checker.CheckResult("model", "hash", "cancelled", None, None, None, .1,
        [], "cancelled", "", "", False)
    summary = checker.summarize([cancelled])
    assert summary.total_files == 1
    assert summary.scorable_files == 0
    assert summary.unknown_files == 1
    assert summary.cancelled == 1
    assert summary.ssr == 0


def _preflight():
    path = Path(__file__).resolve().parents[2] / "tools/generation/preflight_phase4_benchmark.py"
    spec = importlib.util.spec_from_file_location("test_phase4_bounded_preflight", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_ssh_preflight_fails_before_any_connection(tmp_path, monkeypatch):
    module = _preflight()
    monkeypatch.setattr(module.subprocess, "run", lambda *a, **k: pytest.fail("no raw process"))
    with pytest.raises(ValueError, match="SSH preflight unsupported"):
        module._run_vm(tmp_path, [], 10)


def test_preflight_uses_bound_supervisor_and_rechecks_identity(tmp_path, monkeypatch):
    module = _preflight()
    model = tmp_path / "model.spthy"
    model.write_text("theory Test\nbegin\nend\n")
    runtime = {"memory_limit_enforced": True, "backend": "test"}
    monkeypatch.setattr(module, "_bound_identity", lambda _: ({"verified_identity": True}, runtime))
    calls = []
    def bounded(command, **kwargs):
        calls.append(kwargs)
        assert kwargs["cwd"] != tmp_path
        assert (kwargs["cwd"] / command[1]).read_bytes() == model.read_bytes()
        return BoundedResult(0, "summary of summaries", "", None, .01, tuple(command), runtime)
    monkeypatch.setattr(module, "run_bounded", bounded)
    monkeypatch.setattr(module.subprocess, "run", lambda *a, **k: pytest.fail("no raw process"))
    result = module._run_local("fake", tmp_path, [model], 10)[0]
    assert result.returncode == 0
    assert result.bound_evidence["source_sha256"] == hashlib.sha256(model.read_bytes()).hexdigest()
    assert calls[0]["max_memory_bytes"] > 0


def test_preflight_refuses_missing_memory_guard_before_proof(monkeypatch):
    module = _preflight()
    monkeypatch.setattr(module, "collect_proof_toolchain_fingerprint", lambda _: {"verified_identity": True})
    monkeypatch.setattr(module, "execution_runtime_identity", lambda _: {"memory_limit_enforced": False})
    monkeypatch.setattr(module, "run_bounded", lambda *a, **k: pytest.fail("no unguarded proof"))
    with pytest.raises(ValueError, match="hard memory"):
        module._bound_identity("fake")


def test_preflight_does_not_trust_duplicated_or_echoed_verdict_rows():
    module = _preflight()
    fake = "/*\nReach (exists-trace): verified (1 steps)\n*/\nsummary of summaries\n"
    assert module._lemma_results(fake) == {}
    duplicate = "Reach (exists-trace): verified (1 steps)\nReach (exists-trace): falsified (1 steps)\n"
    assert module._lemma_results(duplicate) == {}
    assert module._lemma_results("Reach (exists-trace): verified (1 steps)\n") == {"Reach": "verified"}
