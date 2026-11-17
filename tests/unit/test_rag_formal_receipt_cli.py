"""The file boundary pins native receipts without claiming runtime attestation."""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.formal_retrieval_eval import evaluate_frozen_retrieval
from unit.test_rag_formal_receipt_projection import _frozen_fixture


SCRIPT = Path(__file__).resolve().parents[2] / "tools" / "rag" / "project_frozen_retrieval_results.py"
INDEX_MANIFEST = {"binding": {"namespace": "formal", "encoder_fingerprint": {"fixture": True}}}


class _FixtureIndex:
    manifest = INDEX_MANIFEST

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


def _cli():
    assert SCRIPT.is_file()
    spec = importlib.util.spec_from_file_location("project_frozen_receipts_cli", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _inputs(tmp_path):
    spec, gold, release, contexts = _frozen_fixture()
    paths = {}
    hashes = {}
    for name, body in (("spec", spec), ("contexts", contexts)):
        path = tmp_path / f"synthetic-{name}.json"
        path.write_text(json.dumps(body, ensure_ascii=False), encoding="utf-8")
        paths[name] = path
        hashes[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    output = tmp_path / "synthetic-results.json"
    revocations = tmp_path / "revocations.json"
    revocations.write_text(json.dumps({"schema_version": "sylph-tr.rag-revocations/1.0",
                                      "revoked_release_sha256": []}), encoding="utf-8")
    argv = ["--namespace", "formal", "--index-dir", str(tmp_path / "index"),
            "--release", str(tmp_path / "release.json"),
            "--expected-release-sha256", release.release_sha256,
            "--source-ledger", str(tmp_path / "source-ledger.json"),
            "--expected-source-ledger-sha256", "d" * 64,
            "--revocations", str(revocations),
            "--model-cache", str(tmp_path / "model"),
            "--expected-index-manifest-sha256", spec["index_manifest_sha256"],
            "--expected-encoder-fingerprint-sha256",
            canonical_sha256(INDEX_MANIFEST["binding"]["encoder_fingerprint"]),
            "--run-spec", str(paths["spec"]),
            "--expected-run-spec-sha256", hashes["spec"],
            "--contexts", str(paths["contexts"]),
            "--expected-contexts-sha256", hashes["contexts"],
            "--results", str(output)]
    return spec, gold, release, contexts, paths, hashes, output, argv


def test_cli_projects_pinned_synthetic_host_contexts_into_scoring_results(tmp_path, monkeypatch):
    module = _cli()
    spec, gold, release, _contexts, _paths, hashes, output, argv = _inputs(tmp_path)
    monkeypatch.setattr(module, "load_checked", lambda _args: (
        SimpleNamespace(release=release, source_ledger_sha256="d" * 64),
        _FixtureIndex()))
    assert module.main(argv) == 0
    results = json.loads(output.read_text(encoding="utf-8"))
    assert results["source_contexts_file_sha256"] == hashes["contexts"]
    assert results["source_run_spec_file_sha256"] == hashes["spec"]
    assert results["origin_scope"] == "native_context_projection_without_runtime_attestation"
    assert results["host_admission"]["source_ledger_sha256"] == "d" * 64
    assert results["host_admission"]["revocations_file_sha256"] == hashlib.sha256(
        (tmp_path / "revocations.json").read_bytes()).hexdigest()
    assert evaluate_frozen_retrieval(spec, gold, results)["aggregates"]["all"]["dense"]["recall_at_20"] == 1.0


def test_cli_rejects_unpinned_context_file_and_existing_output(tmp_path, monkeypatch):
    module = _cli()
    _spec, _gold, release, _contexts, paths, _hashes, output, argv = _inputs(tmp_path)
    monkeypatch.setattr(module, "load_checked", lambda _args: (
        SimpleNamespace(release=release, source_ledger_sha256="d" * 64),
        _FixtureIndex()))
    paths["contexts"].write_text(paths["contexts"].read_text(encoding="utf-8") + " ",
                                 encoding="utf-8")
    assert module.main(argv) == 2
    assert not output.exists()
    output.write_text("previous evidence", encoding="utf-8")
    assert module.main(argv) == 2
    assert output.read_text(encoding="utf-8") == "previous evidence"


def test_cli_rejects_development_namespace_and_wrong_host_index_pin(tmp_path, monkeypatch):
    module = _cli()
    _spec, _gold, release, _contexts, _paths, _hashes, output, argv = _inputs(tmp_path)
    monkeypatch.setattr(module, "load_checked", lambda _args: (
        SimpleNamespace(release=release, source_ledger_sha256="d" * 64),
        _FixtureIndex()))
    argv[argv.index("formal")] = "development"
    assert module.main(argv) == 2
    assert not output.exists()
    argv[argv.index("development")] = "formal"
    argv[argv.index("--expected-index-manifest-sha256") + 1] = "0" * 64
    assert module.main(argv) == 2
    assert not output.exists()
