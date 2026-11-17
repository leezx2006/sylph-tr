"""Model preparation pins official bytes and probes the real local encoder."""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import sys

import pytest

from sylph_tr.rag import neural_vector


ROOT = Path(__file__).resolve().parents[2]
CACHE = ROOT / "knowledge_base/vector_store/model_cache"
TOOL = ROOT / "tools/rag/prepare_embedding_model.py"
REVISION = "faf4aa4225822f3bc6376869cb1164e8e3feedd0"
FILE_HASHES = {
    "model_optimized.onnx": "634d0f66c29dc934c8fa72b8a4fe91dd4d420a22f1d82a241058d4316e659a99",
    "tokenizer.json": "fa685fc160bbdbab64058d4fc91b60e62d207e8dc60b9af5c002c5ab946ded00",
    "tokenizer_config.json": "0666eebf692422757e1dddf3c9fb1ded73ba3dc726c5828671fc89e45bf3609f",
    "special_tokens_map.json": "8c785abebea9ae3257b61681b4e6fd8365ceafde980c21970d001e834cf10835",
    "config.json": "c8ec081fdad2df991bf5abbf18418fec7a5cdaa421f60ffb060a30040b8c376f",
}


@pytest.fixture(scope="module")
def source_model():
    pytest.importorskip("fastembed")
    pytest.importorskip("onnxruntime")
    try:
        model = neural_vector._verify_cached_model_file(CACHE, required=True)
    except RuntimeError as error:
        pytest.skip(f"pinned MiniLM is unavailable: {error}")
    assert model is not None
    assert FILE_HASHES == {name: hashlib.sha256((model.parent / name).read_bytes()).hexdigest()
                           for name in FILE_HASHES}
    yield model
    assert FILE_HASHES == {name: hashlib.sha256((model.parent / name).read_bytes()).hexdigest()
                           for name in FILE_HASHES}


@pytest.fixture
def tool():
    spec = importlib.util.spec_from_file_location("rag_prepare_tool_test", TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def invoke(tool, monkeypatch, *arguments):
    monkeypatch.setattr(sys, "argv", [str(TOOL), *map(str, arguments)])
    try:
        return tool.main()
    except SystemExit as error:
        return int(error.code)


def files_under(root):
    return {str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in root.rglob("*") if path.is_file()}


def check_prepared(target, report):
    result = json.loads(report.read_text(encoding="utf-8"))
    assert result["revision"] == REVISION
    assert result["formal_admission"] is False
    assert result["probe"]["dimensions"] == 384
    assert result["probe"]["finite"] is True
    assert result["probe"]["vector_sha256"] == "f9b6119334f90598a2232cc02fe0d6e460c9ecb231542d1d916fecf96730c015"
    assert result["encoder_fingerprint"]["max_input_tokens"] == 128
    assert FILE_HASHES == {name: hashlib.sha256((target / "model" / name).read_bytes()).hexdigest()
                           for name in FILE_HASHES}
    assert (target / "prepared-model.json").is_file()


def test_prepare_cli_reuses_verified_source_offline_and_probes_real_encoder(
        tmp_path, source_model, tool, monkeypatch):
    """Missing explicit offline preparation would leave the target unusable."""
    monkeypatch.setenv("HF_HUB_OFFLINE", "1")
    target, report = tmp_path / "模型缓存", tmp_path / "prepared.json"
    assert invoke(tool, monkeypatch, "--cache", target, "--reuse-cache", CACHE,
                  "--threads", "1", "--report", report) == 0
    check_prepared(target, report)


def test_prepare_cli_downloads_only_fixed_revision_before_real_probe(
        tmp_path, source_model, tool, monkeypatch):
    """An unpinned download must not create a successful prepared cache."""
    import huggingface_hub

    def pinned_download(repo_id, **options):
        if (repo_id.lower() != "qdrant/paraphrase-multilingual-minilm-l12-v2-onnx-q"
                or options.get("revision") != REVISION or options.get("token") is not False
                or set(options.get("allow_patterns", ())) != set(FILE_HASHES)):
            raise AssertionError("preparation attempted an unpinned or excess model download")
        destination = Path(options["local_dir"])
        destination.mkdir(parents=True, exist_ok=True)
        for name in FILE_HASHES:
            shutil.copyfile(source_model.parent / name, destination / name)
        return str(destination)

    monkeypatch.setattr(huggingface_hub, "snapshot_download", pinned_download)
    target, report = tmp_path / "downloaded", tmp_path / "download.json"
    assert invoke(tool, monkeypatch, "--cache", target, "--threads", "1", "--report", report) == 0
    check_prepared(target, report)


def test_prepare_cli_verifies_existing_cache_without_rewriting_it(
        tmp_path, source_model, tool, monkeypatch):
    """An existing active cache must not be rewritten by model preparation."""
    target, report = tmp_path / "existing", tmp_path / "existing.json"
    shutil.copytree(CACHE, target)
    before = files_under(target)
    assert invoke(tool, monkeypatch, "--cache", target, "--threads", "1", "--report", report) == 0
    assert files_under(target) == before
    assert json.loads(report.read_text(encoding="utf-8"))["revision"] == REVISION


@pytest.mark.parametrize("changed", ["tokenizer.json", "tokenizer_config.json", "special_tokens_map.json", "config.json"])
def test_prepare_cli_rejects_unpinned_configuration_bytes_without_repairing_cache(
        tmp_path, source_model, tool, monkeypatch, changed):
    """Checking only ONNX would incorrectly approve a different tokenizer contract."""
    monkeypatch.setenv("HF_HUB_OFFLINE", "1")
    target = tmp_path / "changed-cache"
    shutil.copytree(CACHE, target)
    model = neural_vector._verify_cached_model_file(target, required=True)
    with (model.parent / changed).open("ab") as stream:
        stream.write(b"\n")
    before = files_under(target)
    assert invoke(tool, monkeypatch, "--cache", target, "--threads", "1") == 2
    assert files_under(target) == before


def test_prepare_cli_keeps_failed_download_stage_and_does_not_publish(
        tmp_path, source_model, tool, monkeypatch):
    """Publication before checking all five byte pins would expose corrupt metadata."""
    import huggingface_hub

    def corrupted_download(repo_id, **options):
        destination = Path(options["local_dir"])
        destination.mkdir(parents=True, exist_ok=True)
        for name in FILE_HASHES:
            shutil.copyfile(source_model.parent / name, destination / name)
        with (destination / "config.json").open("ab") as stream:
            stream.write(b"\n")
        return str(destination)

    monkeypatch.setattr(huggingface_hub, "snapshot_download", corrupted_download)
    target, report = tmp_path / "bad-download", tmp_path / "failed.json"
    assert invoke(tool, monkeypatch, "--cache", target, "--threads", "1", "--report", report) == 2
    assert not target.exists() and not report.exists()
    stages = list(tmp_path.glob(".bad-download.prepare-*"))
    assert len(stages) == 1 and (stages[0] / "model/config.json").is_file()


def test_prepare_cli_rechecks_files_after_real_probe_before_publication(
        tmp_path, source_model, tool, monkeypatch):
    """A drifting real encoder must not publish the initially verified contract."""
    original_encoder = neural_vector._configured_text_embedding()

    class DriftingRealEncoder(original_encoder):
        def __init__(self, **options):
            self.fixture_config = Path(options["specific_model_path"]) / "tokenizer_config.json"
            super().__init__(**options)

        def embed(self, documents, **options):
            vectors = list(super().embed(documents, **options))
            with self.fixture_config.open("ab") as stream:
                stream.write(b"\n")
            return iter(vectors)

    monkeypatch.setattr(neural_vector, "_configured_text_embedding", lambda: DriftingRealEncoder)
    target, report = tmp_path / "probe-drift", tmp_path / "failed-probe.json"
    assert invoke(tool, monkeypatch, "--cache", target, "--reuse-cache", CACHE,
                  "--threads", "1", "--report", report) == 2
    assert not target.exists() and not report.exists()
    stages = list(tmp_path.glob(".probe-drift.prepare-*"))
    assert len(stages) == 1
    assert hashlib.sha256((stages[0] / "model/tokenizer_config.json").read_bytes()).hexdigest() != FILE_HASHES["tokenizer_config.json"]


def test_prepare_cli_refuses_existing_report_before_preparing_cache(
        tmp_path, source_model, tool, monkeypatch):
    """Evidence must not be overwritten, even when the cache could be prepared."""
    target, report = tmp_path / "unused", tmp_path / "existing-report.json"
    report.write_bytes(b"preserve this evidence")
    assert invoke(tool, monkeypatch, "--cache", target, "--reuse-cache", CACHE,
                  "--threads", "1", "--report", report) == 2
    assert report.read_bytes() == b"preserve this evidence"
    assert not target.exists()
