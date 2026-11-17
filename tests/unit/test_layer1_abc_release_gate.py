"""A model call must use the reviewed release pinned by its local host."""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.benchmark_rag_isolation import resolve_benchmark_rag_policy
from unit.test_layer1_rag_comparison import api, inputs
from unit.test_reviewed_public_release import candidate
from unit.test_layer2_training import sample


def _runner():
    script = Path(__file__).resolve().parents[2] / "tools/evaluation/run_layer1_rag_comparison.py"
    spec = importlib.util.spec_from_file_location("layer1_abc_release_gate", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _prepared(tmp_path, *, provider="fixture"):
    release = candidate()
    release_path = tmp_path / "release.json"
    release_path.write_text(json.dumps(release, ensure_ascii=False), encoding="utf8")
    task_id = "totp-development"
    args = inputs()
    if provider == "deepseek":
        args["model_config"].update(provider="deepseek", model="deepseek-chat")
    args.update(trusted_catalog=deepcopy(release["documents"]),
                benchmark_policy=resolve_benchmark_rag_policy(task_id,
                                                               host_manifest=release["manifest"]))
    comparison = api().prepare_abc_comparison(**args)
    prepared = tmp_path / "prepared"
    prepared.mkdir()
    comparison_path = prepared / "comparison.json"
    comparison_path.write_text(json.dumps(comparison, ensure_ascii=False), encoding="utf8")
    binding = {
        "schema_version": "sylph-tr.abc-release-binding/1.0",
        "release_sha256": release["release_sha256"],
        "manifest_sha256": canonical_sha256(release["manifest"]),
        "catalog_sha256": canonical_sha256(release["documents"]),
        "document_count": len(release["documents"]),
        "review_count": len(release["reviews"]),
        "task_id": task_id,
        "comparison_sha256": comparison["comparison_sha256"],
    }
    (prepared / "release-binding.json").write_text(json.dumps(binding), encoding="utf8")
    return comparison_path, release_path, release, binding


def test_nonempty_model_run_rejects_manifest_only_catalog(tmp_path, capsys):
    comparison_path, _, release, _ = _prepared(tmp_path)
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps(release["manifest"]), encoding="utf8")
    output = tmp_path / "run"
    with pytest.raises(SystemExit):
        _runner().main(["--comparison", str(comparison_path), "--output", str(output),
                        "--host-manifest", str(manifest), "--task-id", "totp-development"])
    assert "reviewed public release" in capsys.readouterr().err
    assert not output.exists()


def test_zero_count_downgrade_cannot_send_public_cards_without_reviewed_release(tmp_path, capsys):
    comparison_path, _, release, _ = _prepared(tmp_path)
    comparison = json.loads(comparison_path.read_text(encoding="utf8"))
    assert any(record["input"]["retrieval_context"]["retrieved_cross_family_semantics"]
               for record in comparison["arms"].values())
    comparison["configured_document_count"] = 0
    comparison["knowledge_scope"] = "atomic_only"
    comparison["comparison_sha256"] = canonical_sha256({
        key: value for key, value in comparison.items() if key != "comparison_sha256"})
    comparison_path.write_text(json.dumps(comparison, ensure_ascii=False), encoding="utf8")

    from sylph_tr.evaluation.layer1_rag_comparison import validate_abc_comparison
    policy = resolve_benchmark_rag_policy("totp-development", host_manifest=release["manifest"])
    with pytest.raises(ValueError, match="catalog|knowledge_scope|public knowledge"):
        validate_abc_comparison(comparison, benchmark_policy=policy)

    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps(release["manifest"]), encoding="utf8")
    output = tmp_path / "run"
    with pytest.raises(SystemExit):
        _runner().main(["--comparison", str(comparison_path), "--output", str(output),
                        "--host-manifest", str(manifest), "--task-id", "totp-development"])
    assert "reviewed public release" in capsys.readouterr().err
    assert not output.exists()


def test_nonempty_model_run_rechecks_release_binding_before_provider(tmp_path, capsys):
    comparison_path, release_path, release, binding = _prepared(tmp_path)
    output = tmp_path / "run"
    command = ["--comparison", str(comparison_path), "--output", str(output),
               "--public-release", str(release_path),
               "--expected-release-sha256", release["release_sha256"],
               "--task-id", "totp-development"]
    with pytest.raises(SystemExit):
        _runner().main(command)
    assert "provider that enforces" in capsys.readouterr().err
    assert not output.exists()

    binding["catalog_sha256"] = "0" * 64
    (comparison_path.parent / "release-binding.json").write_text(json.dumps(binding), encoding="utf8")
    with pytest.raises(ValueError, match="release binding"):
        _runner().main(command)
    assert not output.exists()


def test_reviewed_release_dispatches_three_bound_public_calls(tmp_path, monkeypatch):
    comparison_path, release_path, release, _ = _prepared(tmp_path, provider="deepseek")
    module = _runner()
    calls = []

    class FakeRuntime:
        def __init__(self, **kwargs):
            self._model_call_context = SimpleNamespace()
            self._model_call_ledgers = {}
            self.artifacts_root = kwargs["artifacts_root"]

        def _call_generation_chat(self, **kwargs):
            scope = self._model_call_context.workflow_id
            directory = self.artifacts_root / scope
            directory.mkdir(parents=True)
            wire = {"messages": [{"role": "system", "content": json.dumps({
                "instruction": module.OUTPUT_CONTRACT_INSTRUCTION,
                "response_schema": kwargs["response_schema"]}, ensure_ascii=False,
                sort_keys=True)}, *kwargs["messages"]],
                "model": kwargs["model"], "temperature": kwargs["temperature"],
                "max_tokens": kwargs["max_tokens"]}
            (directory / "request.json").write_text(json.dumps(wire, ensure_ascii=False), encoding="utf8")
            self._model_call_ledgers[scope] = [{"provider_called": True,
                "usage_missing": False, "prompt_tokens": 100, "completion_tokens": 50,
                "cached_tokens": 0, "artifact_directory": scope}]
            calls.append(json.loads(kwargs["messages"][-1]["content"]))
            return {"choices": [{"finish_reason": "stop", "message": {
                "content": json.dumps(sample()["output"], ensure_ascii=False)}}],
                "model": "deepseek-chat"}

        def close(self):
            pass

    monkeypatch.setattr(module, "BenchmarkApiRuntime", FakeRuntime)
    output = tmp_path / "run"
    module.main(["--comparison", str(comparison_path), "--output", str(output),
                 "--public-release", str(release_path),
                 "--expected-release-sha256", release["release_sha256"],
                 "--task-id", "totp-development"])
    assert len(calls) == 3
    assert any(call["retrieval_context"]["retrieved_cross_family_semantics"] for call in calls)
    assert (output / "report.json").is_file()
