"""Real Git inventories and disk exports, without altering the working index."""
from __future__ import annotations
import importlib.util
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import pytest

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "tools/reproducibility"


def load(name):
    spec = importlib.util.spec_from_file_location(name, TOOLS / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


EXPORT = load("export_release_candidate")
SUPPORT = load("release_support")
REPRODUCE = load("reproduce")


def test_current_formal_profile_covers_every_registered_audit(tmp_path):
    present = {p.name for p in (ROOT/'formal').glob('*Audit.lean')}
    assert set(REPRODUCE.AUDITS) == present
    commands = REPRODUCE.commands('formal', tmp_path, 'existing-lake')
    assert {name for name, _, _ in commands if name != 'build'} == present


@pytest.fixture
def repository(tmp_path):
    root = tmp_path / "repository"
    root.mkdir()
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    (root / "README.md").write_text("public source\n", encoding="utf-8")
    (root / ".gitignore").write_text(".env\n.local/\n", encoding="utf-8")
    SUPPORT.git(root, "add", ".")
    SUPPORT.git(root, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "fixture")
    return root


def test_export_includes_dirty_and_untracked_source_preserves_index(repository, tmp_path):
    (repository / "README.md").write_text("modified source\n", encoding="utf-8")
    (repository / "公开 example.txt").write_text("new public input", encoding="utf-8")
    (repository / ".env").write_text("LOCAL_SECRET=private", encoding="utf-8")
    (repository / ".local").mkdir()
    (repository / ".local/private.txt").write_text("private")
    index = (repository / ".git/index").read_bytes()
    target = tmp_path / "export"
    result = EXPORT.export(target, root=repository)
    assert result["files"] == 3
    assert (target / "README.md").read_text() == "modified source\n"
    assert (target / "公开 example.txt").exists()
    assert not (target / ".env").exists() and not (target / ".local").exists()
    assert not (target / ".git").exists()
    assert (repository / ".git/index").read_bytes() == index
    assert SUPPORT.verify_snapshot(target)["ok"]
    assert REPRODUCE.source_identity(target)["source_tree_sha256"] == result["source_tree_sha256"]
    # A nested export must not mistake its ancestor's Git checkout for its own.
    with pytest.raises(ValueError):
        SUPPORT.inspect(repository / ".local")


@pytest.mark.parametrize("name", [".env", ".ENV", "nested/.ENV.production", "nested/provider.env", "blind-oracle.json", ".local/token.txt", ".LOCAL/token.txt"])
def test_force_tracked_private_paths_fail_before_any_export(repository, tmp_path, monkeypatch, name):
    if name == "blind-oracle.json":
        # The global hidden-answer audit hook must remain in force. Even this
        # negative test uses only path metadata, never creates/opens an oracle.
        original = EXPORT.inspect.__globals__["candidates"]
        monkeypatch.setitem(EXPORT.inspect.__globals__, "candidates", lambda root: original(root) + [name])
    else:
        path = repository / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("not read as a release input")
        SUPPORT.git(repository, "add", "-f", "--", name)
    target = tmp_path / "export"
    with pytest.raises(ValueError, match="preflight failed"):
        EXPORT.export(target, root=repository)
    assert not target.exists()


def test_credential_finding_never_echoes_secret(repository):
    secret = "gh" + "p_" + "A" * 36
    (repository / "config.txt").write_text(secret)
    report = SUPPORT.inspect(repository)
    assert report["errors"] == [{"path": "config.txt", "code": "github_token"}]
    assert secret not in json.dumps(report)


def test_missing_lfs_objects_are_not_accepted_as_data(repository):
    (repository / ".gitattributes").write_text("data.bin filter=lfs diff=lfs merge=lfs -text\n")
    (repository / "data.bin").write_text("version https://git-lfs.github.com/spec/v1\noid sha256:" + "a" * 64 + "\nsize 1\n")
    report = SUPPORT.inspect(repository)
    assert {e["code"] for e in report["errors"]} == {"unmaterialized_lfs_pointer"}


def test_large_unmanaged_object_is_rejected(repository):
    with (repository / "too-large.bin").open("wb") as stream:
        stream.truncate(100 * 1024 * 1024)
    assert "oversize_non_lfs_file" in {e["code"] for e in SUPPORT.inspect(repository)["errors"]}


def test_paper_build_checkpoint_is_not_publishable_source(repository):
    """Producer-owned staging paths stay local; tracked staging still fails."""
    relative = 'knowledge_base/paper_artifacts/cohort/index.building/mechanisms.sqlite3'
    assert SUPPORT.exclusion(relative) == 'generated_or_acquired_path'
    assert SUPPORT.exclusion('src/index.building/code.py') is None
    assert SUPPORT.exclusion('knowledge_base/paper_artifacts/cohort/index/manifest.json') is None
    actual_ignore = (ROOT / '.gitignore').read_text(encoding='utf-8')
    (repository / '.gitignore').write_text(actual_ignore, encoding='utf-8')
    path = repository / relative
    path.parent.mkdir(parents=True)
    path.write_bytes(b'local failed build, retained')
    before = path.read_bytes()
    assert SUPPORT.inspect(repository)['ok']
    assert path.read_bytes() == before
    SUPPORT.git(repository, 'add', '-f', '--', relative)
    report = SUPPORT.inspect(repository)
    assert not report['ok']
    assert {'path': relative, 'code': 'generated_or_acquired_path'} in report['errors']
    assert path.read_bytes() == before


def test_deleted_file_is_not_resurrected_and_existing_export_not_overwritten(repository, tmp_path):
    (repository / "README.md").unlink()
    target = tmp_path / "export"
    EXPORT.export(target, root=repository)
    assert not (target / "README.md").exists()
    with pytest.raises(ValueError, match="must not exist"):
        EXPORT.export(target, root=repository)


@pytest.mark.parametrize("mutation", ["content", "additional", "private", "traversal", "duplicate", "count"])
def test_snapshot_tampering_fails(repository, tmp_path, mutation):
    target = tmp_path / "export"
    EXPORT.export(target, root=repository)
    manifest = target / "release-snapshot.json"
    payload = json.loads(manifest.read_text())
    if mutation == "content":
        (target / "README.md").write_text("changed")
    elif mutation == "additional":
        (target / "unlisted.py").write_text("print(1)")
    elif mutation == "private":
        (target / ".env").write_text("unexpected")
    elif mutation == "traversal":
        payload["files"][0]["path"] = "../outside.txt"
    elif mutation == "duplicate":
        payload["files"].append(payload["files"][0])
    else:
        payload["file_count"] += 1
    manifest.write_text(json.dumps(payload))
    try:
        result = SUPPORT.verify_snapshot(target)
    except ValueError:
        assert mutation in {"traversal", "duplicate"}
    else:
        assert not result["ok"]


@pytest.mark.parametrize("path", ["../x", "/x", "C:/x", "a\\x", "a//x", "./x"])
def test_unsafe_manifest_paths(path):
    assert not SUPPORT.safe_relative(path)


def test_axiom_audit_checks_completeness_and_no_project_axioms():
    good = "'A' depends on axioms: [propext, Classical.choice]\n'B' does not depend on any axioms\n"
    assert REPRODUCE.audit_axioms(good, 2)["declarations"] == 2
    for bad, count in [(good, 3), ("'A' depends on axioms: [sorryAx]", 1), ("'A' depends on axioms: [InventedOracle]", 1)]:
        with pytest.raises(ValueError):
            REPRODUCE.audit_axioms(bad, count)


def test_smoke_command_is_offline_and_failed_process_never_records_success(tmp_path, monkeypatch):
    entries = REPRODUCE.commands("smoke", tmp_path, None)
    assert len(entries) == 3
    assert "prepare_public_trace_pilot.py" in entries[-1][1][1]
    output = tmp_path / "failed-run"
    monkeypatch.setattr(sys, "argv", ["reproduce.py", "smoke", "--output", str(output)])
    monkeypatch.setattr(REPRODUCE, "source_identity", lambda: {"test_double": True})
    monkeypatch.setattr(REPRODUCE, "commands", lambda *args: [("fails", [sys.executable, "-c", "raise SystemExit(7)"], tmp_path)])
    assert REPRODUCE.main() == 1
    result = json.loads((output / "report.json").read_text())
    assert result["status"] == "failed" and result["steps"][0]["exit_code"] == 7
    assert result["final_acceptance"] is False


def test_reproduction_rejects_native_temp_inside_checkout_before_child_launch(tmp_path, monkeypatch):
    output = tmp_path / "blocked-run"
    monkeypatch.setattr(sys, "argv", ["reproduce.py", "api", "--output", str(output)])
    monkeypatch.setattr(REPRODUCE, "source_identity", lambda: {"test_double": True})
    monkeypatch.setattr(REPRODUCE.tempfile, "gettempdir", lambda: str(REPRODUCE.ROOT / ".local/tmp"))
    monkeypatch.setattr(REPRODUCE, "commands", lambda *args: pytest.fail("must not dispatch under invalid isolation"))
    assert REPRODUCE.main() == 1
    report = json.loads((output / "report.json").read_text())
    assert report["status"] == "failed" and report["steps"] == []
    assert "outside the checkout" in report["error"]


def test_public_reference_exception_is_exact_and_hash_checked(repository):
    # A real clean Git fixture tests the ignore rules, not the developer cache.
    (repository / ".gitignore").write_bytes((ROOT / ".gitignore").read_bytes())
    tasks = []
    for relative in sorted(SUPPORT.PUBLIC_REFERENCE_PATHS):
        data = ("public test fixture: " + relative).encode()
        path = repository / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        tasks.append({"verified_reference_path": relative,
                      "verified_reference_sha256": hashlib.sha256(data).hexdigest()})
    dataset = repository / "benchmarks/effectiveness/verifier-search-repair-v1.json"
    dataset.parent.mkdir(parents=True)
    dataset.write_text(json.dumps({"tasks": tasks}))
    extra = repository / (SUPPORT.PUBLIC_REFERENCE_PREFIX + "unreviewed.spthy")
    extra.write_text("must stay local")
    candidates = SUPPORT.candidates(repository)
    assert SUPPORT.PUBLIC_REFERENCE_PATHS <= set(candidates)
    assert extra.relative_to(repository).as_posix() not in candidates
    assert SUPPORT.exclusion(extra.relative_to(repository).as_posix())
    assert SUPPORT.check_public_references(repository) == []
    path = repository / tasks[0]["verified_reference_path"]
    path.write_text("changed frozen source")
    assert SUPPORT.check_public_references(repository)[0]["code"] == "public_reference_hash_mismatch"
    path.unlink()
    assert SUPPORT.check_public_references(repository)[0]["code"] == "public_reference_missing_or_unsafe"


def test_real_public_references_match_frozen_inputs_without_new_model_generation():
    assert len(SUPPORT.PUBLIC_REFERENCE_PATHS) == 9
    assert SUPPORT.check_public_references(ROOT) == []


@pytest.mark.parametrize("name", ["audit_file_ownership", "verify_distribution"])
def test_release_audits_do_not_inherit_parent_checkout(repository, monkeypatch, name):
    module = load(name)
    monkeypatch.setattr(module, "ROOT", repository)
    assert module._in_git_worktree()
    nested = repository / ".local/export"
    nested.mkdir(parents=True)
    monkeypatch.setattr(module, "ROOT", nested)
    assert not module._in_git_worktree()
