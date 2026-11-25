"""A stale source, output or runtime must prevent production startup."""
import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("console_build", ROOT / "tools/environment/console_build.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


@pytest.fixture
def receipt(tmp_path):
    web = tmp_path / "apps/benchmark-web"
    for name, value in (("app/page.tsx", "page"), ("package.json", "{}"),
                        ("dist/server/index.js", "server"), ("dist/client/main.js", "client")):
        path = web / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value)
    adapter = tmp_path / "tools/environment/start_node_console.mjs"
    adapter.parent.mkdir(parents=True)
    adapter.write_text("compatibility adapter")
    node = tmp_path / "node.exe"
    node.write_bytes(b"fixture, never executed")
    (tmp_path / ".local").mkdir()
    row = {"schema_version": "sylph-tr.console-build/1", "target": "node",
        "sources": module.source_files(web), "assets": module.assets(web), "node_sha256": module.digest(node)}
    (tmp_path / module.RECEIPT).write_text(json.dumps(row))
    return tmp_path, web, node


def test_build_receipt_checks_all_assets_without_granting_acceptance(receipt):
    root, _, node = receipt
    assert module.verify(root, node) == {"status": "build_integrity_checked", "target": "node",
        "accepted": False, "source_files": 3, "asset_files": 2}


@pytest.mark.parametrize("path,code", [
    ("app/page.tsx", "source_changed"), ("app/new.tsx", "source_changed"),
    ("dist/client/main.js", "assets_changed"), ("dist/client/new.js", "assets_changed"),
    ("package.json", "source_changed"),
    ("../../tools/environment/start_node_console.mjs", "source_changed"),
])
def test_stale_or_added_source_and_assets_are_rejected(receipt, path, code):
    root, web, node = receipt
    (web / path).write_text("changed")
    with pytest.raises(ValueError, match=code):
        module.verify(root, node)


def test_node_change_and_missing_build_are_rejected(receipt):
    root, web, node = receipt
    node.write_bytes(b"different runtime")
    with pytest.raises(ValueError, match="node_changed"):
        module.verify(root, node)
    (web / "dist/server/index.js").unlink()
    with pytest.raises(ValueError, match="production_build_missing"):
        module.verify(root, node)
