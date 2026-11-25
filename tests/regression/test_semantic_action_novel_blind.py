from __future__ import annotations

import importlib.util
import hashlib
import json
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools" / "evaluation" / "run_semantic_action_novel_blind.py"
SPEC = importlib.util.spec_from_file_location("run_semantic_action_novel_blind", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
runner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(runner)








def test_public_split_fails_closed_on_hidden_key(tmp_path: Path) -> None:
    path = tmp_path / "public.json"
    path.write_text(
        json.dumps({
            "schema_version": runner.PUBLIC_SCHEMA,
            "tasks": [
                {"task_id": "a", "protocol_family": "a", "protocol_id": "A", "natural_language": "a", "hidden_contract": {}},
                {"task_id": "b", "protocol_family": "b", "protocol_id": "B", "natural_language": "b"},
            ],
        }),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="hidden/oracle"):
        runner.load_public_experiment(path)
