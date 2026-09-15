"""Compatibility imports must share class, exception and mutable module identity."""
import importlib
from pathlib import Path
import subprocess
import sys
import os

import pytest
from sylph_tr.source_layout import MODULE_MOVES

PAIRS = [
    ("benchmark.server", "runtime.api.server", "BenchmarkApiRuntime"),
    ("benchmark.workflow_models", "runtime.storage.workflow_models", "CanonicalWorkflowJob"),
    ("generation.semantic_action_plan", "generation.planning.semantic_action_plan", "SemanticActionError"),
    ("generation.property_ast", "compiler.property_ast", "compile_property_ast"),
    ("generation.requirement_outline", "requirements.requirement_outline", "outline_schema"),
]


@pytest.mark.parametrize("old,new,symbol", PAIRS)
def test_old_import_and_new_owner_share_objects_and_patches(old, new, symbol, monkeypatch):
    canonical = importlib.import_module("sylph_tr." + new)
    compatibility = importlib.import_module("sylph_tr." + old)
    assert compatibility is canonical  # no duplicate runtime/class identity
    assert getattr(compatibility, symbol) is getattr(canonical, symbol)
    sentinel = object()
    monkeypatch.setattr(compatibility, symbol, sentinel)
    assert getattr(canonical, symbol) is sentinel


@pytest.mark.parametrize("first", ["compiler.property_ast", "requirements.semantic_action_environment", "generation.planning.semantic_action_plan", "runtime.storage.workflow_models"])
def test_new_owner_imports_in_fresh_process_without_starting_http(first):
    root = Path(__file__).resolve().parents[2]
    script = f"import importlib, sys; importlib.import_module('sylph_tr.{first}'); assert 'sylph_tr.runtime.api.server' not in sys.modules"
    result = subprocess.run([sys.executable, "-B", "-c", script], cwd=root,
        env={**os.environ, "PYTHONPATH": str(root / "src")}, capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr


def test_runtime_identity_follows_real_implementation_not_compatibility_shell():
    from sylph_tr.runtime.api import server
    root = Path(__file__).resolve().parents[2]
    identity = server._server_source_identity(root)
    assert identity["matches_repository"] is True
    assert Path(identity["repository_source_path"]) == Path(server.__file__).resolve()


@pytest.mark.parametrize("old,new", MODULE_MOVES.items())
def test_every_compatibility_import_has_one_implementation_identity(old, new):
    canonical = importlib.import_module(new)
    legacy = importlib.import_module(old)
    assert legacy is canonical
    assert canonical.__name__ == new
    assert Path(canonical.__file__).is_file()


def test_package_lazy_exports_preserve_historical_class_identity():
    from sylph_tr.generation import SemanticActionError, compile_property_ast
    from sylph_tr.generation.planning.semantic_action_types import SemanticActionError as CanonicalError
    from sylph_tr.compiler.property_ast import compile_property_ast as canonical_compile
    assert SemanticActionError is CanonicalError
    assert compile_property_ast is canonical_compile
