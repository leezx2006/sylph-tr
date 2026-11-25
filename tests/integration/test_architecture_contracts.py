"""Executable architecture boundaries; compatibility imports keep object identity."""
import ast
import importlib
from pathlib import Path
import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize('layer', ['domain', 'compiler', 'requirements', 'acceptance'])
def test_layers_do_not_import_generation_or_runtime_backwards(layer):
    forbidden = {'runtime'} if layer == 'acceptance' else {'generation', 'runtime', 'evaluation'}
    for path in (ROOT / 'src/sylph_tr' / layer).rglob('*.py'):
        for node in ast.walk(ast.parse(path.read_text(encoding='utf-8'))):
            modules = ([node.module] if isinstance(node, ast.ImportFrom) else
                       [a.name for a in node.names] if isinstance(node, ast.Import) else [])
            assert not any(name and name.startswith('sylph_tr.') and name.split('.')[1] in forbidden
                           for name in modules), (path, getattr(node, 'lineno', None))


@pytest.mark.parametrize('relative', [
    'compiler/semantic_action_compilation.py', 'domain/candidate_evidence.py',
    'execution/resident_worker.py', 'verification/candidate_projection.py',
    'acceptance/semantic_fidelity.py', 'generation/planning/compiled_candidate.py',
    'generation/repair/evidence_impact.py'])
def test_new_architecture_sources_invalidate_runtime_identity(monkeypatch, relative):
    from sylph_tr.runtime.api import server
    path = ROOT / 'src/sylph_tr' / relative
    before = server._generation_runtime_code_sha256()
    original = server._sha256_file
    monkeypatch.setattr(server, '_sha256_file', lambda p: 'f' * 64 if Path(p).resolve() == path else original(p))
    assert server._generation_runtime_code_sha256() != before


def test_semantic_domain_is_independent_of_generation():
    canonical = importlib.import_module('sylph_tr.domain.semantic_types')
    for name in ('sylph_tr.generation.semantic_action_types',
                 'sylph_tr.generation.planning.semantic_action_types'):
        legacy = importlib.import_module(name)
        assert legacy is canonical
        assert legacy.SemanticActionError is canonical.SemanticActionError
    for layer in ('compiler', 'requirements'):
        for path in (ROOT / 'src/sylph_tr' / layer).glob('*.py'):
            imports = [n.module for n in ast.walk(ast.parse(path.read_text(encoding='utf-8')))
                       if isinstance(n, ast.ImportFrom)]
            assert 'sylph_tr.generation.planning.semantic_action_types' not in imports, path


def test_execution_budget_has_one_shared_context_outside_evaluation():
    canonical = importlib.import_module('sylph_tr.execution.budget')
    legacy = importlib.import_module('sylph_tr.evaluation.execution_budget')
    assert legacy is canonical
    assert legacy._ACTIVE is canonical._ACTIVE
    for layer in ('runtime', 'training', 'verification', 'generation'):
        for path in (ROOT / 'src/sylph_tr' / layer).rglob('*.py'):
            imports = [n.module for n in ast.walk(ast.parse(path.read_text(encoding='utf-8')))
                       if isinstance(n, ast.ImportFrom)]
            assert 'sylph_tr.evaluation.execution_budget' not in imports, path


def test_strict_fidelity_no_longer_imports_workflow():
    from sylph_tr.acceptance import strict_verdict
    tree = ast.parse(Path(strict_verdict.__file__).read_text(encoding='utf-8'))
    assert not any(isinstance(n, ast.ImportFrom) and n.module ==
                   'sylph_tr.runtime.workflow.semantic_action_pipeline' for n in ast.walk(tree))
    fidelity = importlib.import_module('sylph_tr.acceptance.semantic_fidelity')
    workflow = importlib.import_module('sylph_tr.runtime.workflow.semantic_action_pipeline')
    assert workflow.validate_semantic_action_fidelity_evidence is fidelity.validate_semantic_action_fidelity_evidence
