"""One-shot, source-only mechanical layout migration. No data/catalog traversal.

The manifest and original bytes are saved before edits. Legacy module imports
alias the canonical module (including monkeypatches); there is one implementation.
Run once, from the repository checkout, with an unused --evidence directory.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import importlib.util
import json
import pprint
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = ROOT / "src/sylph_tr"
MOVES: dict[str, str] = {}


def group(old: str, new: str, names: str) -> None:
    for name in names.split():
        MOVES[f"sylph_tr.{old}.{name}"] = f"sylph_tr.{new}.{name}"


group("benchmark", "runtime.api", "server runtime_checks runtime_requests runtime_readiness security runtime_clarification")
group("benchmark", "runtime.providers", "runtime_provider codex_cli_provider structured_plan_transport call_evidence")
group("benchmark", "runtime.storage", "runtime_recovery runtime_workflow_store workflow_models")
group("benchmark", "runtime.workflow", "runtime_semantic_admission runtime_semantic_execution runtime_workflow_lifecycle runtime_proof_control runtime_retrieval runtime_repair_policy runtime_generation_strategies runtime_prompts semantic_action_pipeline task_runtime")
group("benchmark", "runtime.workflow.stages", "semantic_execution_requirements semantic_execution_actions semantic_execution_evaluation semantic_execution_deterministic semantic_execution_completion semantic_execution_ports semantic_execution_cross_repair semantic_execution_global_repair semantic_execution_local_repair semantic_execution_operator_search")
group("benchmark", "compat", "runtime_direct runtime_sketch runtime_typed_generation legacy_v3 semantic_v3_workflow canonical_pipeline")
group("benchmark", "acceptance", "host_contracts candidate_property_binding workflow_evidence workflow_projection strict_verdict paper_b_security_endpoint phase4_contract repair_assurance signature_common_goal_review signature_knowledge_review signature_operator_fidelity signature_state_review signature_structure_audit")
group("benchmark", "evaluation", "pipeline schema stages semantic generic preparation release doctor capability_smoke paired_generation_entry paper_b_experiment security_benchmark signature_operator_pilot local_repair")
group("generation", "requirements", "requirement_outline requirement_clarification requirement_semantic_plan protocol_document_contract structured_cot semantic_action_environment")
group("generation", "generation.planning", "semantic_action_plan semantic_action_types semantic_action_schema semantic_action_context executable_protocol_operator signature_atomic_contract signature_source_admission generation_constraints")
group("generation", "generation.search", "knowledge_frontier knowledge_search_guidance knowledge_state_memory knowledge_transfer_search retrieval_search rule_state_search search_budget search_metrics signature_fixed_goal_baseline signature_goal_search signature_operator_search test_time_search verifier_search vost vost_store")
group("generation", "generation.repair", "semantic_action_repairs dsl_repair repair_decision repair_policy attack_causality")
group("generation", "compiler", "semantic_action_elaboration semantic_action_scheduling protocol_ir scoped_protocol_ir protocol_dsl property_ast tamarin_ast authentication_evidence variable_origin producer_consumer_graph deterministic_codegen canonical_spthy semantic_core")
group("generation", "verification", "protocol_rule_sealer tamarin_sealer lean_kernel_client")
# Data locations and pinned catalogs are deliberately NOT relocated.
group("generation", "rag.sketches", "certified_protocol_sketch protocol_sketch_library semantic_protocol_sketch")
group("generation", "rag", "semantic_action_rag verifier_conditioned_rag benchmark_rag_isolation")


def path_for(module: str) -> Path:
    return ROOT / "src" / (module.replace(".", "/") + ".py")


def rewrite_imports(source: str, old_module: str, *, package=False) -> str:
    """Rewrite import statements, never variable/string/semantic AST contents."""
    tree = ast.parse(source)
    lines = source.splitlines(keepends=True)
    offsets = [0]
    for line in lines:
        offsets.append(offsets[-1] + len(line))
    edits = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            if node.level:
                parent = old_module if package else old_module.rpartition(".")[0]
                base = importlib.util.resolve_name("." * node.level + (node.module or ""), parent)
            else:
                base = node.module or ""
            new_base = MOVES.get(base, base)
            rows = []
            for name in node.names:
                child = f"{base}.{name.name}"
                if child in MOVES:
                    target = MOVES[child]
                    parent, _, leaf = target.rpartition(".")
                    rows.append(f"from {parent} import {leaf} as {name.asname or name.name}")
                else:
                    rows.append(f"from {new_base} import {name.name}" + (f" as {name.asname}" if name.asname else ""))
            relevant = new_base != base or any(f"{base}.{name.name}" in MOVES for name in node.names)
            # A moved module's relative imports have a different parent now.
            relevant = relevant or (old_module in MOVES and node.level)
            if not relevant:
                continue
            replacement = ("\n" + " " * node.col_offset).join(rows)
        elif isinstance(node, ast.Import):
            rows = []
            relevant = False
            for name in node.names:
                if name.name in MOVES:
                    if not name.asname:
                        # Preserve qualified attribute lookup through the shim.
                        rows.append(f"import {name.name}")
                    else:
                        rows.append(f"import {MOVES[name.name]} as {name.asname}")
                        relevant = True
                else:
                    rows.append(f"import {name.name}" + (f" as {name.asname}" if name.asname else ""))
            if not relevant:
                continue
            replacement = ("\n" + " " * node.col_offset).join(rows)
        else:
            continue
        # AST columns count UTF-8 bytes, not Unicode codepoints.
        start = offsets[node.lineno - 1] + len(lines[node.lineno - 1].encode()[:node.col_offset].decode())
        end = offsets[node.end_lineno - 1] + len(lines[node.end_lineno - 1].encode()[:node.end_col_offset].decode())
        edits.append((start, end, replacement))
    for start, end, replacement in sorted(edits, reverse=True):
        source = source[:start] + replacement + source[end:]
    ast.parse(source)
    return source


def lazy_exports(source: str, module: str) -> str:
    """Keep the historical package API without eager cross-layer imports."""
    exports = {}
    tree = ast.parse(source)
    for node in tree.body:
        if isinstance(node, ast.ImportFrom):
            base = importlib.util.resolve_name("." * node.level + (node.module or ""), module) if node.level else node.module
            for name in node.names:
                exports[name.asname or name.name] = [MOVES.get(base, base), name.name]
    all_names = None
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "__all__" for t in node.targets):
            all_names = ast.literal_eval(node.value)
        elif isinstance(node, ast.FunctionDef) and module == "sylph_tr.generation" and node.name == "__getattr__":
            exports["compose_signed_challenge_vertical_slice"] = [MOVES["sylph_tr.generation.executable_protocol_operator"], "compose_signed_challenge_vertical_slice"]
        elif not isinstance(node, (ast.ImportFrom, ast.Expr)):
            raise ValueError(f"unexpected package initializer statement in {module}: {ast.dump(node)[:120]}")
    return ('"""Compatibility exports. New code imports the owning module directly."""\n'
            'from importlib import import_module as _import_module\n\n'
            f'_EXPORTS = {pprint.pformat(exports, width=100, sort_dicts=False)}\n\n__all__ = {pprint.pformat(all_names or list(exports), width=100)}\n\n'
            'def __getattr__(name):\n'
            '    if name not in _EXPORTS:\n'
            '        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")\n'
            '    module, symbol = _EXPORTS[name]\n'
            '    return getattr(_import_module(module), symbol)\n\n'
            'def __dir__():\n'
            '    return sorted(set(globals()) | set(_EXPORTS))\n')


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    evidence = args.evidence.resolve()
    evidence.relative_to(ROOT / "artifacts")
    if evidence.exists():
        raise SystemExit("Use an unused evidence directory; prior evidence is immutable.")
    for old, new in MOVES.items():
        if not path_for(old).is_file() or path_for(new).exists():
            raise SystemExit(f"source missing or destination occupied: {old} -> {new}")
    # Source-only walk. Never inspect artifacts, catalogs or benchmark data.
    inputs = {path: path.read_bytes() for path in PACKAGE.rglob("*.py")}
    output = {}
    for path, raw in inputs.items():
        relative = path.relative_to(ROOT / "src").with_suffix("")
        module = ".".join(relative.parts)
        package = module.endswith(".__init__")
        if package:
            module = module.removesuffix(".__init__")
        source = raw.decode("utf-8-sig")
        if package and module in {"sylph_tr.benchmark", "sylph_tr.generation"}:
            updated = lazy_exports(source, module)
        else:
            updated = rewrite_imports(source, module, package=package)
        if module in MOVES:
            target = path_for(MOVES[module])
            # Preserve old repository-relative resources when module depth changes.
            old_depth, new_depth = len(path.relative_to(PACKAGE).parts), len(target.relative_to(PACKAGE).parts)
            if "Path(__file__).resolve().parents[3]" in updated:
                updated = updated.replace("Path(__file__).resolve().parents[3]", f"Path(__file__).resolve().parents[{3 + new_depth - old_depth}]")
            output[target] = updated.encode("utf-8")
            output[path] = ('"""Compatibility alias; implementation and state live at ' + MOVES[module] + '."""\n'
                'from importlib import import_module as _import_module\n'
                'import sys as _sys\n\n'
                f'_sys.modules[__name__] = _import_module("{MOVES[module]}")\n').encode()
        elif updated != source:
            output[path] = updated.encode("utf-8")
    output[PACKAGE / "source_layout.py"] = (
        '"""Source identity paths for the explicit compatibility migration. No data IO."""\n'
        'from pathlib import Path\n\n'
        f'MODULE_MOVES = {pprint.pformat(MOVES, width=100, sort_dicts=False)}\n'
        'PACKAGE_ROOT = Path(__file__).resolve().parent\n\n'
        'def source_path(module):\n'
        '    """Resolve a known implementation, never import or execute it."""\n'
        '    canonical = MODULE_MOVES.get(module, module)\n'
        '    if not canonical.startswith("sylph_tr."):\n'
        '        raise ValueError("not a Sylph-TR module")\n'
        '    return PACKAGE_ROOT.joinpath(*canonical.split(".")[1:]).with_suffix(".py")\n\n'
        'def migration_source_files():\n'
        '    """Bind both compatibility entry points and actual implementation bytes."""\n'
        '    names = set(MODULE_MOVES) | set(MODULE_MOVES.values())\n'
        '    files = {PACKAGE_ROOT.joinpath(*name.split(".")[1:]).with_suffix(".py") for name in names}\n'
        '    for path in tuple(files):\n'
        '        parent = path.parent\n'
        '        while parent != PACKAGE_ROOT.parent:\n'
        '            init = parent / "__init__.py"\n'
        '            if init.is_file():\n'
        '                files.add(init)\n'
        '            parent = parent.parent\n'
        '    return tuple(sorted(files | {Path(__file__).resolve()}, key=str))\n'
    ).encode()
    for target in list(output):
        parent = target.parent
        while parent != PACKAGE:
            init = parent / "__init__.py"
            if not init.exists():
                output.setdefault(init, f'"""{parent.relative_to(PACKAGE).as_posix()} package; no eager runtime initialization."""\n'.encode())
            parent = parent.parent
    evidence.mkdir(parents=True)
    manifest = {"head": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
                "status": subprocess.check_output(["git", "status", "--short"], cwd=ROOT, text=True),
                "moves": MOVES, "source_only": True, "applied": args.apply,
                "files": []}
    for path, raw in output.items():
        relative = path.relative_to(ROOT)
        original = inputs.get(path)
        if original is not None:
            snapshot = evidence / "before" / relative
            snapshot.parent.mkdir(parents=True, exist_ok=True)
            snapshot.write_bytes(original)
        manifest["files"].append({"path": relative.as_posix(),
            "before_sha256": hashlib.sha256(original).hexdigest() if original is not None else None,
            "mechanical_sha256": hashlib.sha256(raw).hexdigest()})
    (evidence / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    if args.apply:
        for path, raw in output.items():
            path.resolve().relative_to(PACKAGE.resolve())
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
    print(json.dumps({"moved_implementations": len(MOVES), "rewritten_sources": len(output), "applied": args.apply}))


if __name__ == "__main__":
    main()
