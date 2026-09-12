"""Run reproducible Sylph-TR test layers without cross-layer imports.

Vector modules run in separate subprocesses so native ONNX/FAISS allocations
are returned to the operating system between modules.  Pytest is used because
the repository intentionally contains both unittest classes and pytest-style
test functions.  A failure in any child is propagated; this runner does not
skip or soften assertions.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]

CORE_MODULES = (
    "tests.test_attack_causality",
    "tests.test_attack_rule_mapping",
    "tests.test_local_repair_progress",
    "tests.test_autosm18_full_chain_comparison",
    "tests.test_autosm18_sylph_eval",
    "tests.test_autosm_prompt_evaluation",
    "tests.test_benchmark_pipeline",
    "tests.test_call_evidence",
    "tests.test_canonical_pipeline",
    "tests.test_capability_smoke",
    "tests.test_certified_protocol_sketch_v2",
    "tests.test_checker",
    "tests.test_ci_contract",
    "tests.test_codex_cli_provider",
    "tests.test_crypformbench_reproduction",
    "tests.test_current_rag_evaluation",
    "tests.test_crypto_lexical_analyzer",
    "tests.test_crypto_lexical_retrieval_quality",
    "tests.test_unified_retrieval_ranking",
    "tests.test_rag_governance",
    "tests.test_deterministic_codegen",
    "tests.test_direct_tamarin_generator",
    "tests.test_direct_tamarin_online",
    "tests.test_effectiveness_baseline",
    "tests.test_executable_protocol_operator",
    "tests.test_generation_constraints",
    "tests.test_constraint_gates",
    "tests.test_json_schema_constraints",
    "tests.test_obligation_hypergraph",
    "tests.test_obligation_workflow",
    "tests.test_oauth_dpop_v3",
    "tests.test_online_generation",
    "tests.test_paper_b_analysis",
    "tests.test_paper_b_experiment",
    "tests.test_paper_b_runner_endpoint_prompt",
    "tests.test_paper_b_security_endpoint",
    "tests.test_property_ast",
    "tests.test_protocol_ir",
    "tests.test_protocol_dsl",
    "tests.test_protocol_census",
    "tests.test_protocol_sketch",
    "tests.test_protocol_sketch_library",
    "tests.test_real_effectiveness_report",
    "tests.test_repair_ablation_60",
    "tests.test_repair_assurance",
    "tests.test_repair_patch",
    "tests.test_requirement_semantic_plan",
    "tests.test_resumable_proofs",
    "tests.test_semantic_action_pipeline",
    "tests.test_semantic_action_plan",
    "tests.test_semantic_action_cli",
    "tests.test_semantic_action_novel_blind",
    "tests.test_semantic_action_rag",
    "tests.test_semantic_action_server_adapter",
    "tests.test_semantic_protocol_sketch_v3",
    "tests.test_semantic_v3_blind_ablation",
    "tests.test_semantic_v3_server_adapter",
    "tests.test_semantic_v3_workflow",
    "tests.test_security_benchmark",
    "tests.test_security_pipeline",
    "tests.test_scoped_sketch_pipeline",
    "tests.test_structured_cot",
    "tests.test_training_pipeline",
    "tests.test_typed_dsl_evaluation",
    "tests.test_test_groups",
    "tests.test_verifier_constraints",
    "tests.test_verifier_conditioned_rag",
    "tests.test_verified_sketches_v2",
    "tests.test_verified_sketches_v3",
    "tests.test_vost",
    "tests.test_workflow_projection",
)

VECTOR_MODULES = (
    "tests.test_distribution",
    "tests.test_model_catalog",
    "tests.test_model_level_rag",
    "tests.test_obligation_rag",
    "tests.test_paper_aligned_rag",
    "tests.test_property_templates",
    "tests.test_rag_ablation",
    "tests.test_neural_vector_store",
    "tests.test_neural_vector_windows_path",
    "tests.test_vector_build_contract",
    "tests.test_hybrid_rag",
    "tests.test_graphrag",
    "tests.test_phase3_graphrag",
)

SEARCH_MODULES = (
    "tests.test_search_budget",
    "tests.test_knowledge_search_budget",
    "tests.test_search_budget_propagation",
    "tests.test_workflow_search_budget",
    "tests.test_test_time_search",
    "tests.test_repair_decision",
    "tests.test_variable_origin",
    "tests.test_phase4_ablation_runner",
    "tests.test_phase4_verifier_search",
)

API_MODULES = ("tests.test_benchmark_server",)

REAL_TAMARIN_MODULES = ("tests.test_real_tamarin",)

GROUPS = {
    "core": CORE_MODULES,
    "vector": VECTOR_MODULES,
    "search": SEARCH_MODULES,
    "api": API_MODULES,
    "real-tamarin": REAL_TAMARIN_MODULES,
}


def _test_modules_on_disk() -> set[str]:
    return {
        f"tests.{path.stem}"
        for path in (ROOT / "tests").glob("test_*.py")
    }


def check_manifest() -> None:
    assigned = [module for modules in GROUPS.values() for module in modules]
    duplicates = sorted({module for module in assigned if assigned.count(module) > 1})
    missing = sorted(_test_modules_on_disk() - set(assigned))
    stale = sorted(set(assigned) - _test_modules_on_disk())
    if duplicates or missing or stale:
        raise SystemExit(
            "invalid test-group manifest: "
            f"duplicates={duplicates}, unassigned={missing}, missing_files={stale}"
        )


def run_group(name: str) -> int:
    check_manifest()
    modules = GROUPS[name]
    paths = [module.replace(".", "/") + ".py" for module in modules]
    existing_pythonpath = os.environ.get("PYTHONPATH", "")
    environment = {
        **os.environ,
        "PYTHONPATH": str(ROOT / "src")
        + (os.pathsep + existing_pythonpath if existing_pythonpath else ""),
    }
    if name == "vector":
        local_model_cache = ROOT / "knowledge_base" / "vector_store" / "model_cache"
        if (
            not environment.get("SYLPH_TR_VECTOR_MODEL_CACHE")
            and local_model_cache.is_dir()
        ):
            environment["SYLPH_TR_VECTOR_MODEL_CACHE"] = str(local_model_cache)
        for path in paths:
            completed = subprocess.run(
                [sys.executable, "-m", "pytest", "-q", path],
                cwd=ROOT,
                env=environment,
                check=False,
            )
            if completed.returncode:
                return completed.returncode
        return 0
    return subprocess.run(
        [sys.executable, "-m", "pytest", "-q", *paths],
        cwd=ROOT,
        env=environment,
        check=False,
    ).returncode


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("group", choices=(*GROUPS, "check"))
    args = parser.parse_args()
    if args.group == "check":
        check_manifest()
        print("test group manifest covers every tests/test_*.py module exactly once")
        return 0
    return run_group(args.group)


if __name__ == "__main__":
    raise SystemExit(main())
