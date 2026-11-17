"""Run reproducible Sylph-TR test layers without cross-layer imports.

Vector modules run in separate subprocesses so native ONNX/FAISS allocations
are returned to the operating system between modules.  A failure in any child
is propagated; this runner does not skip or soften assertions.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]

CORE_MODULES = (
    "tests.test_architecture_boundaries",
    "tests.test_autosm_prompt_evaluation",
    "tests.test_benchmark_pipeline",
    "tests.test_call_evidence",
    "tests.test_capability_smoke",
    "tests.test_checker",
    "tests.test_ci_contract",
    "tests.test_crypformbench_reproduction",
    "tests.test_current_rag_evaluation",
    "tests.test_rag_governance",
    "tests.test_natural_drift_audit",
    "tests.test_native_tamarin_adequacy_pilot",
    "tests.test_native_fragment_v1",
    "tests.test_paper_a_native_tamarin_runner",
    "tests.test_paper_a_main_experiment_package",
    "tests.test_refinement_artifact",
    "tests.test_semantic_adequacy",
    "tests.test_semantic_firewall",
    "tests.test_verified_tamarin_bridge",
    "tests.test_deterministic_codegen",
    "tests.test_effectiveness_baseline",
    "tests.test_generation_constraints",
    "tests.test_constraint_gates",
    "tests.test_json_schema_constraints",
    "tests.test_obligation_hypergraph",
    "tests.test_obligation_workflow",
    "tests.test_online_generation",
    "tests.test_property_ast",
    "tests.test_protocol_ir",
    "tests.test_protocol_dsl",
    "tests.test_real_effectiveness_report",
    "tests.test_workflow_contracts",
    "tests.test_typed_dsl_evaluation",
    "tests.test_test_groups",
    "tests.test_verifier_constraints",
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
    "tests.test_neural_vector_store",
    "tests.test_vector_build_contract",
    "tests.test_hybrid_rag",
    "tests.test_graphrag",
    "tests.test_phase3_graphrag",
)

SEARCH_MODULES = (
    "tests.test_test_time_search",
    "tests.test_repair_decision",
    "tests.test_variable_origin",
    "tests.test_phase4_ablation_runner",
    "tests.test_phase4_verifier_search",
)

API_MODULES = ("tests.test_benchmark_server",)

REAL_TAMARIN_MODULES = (
    "tests.test_real_tamarin",
    "tests.test_real_verified_tamarin_bridge",
)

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
    if name == "vector":
        for module in modules:
            completed = subprocess.run(
                [sys.executable, "-m", "unittest", "-v", module],
                cwd=ROOT,
                check=False,
            )
            if completed.returncode:
                return completed.returncode
        return 0
    return subprocess.run(
        [sys.executable, "-m", "unittest", "-v", *modules],
        cwd=ROOT,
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
