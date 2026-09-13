"""Recheck retained RAG tests with pre-layout retrieval implementation bytes.

Only the three retrieval modules are substituted; current service/contract
infrastructure and assertions remain identical. This is a focused differential
diagnostic, NOT a complete old checkout or proof of semantic equivalence.
"""
import argparse
import importlib.util
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot", type=Path, required=True)
    parser.add_argument("--junitxml", required=True)
    args = parser.parse_args()
    sys.path[:0] = [str(ROOT), str(ROOT / "src"), str(ROOT / "tests")]
    from tools.maintenance.check_repository_layout import no_hidden_oracle
    sys.addaudithook(no_hidden_oracle)
    from sylph_tr.runtime.api import server
    def load(relative, name):
        spec = importlib.util.spec_from_file_location(name, args.snapshot / relative)
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
        return module
    rag = load("src/sylph_tr/generation/semantic_action_rag.py", "sylph_tr.generation._layout_prior_rag")
    search = load("src/sylph_tr/generation/retrieval_search.py", "sylph_tr.generation._layout_prior_search")
    retrieval = load("src/sylph_tr/benchmark/runtime_retrieval.py", "sylph_tr.benchmark._layout_prior_retrieval")
    search.build_ranked_semantic_action_retrieval = rag.build_ranked_semantic_action_retrieval
    search.atomic_prompt_guidance = rag.atomic_prompt_guidance
    server.prepare_retrieval_search_context = search.prepare_retrieval_search_context
    server.validate_retrieval_search_context = search.validate_retrieval_search_context
    server._runtime_retrieval = retrieval
    import pytest
    return pytest.main(["tests/integration/test_canonical_server_boundary.py", "-q", "--tb=short",
        "-k", "service_rag_wrapper_revalidates_each_generation_phase or explicit_public_catalog_configuration_supports_real_safe_retrieval",
        "--junitxml=" + args.junitxml])


if __name__ == "__main__":
    raise SystemExit(main())
