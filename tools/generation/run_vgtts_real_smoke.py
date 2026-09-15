"""Run a deterministic typed-patch search against a real Tamarin binary."""

from __future__ import annotations

import argparse
from dataclasses import asdict
import json
from pathlib import Path
import tempfile

from sylph_tr.benchmark.generic import run_generic_check
from sylph_tr.benchmark.preparation import CandidateSource
from sylph_tr.generation import SearchBudget, VerifierGuidedTestTimeSearch, VostSearchStore


BAD_SOURCE = """theory RealVgttsSmoke
begin

rule Init:
  [ Fr(~n) ]
  --[ Other(~n) ]->
  [ Out(~n) ]

lemma executable:
  exists-trace
  "Ex n #i. Good(n) @ #i"

end
"""

PROTOCOL_IR = {
    "schema_version": "1.0",
    "theory_name": "RealVgttsSmoke",
    "action_facts": [
        {"name": "Good", "arity": 1, "parameters": ["nonce"]},
        {"name": "Other", "arity": 1, "parameters": ["nonce"]},
    ],
    "state_facts": [],
    "messages": [{"step": 1, "action": "Good"}],
    "goal_lemma_map": [{"goal": "an honest trace exists", "lemma": "executable"}],
}
TAMARIN_PLAN = {
    "schema_version": "1.0",
    "theory_name": "RealVgttsSmoke",
    "rules": [{"name": "Init", "emits_actions": ["Good"]}],
    "lemmas": [{"name": "executable", "kind": "exists-trace"}],
}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tamarin", required=True)
    parser.add_argument("--store", type=Path)
    args = parser.parse_args()
    store_path = args.store or Path(tempfile.mkdtemp(prefix="vgtts-smoke-")) / "search.sqlite3"
    store = VostSearchStore(store_path)

    def proposer(request):
        variable = "~n"
        return {
            "typed_patch": {
                "schema_version": "2.0",
                "target_obligation": request["target_obligation"],
                "base_source_sha256": request["parent_source_sha256"],
                "changes": [
                    {
                        "operation": "replace_rule",
                        "target_name": "Init",
                        "unit_ast": {
                            "kind": "rule",
                            "name": "Init",
                            "let_bindings": [],
                            "premises": [{"name": "Fr", "arguments": [variable], "persistent": False}],
                            "actions": [{"name": "Good", "arguments": [variable]}],
                            "conclusions": [{"name": "Out", "arguments": [variable], "persistent": False}],
                        },
                    }
                ],
                "expected_effects": ["make the frozen executable witness reachable"],
            }
        }

    def verifier(source: str, *, timeout_seconds: int):
        with tempfile.TemporaryDirectory(prefix="vgtts-tamarin-") as temp_name:
            root = Path(temp_name)
            entry = root / "candidate.spthy"
            entry.write_text(source, encoding="utf-8")
            report = run_generic_check(
                candidate=CandidateSource(entry_path=entry, project_root=root),
                display_name="candidate.spthy",
                tamarin=args.tamarin,
                timeout_seconds=timeout_seconds,
                extra_args=(),
            )
        return {
            "return_code": report.return_code,
            "message": report.message,
            "summary": report.summary_payload,
            "results": report.results,
            "stdout": report.stdout,
            "stderr": report.stderr,
        }

    budget = SearchBudget(
        beam_width=2,
        candidates_per_node=2,
        max_depth=2,
        max_model_calls=2,
        max_tamarin_calls=3,
        max_wall_seconds=120,
        per_tamarin_timeout=30,
    )
    search = VerifierGuidedTestTimeSearch(
        proposer=proposer,
        verifier=verifier,
        static_checker=lambda _source: {"passed": True, "violations": []},
        semantic_checker=lambda _source: {
            "passed": True,
            "violations": [],
            "constraint_count": 1,
        },
        store=store,
        verifier_fingerprint="real-tamarin-smoke-v1",
        legacy_typed_patch_proposer=True,
        budget=budget,
    )
    result = search.run(
        workflow_id="0123456789abcdef01234567",
        protocol_ir=PROTOCOL_IR,
        tamarin_plan=TAMARIN_PLAN,
        initial_source=BAD_SOURCE,
        required_obligations=["lemma:executable"],
        frozen_lemmas=["executable"],
    )
    summary = {
        "verified_success": result["verified_success"],
        "terminal_reason": result["terminal_reason"],
        "open_obligations": result["open_obligations"],
        "closed_obligations": result["closed_obligations"],
        "consumed_budget": result["consumed_budget"],
        "budget": asdict(budget),
        "store": str(store_path.resolve()),
        "best_source_sha256": result["best_candidate"]["source_sha256"],
        "root_return_code": result["search_dag"]["verifier_calls"][0]["report"].get("return_code"),
        "best_return_code": result["best_candidate"]["verification_report"].get("return_code"),
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0 if result["verified_success"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
