"""Build Paper-B V6 manifests with proof-level primary endpoints."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sylph_tr.benchmark.paper_b_experiment import canonical_sha256, write_json  # noqa: E402
from sylph_tr.benchmark.paper_b_security_endpoint import paper_b_property_bundle  # noqa: E402


PAIRS = (
    (
        ROOT / "benchmarks" / "paper-b" / "full-experiment-v5-codex-sol.json",
        ROOT / "benchmarks" / "paper-b" / "full-experiment-v6-security-proof.json",
    ),
    (
        ROOT / "benchmarks" / "paper-b" / "small-validation-v5-codex-sol.json",
        ROOT / "benchmarks" / "paper-b" / "small-validation-v6-security-proof.json",
    ),
)


def upgrade(source: Path, output: Path) -> dict:
    experiment = json.loads(source.read_text(encoding="utf-8"))
    invalid = [
        {
            "task_id": task.get("task_id"),
            "violations": paper_b_property_bundle(task)["violations"],
        }
        for task in experiment["tasks"]
        if not paper_b_property_bundle(task)["passed"]
    ]
    if invalid:
        raise RuntimeError(f"tasks cannot support the V6 proof endpoint: {invalid}")
    experiment.update(
        {
            "schema_version": "sylph-tr.paper-b-full-experiment/2.0",
            "status": "exploratory_security_endpoint_upgrade",
            "runner_protocol_revision": "paper-b-v6-security-proof-endpoint",
            "primary_endpoint": "executability_proved and security_goal_proved",
            "primary_endpoint_name": "primary_endpoint_passed",
            "security_endpoint": {
                "schema_version": "sylph-tr.paper-b-security-endpoint/1.0",
                "property_owner": "backend",
                "reserved_lemma_prefix": "SylphTRB_",
                "executability": "one exists-trace lemma covering every frozen required event",
                "authentication": "non-injective session correspondence from Commit/2 to a strictly earlier Running/2",
                "secrecy": "Secret/1 implies absence of attacker knowledge, with explicit Reveal/1 exception when declared",
                "forward_secrecy": "post-secret Reveal/1 does not excuse attacker knowledge; only a prior reveal is an exception",
                "vacuity_gate": "at least one verified executability lemma is mandatory",
                "verdicts": ["verified", "falsified", "timeout", "tool_error", "unknown"],
                "failure_policy": "every non-verified or missing mandatory proof fails the primary endpoint",
            },
            "secondary_endpoints": [
                "bounded_strict_completion",
                "schema_valid",
                "static_good",
                "contract_covered",
                "tamarin_accepted",
                "executability_proved",
                "security_goal_proved",
                "attack_trace_extracted",
                "model_calls",
                "total_tokens",
                "tamarin_calls",
                "wall_seconds",
            ],
            "unsupported_endpoints": {},
            "claim_boundary": (
                "The primary endpoint proves backend-owned event-level executability and "
                "security lemmas derived from the frozen task interface. It does not prove "
                "that the event interface is a complete oracle for the natural-language protocol."
            ),
        }
    )
    experiment["runner_protocol_changes"] = [
        *experiment.get("runner_protocol_changes", []),
        "backend-owned PropertyAST and reserved SylphTRB lemma namespace",
        "per-lemma real-Tamarin proof with structured attack evidence",
        "primary endpoint upgraded from structural completion to executability and security proof",
    ]
    experiment["analysis_policy"] = {
        **experiment["analysis_policy"],
        "primary_binary_field": "primary_endpoint_passed",
        "proof_unknowns": "timeout, tool_error, unknown, or missing proof fail closed and remain in the denominator",
        "structural_endpoint_role": "bounded_strict_completion is diagnostic only",
    }
    experiment.pop("experiment_sha256", None)
    experiment.pop("generated_at", None)
    experiment["experiment_sha256"] = canonical_sha256(experiment)
    experiment["generated_at"] = datetime.now(timezone.utc).isoformat()
    write_json(output, experiment)
    return {
        "source": str(source),
        "output": str(output),
        "tasks": experiment["task_count"],
        "workflows": experiment["workflow_count"],
        "experiment_sha256": experiment["experiment_sha256"],
    }


def main() -> int:
    rows = [upgrade(source, output) for source, output in PAIRS]
    print(json.dumps(rows, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
