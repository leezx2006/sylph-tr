"""Build Paper-B V7 manifests for the non-leaking security endpoint v2.

V7 is a new experiment design.  It never rewrites or re-labels V6 records.
The primary endpoint additionally requires independently produced,
candidate-bound semantic-fidelity evidence.
"""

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
from sylph_tr.benchmark.paper_b_security_endpoint import (  # noqa: E402
    SECURITY_INTERFACE_VERSION,
    paper_b_property_bundle,
    paper_b_required_actions_v2,
)


PAIRS = (
    (
        ROOT / "benchmarks" / "paper-b" / "full-experiment-v6-security-proof.json",
        ROOT / "benchmarks" / "paper-b" / "full-experiment-v7-security-endpoint.json",
    ),
    (
        ROOT / "benchmarks" / "paper-b" / "small-validation-v6-security-proof.json",
        ROOT / "benchmarks" / "paper-b" / "small-validation-v7-security-endpoint.json",
    ),
)


def upgrade(source: Path, output: Path) -> dict:
    experiment = json.loads(source.read_text(encoding="utf-8"))
    for task in experiment["tasks"]:
        task["security_interface_version"] = SECURITY_INTERFACE_VERSION
        task["required_actions"] = paper_b_required_actions_v2(task)
        bundle = paper_b_property_bundle(task)
        if not bundle["passed"]:
            raise RuntimeError(
                f"invalid V7 security contract for {task['task_id']}: {bundle['violations']}"
            )
        task["public_security_interface"] = bundle["public_contract"]
        task["security_contract_sha256"] = bundle["security_contract_sha256"]

    experiment.update(
        {
            "schema_version": "sylph-tr.paper-b-full-experiment/3.0",
            "status": "designed_not_executed_security_endpoint_v2",
            "runner_protocol_revision": "paper-b-v7-security-endpoint-v2",
            "primary_endpoint": (
                "executability_proved and security_goal_proved and "
                "semantic_fidelity_passed"
            ),
            "primary_endpoint_name": "security_and_semantic_fidelity_passed",
            "security_endpoint": {
                "schema_version": "sylph-tr.paper-b-security-endpoint/2.0",
                "event_interface": (
                    "role, peer, session, transcript, and session-key bound"
                ),
                "authentication": "injective full agreement, unique by session id",
                "secrecy": "session-key secrecy with actor-specific compromise",
                "forward_secrecy": (
                    "only long-term-key reveal strictly before Secret is an exception"
                ),
                "non_vacuity": "one trace must contain every non-compromise milestone",
                "semantic_fidelity": (
                    "independent candidate-bound evidence over every required check"
                ),
                "failure_policy": (
                    "missing, stale, malformed, or failed semantic evidence fails closed"
                ),
            },
            "prompt_visibility": {
                "visible": "public event interface and natural-language security goals",
                "hidden": "Property AST, rendered Tamarin lemmas, and fidelity judgment",
            },
            "secondary_endpoints": list(
                dict.fromkeys(
                    [
                        *experiment.get("secondary_endpoints", []),
                        "proof_endpoint_passed",
                        "semantic_fidelity_passed",
                    ]
                )
            ),
            "claim_boundary": (
                "V7 measures proof success only together with independently bound semantic "
                "fidelity. Event placement alone cannot pass the primary endpoint."
            ),
        }
    )
    experiment["runner_protocol_changes"] = [
        *experiment.get("runner_protocol_changes", []),
        "replace weak two-argument authentication events with five-argument session binding",
        "hide Property AST and rendered proof recipe from the provider",
        "require exact candidate- and contract-bound semantic-fidelity evidence",
        "make authentication injective and session-unique",
    ]
    experiment["analysis_policy"] = {
        **experiment.get("analysis_policy", {}),
        "primary_binary_field": "primary_endpoint_passed",
        "semantic_fidelity_missing": "fail closed and remain in denominator",
        "v6_records": "historical only; never relabeled as V7 outcomes",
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
    print(json.dumps(rows, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
