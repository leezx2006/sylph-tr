"""Legacy 5 x 15 v3 design planner; execution/scoring require host migration.

The frozen design is retained, but this legacy path is not a current evidence
adapter. --execute and --score fail before experiment or oracle I/O.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import shutil
import sys
from typing import TYPE_CHECKING, Any, Mapping


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.hashing import canonical_sha256  # noqa: E402

if TYPE_CHECKING:
    from sylph_tr.benchmark.codex_cli_provider import CodexCliProvider


ARMS = {
    "A": {"rag_mode": "none", "online": False, "repair": False, "rounds": 1},
    "B": {"rag_mode": "ordinary_public", "online": False, "repair": False, "rounds": 1},
    "C": {"rag_mode": "none", "online": True, "repair": True, "rounds": 3},
    "D": {"rag_mode": "public_three_layer", "online": True, "repair": False, "rounds": 3},
    "E": {"rag_mode": "verifier_conditioned_three_layer", "online": True, "repair": True, "rounds": 3},
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _write_json(path: Path, value: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    temporary.replace(path)


def _read(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"expected JSON object: {path}")
    return value


def _default_cli() -> Path:
    active = shutil.which("codex")
    for candidate in (
        Path(active) if active else None,
        ROOT / "tools" / "environment" / "codex-app-cli.exe",
        Path.home() / ".codex" / "bin" / "codex.exe",
    ):
        if candidate is not None and candidate.is_file():
            return candidate
    return Path("codex.exe")


def _requirement_text(family_id: str) -> str:
    # The signed Requirement AST is the public task statement. Property ASTs,
    # secure choices, mutants, repairs, and attack traces remain host-only.
    path = ROOT / "knowledge_base" / "verified_sketches-v2" / "families" / family_id / "requirement-ast.json"
    ast = _read(path)
    statements = [
        str(row["statement"])
        for row in ast.get("requirements", [])
        if isinstance(row, Mapping) and isinstance(row.get("statement"), str)
    ]
    if statements:
        return " ".join(statements)
    messages = [
        f"Step {row.get('step')}: {row.get('sender')} sends {row.get('term')} to {row.get('receiver')}."
        for row in ast.get("messages", [])
        if isinstance(row, Mapping)
    ]
    goals = [f"Security goal: {goal}." for goal in ast.get("security_goals", [])]
    assumptions = [
        f"Assumption: {item}." for item in ast.get("cryptographic_assumptions", [])
    ]
    text = " ".join([*messages, *goals, *assumptions])
    if not text:
        raise ValueError(f"family has no expert requirement text: {family_id}")
    return text


def _selection_provider(
    *,
    run_id: str,
    requirement: str,
    provider: CodexCliProvider,
    timeout_seconds: int,
):
    def choose(request: Mapping[str, Any]) -> Mapping[str, Any]:
        payload = {
            "natural_language_requirement": requirement,
            "target_unlabeled_semantic_space": request["target_unlabeled_semantic_space"],
            "retrieved_cross_family_knowledge": request["retrieved_knowledge"],
            "online_feedback": request.get("online_feedback"),
            "artifact_id": "Blind_" + re.sub(r"[^A-Za-z0-9_]", "_", run_id)[:70],
            "instruction": "Return semantic_choices only through the supplied schema. Do not emit code, proof claims, or hidden-oracle guesses.",
        }
        return provider.call_json(
            messages=[
                {"role": "system", "content": str(request["system_instruction"])},
                {"role": "user", "content": json.dumps(payload, ensure_ascii=False)},
            ],
            response_schema=request["response_schema"],
            timeout_seconds=timeout_seconds,
        )
    return choose


def _score(output: Path, selected_keys: set[str]) -> int:
    """Fail before all experiment/oracle I/O; legacy acceptance is not current evidence."""
    raise RuntimeError(
        "legacy v3 scoring is unsupported: current host evidence adapter and migration required; "
        "frozen reports are not revalidated and no oracle or output is opened"
    )


def _private_legacy_score_unverified(output: Path, selected_keys: set[str]) -> int:
    """Historical implementation only; never a supported CLI or current strict score.

    Kept for source archaeology. Do not invoke without a separately authorized
    migration of evidence, oracle access and output handling.
    """
    state_path = output / "experiment-state.json"
    state = _read(state_path)
    rows = [row for row in state["runs"] if row["run_key"] in selected_keys]
    incomplete = [row["run_key"] for row in rows if row.get("state") not in {"succeeded", "failed"}]
    if incomplete:
        raise RuntimeError("refusing oracle join before outputs are frozen: " + ", ".join(incomplete[:5]))
    oracle = _read(ROOT / "knowledge_base" / "semantic_sketches-v3" / "blind-oracle.json")
    oracle_by_task = {row["task_id"]: row for row in oracle["tasks"]}
    scored = []
    for row in rows:
        result_path = Path(row["result_path"])
        result = _read(result_path) if result_path.is_file() else {}
        oracle_row = oracle_by_task[row["task_id"]]
        selection = result.get("selection") if isinstance(result.get("selection"), Mapping) else {}
        choices = selection.get("semantic_choices") if isinstance(selection, Mapping) else {}
        selection_rounds = len(result.get("selection_attempts", []))
        terminal_status = str(result.get("status") or row.get("terminal_status") or "")
        scored.append({
            **row,
            "oracle_joined_after_output_freeze": True,
            "semantic_choice_exact_match": choices == oracle_row["secure_choices"],
            "semantic_fidelity_passed": result.get("semantic_fidelity_passed") is True,
            "executability_proved": result.get("executability_proved") is True,
            "security_goal_proved": result.get("security_goal_proved") is True,
            "strict_success": result.get("accepted") is True,
            "selection_rounds": selection_rounds,
            "online_retry_used": selection_rounds > 1,
            "repair_attempted": bool(result.get("counterexample_repair", {}).get("attempted")),
            "proof_timeout": terminal_status == "timeout",
            "infrastructure_failed": row.get("state") == "failed",
            "failure_class": (
                "infrastructure_failure" if row.get("state") == "failed"
                else "proof_timeout" if terminal_status == "timeout"
                else None if result.get("accepted") is True
                else terminal_status or "unknown"
            ),
        })
    by_arm = {}
    for arm in sorted({row["arm"] for row in scored}):
        subset = [row for row in scored if row["arm"] == arm]
        by_arm[arm] = {
            "n": len(subset),
            "strict_successes": sum(row["strict_success"] for row in subset),
            "strict_success_rate": sum(row["strict_success"] for row in subset) / len(subset),
            "semantic_choice_exact_matches": sum(row["semantic_choice_exact_match"] for row in subset),
            "semantic_fidelity_passes": sum(row["semantic_fidelity_passed"] for row in subset),
            "executability_proved": sum(row["executability_proved"] for row in subset),
            "security_goal_proved": sum(row["security_goal_proved"] for row in subset),
            "proof_timeouts": sum(row["proof_timeout"] for row in subset),
            "infrastructure_failures": sum(row["infrastructure_failed"] for row in subset),
            "online_retry_activations": sum(row["online_retry_used"] for row in subset),
            "selection_rounds_total": sum(row["selection_rounds"] for row in subset),
            "repair_activations": sum(row["repair_attempted"] for row in subset),
        }
    report = {
        "schema_version": "sylph-tr.semantic-v3-blind-ablation-report/1.0",
        "scored_at": _utc_now(),
        "oracle_authority": oracle["authority"],
        "selected_run_count": len(scored),
        "all_outputs_frozen_before_oracle_join": True,
        "overall": {
            "strict_successes": sum(row["strict_success"] for row in scored),
            "proof_timeouts": sum(row["proof_timeout"] for row in scored),
            "infrastructure_failures": sum(row["infrastructure_failed"] for row in scored),
            "online_retry_activations": sum(row["online_retry_used"] for row in scored),
            "repair_activations": sum(row["repair_attempted"] for row in scored),
        },
        "by_arm": by_arm,
        "runs": scored,
    }
    report["report_sha256"] = canonical_sha256(report)
    _write_json(output / "blind-ablation-report.json", report)
    print(json.dumps(by_arm, ensure_ascii=False, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arm", action="append", choices=sorted(ARMS))
    parser.add_argument("--task", action="append", help="task id or target family id")
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--score", action="store_true")
    parser.add_argument("--confirm-model-calls", action="store_true")
    parser.add_argument("--model", default="gpt-5.6-sol")
    parser.add_argument("--reasoning-effort", default="low", choices=("low", "medium", "high", "xhigh"))
    parser.add_argument("--codex-cli", type=Path, default=None)
    parser.add_argument("--model-timeout", type=int, default=1800)
    parser.add_argument("--proof-timeout", type=float, default=180.0)
    parser.add_argument("--tamarin", default=str(ROOT / "tools" / "environment" / "tamarin-wsl.cmd"))
    parser.add_argument("--output", type=Path, default=ROOT / "artifacts" / "semantic-v3-blind-ablation")
    args = parser.parse_args()

    # Gate before reading the split/state, creating output or discovering a
    # provider. Existing frozen experiment files must remain untouched.
    if args.score:
        return _score(args.output, set())
    if args.execute:
        raise RuntimeError(
            "legacy v3 execution is unsupported: current host evidence adapter and migration required; "
            "no fallback catalog, model call or experiment write is permitted"
        )

    split = _read(ROOT / "knowledge_base" / "semantic_sketches-v3" / "blind-splits.json")
    arms = args.arm or sorted(ARMS)
    wanted = set(args.task or [])
    tasks = [
        row for row in split["leave_one_family_out_tasks"]
        if not wanted or row["task_id"] in wanted or row["target_family_id"] in wanted
    ]
    if not tasks:
        raise ValueError("no blind tasks matched")
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    plan = []
    for arm in arms:
        for task in tasks:
            run_key = f"{arm}/{task['task_id']}"
            run_id = re.sub(r"[^A-Za-z0-9_-]", "_", f"blind_{arm}_{task['target_family_id']}")
            plan.append({
                "run_key": run_key,
                "run_id": run_id,
                "arm": arm,
                "task_id": task["task_id"],
                "target_family_id": task["target_family_id"],
                "target_pilot_id": task["target_pilot_id"],
                "excluded_family_ids": task["excluded_rag_family_ids"],
                "state": "pending",
                "result_path": str((output / "runs" / run_id / "result.json").resolve()),
            })
    plan_manifest = {
        "schema_version": "sylph-tr.semantic-v3-blind-ablation-plan/1.0",
        "created_at": _utc_now(),
        "model": args.model,
        "reasoning_effort": args.reasoning_effort,
        "run_count": len(plan),
        "arms": {arm: ARMS[arm] for arm in arms},
        "runs": plan,
        "oracle_loaded_during_generation": False,
    }
    plan_manifest["plan_sha256"] = canonical_sha256(plan_manifest)
    plan_path = output / "experiment-plan.json"
    if plan_path.is_file():
        frozen_plan = _read(plan_path)
        comparable_keys = ("model", "reasoning_effort", "run_count", "arms", "runs")
        if any(frozen_plan.get(key) != plan_manifest.get(key) for key in comparable_keys):
            raise RuntimeError(
                "experiment plan is immutable; use a new --output directory for a different design"
            )
        plan_manifest = frozen_plan
        plan = [dict(row) for row in frozen_plan["runs"]]
    else:
        _write_json(plan_path, plan_manifest)
    state_path = output / "experiment-state.json"
    if state_path.is_file():
        state = _read(state_path)
        old = {row["run_key"]: row for row in state.get("runs", [])}
        plan = [{**row, **old.get(row["run_key"], {})} for row in plan]
    state = {**plan_manifest, "updated_at": _utc_now(), "runs": plan}
    _write_json(state_path, state)
    print(json.dumps({"plan": str(plan_path.resolve()), "run_count": len(plan), "status": "planned_not_executed"}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
