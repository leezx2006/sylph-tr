"""Explicit diagnostics only: adapter probe or fixture-driven real Tamarin.

Never a formal generation experiment. Does not create a fidelity reviewer.
Writes only a NEW output directory; never runs a legacy experiment runner.
"""
from __future__ import annotations

import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))


def forbid_oracle(event, args):
    if event == "open" and args and isinstance(args[0], (str, bytes)):
        name = args[0].decode() if isinstance(args[0], bytes) else args[0]
        if name.replace("\\", "/").rsplit("/", 1)[-1].lower() == "blind-oracle.json":
            raise PermissionError("paired diagnostics forbid historical oracle access")


sys.addaudithook(forbid_oracle)


def save(path, body):
    path.write_text(json.dumps(body, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--probe-model", action="store_true")
    parser.add_argument("--real-tamarin", action="store_true")
    parser.add_argument("--timeout", type=int, default=60)
    args = parser.parse_args()
    if not args.probe_model and not args.real_tamarin:
        parser.error("select an explicit diagnostic; this tool cannot start formal experiments")
    if not 10 <= args.timeout <= 180:
        parser.error("diagnostic timeout must be 10..180 seconds")
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    from sylph_tr.benchmark.codex_cli_provider import CodexCliProvider
    from sylph_tr.benchmark.paired_generation_entry import formal_readiness
    from sylph_tr.hashing import canonical_sha256
    tracked = [ROOT / "src/sylph_tr/benchmark" / name for name in
               ("paired_generation_entry.py", "codex_cli_provider.py", "semantic_action_pipeline.py", "strict_verdict.py", "host_contracts.py")]
    tracked += [Path(__file__)]
    hashes = {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in tracked}
    report = {"scope": "infrastructure_diagnostics_not_generation_benchmark", "formal_units_started": 0,
              "reviewer_created": False, "source_manifest_scope": "entry_and_direct_evaluator_modules_not_full_transitive_closure",
              "source_sha256": hashes, "probe_model_calls": 0}
    save(output / "report.json", report)
    if args.probe_model:
        cli = shutil.which("codex")
        if not cli:
            raise RuntimeError("existing Codex CLI unavailable; no provider fallback")
        provider = CodexCliProvider(Path(cli), output / "provider", isolated_generation=True)
        provider._model_call_context.model_call_budget = 1
        provider._model_call_context.workflow_id = "adapter-probe"
        report["formal_readiness_before_probe"] = formal_readiness(provider)
        report["cli_version"] = subprocess.run([cli, "--version"], capture_output=True, text=True, check=True).stdout.strip()
        try:
            report["probe_response"] = provider.call_once(
                messages=[{"role": "user", "content": "Connectivity diagnostic only, not a protocol task. Return the JSON object {\"ok\": true}. Do not use tools."}],
                response_schema={"type": "object", "additionalProperties": False, "required": ["ok"], "properties": {"ok": {"type": "boolean"}}},
                timeout_seconds=args.timeout)
            report["probe_status"] = "response_received"
        except Exception as exc:
            report["probe_status"] = "failed"
            report["probe_error"] = f"{type(exc).__name__}: {exc}"
        report["probe_ledger"] = provider._model_ledger_snapshot("adapter-probe")
        report["probe_model_calls"] = report["probe_ledger"]["model_calls"]
        report["formal_readiness_after_probe"] = formal_readiness(provider)
        save(output / "report.json", report)
    if args.real_tamarin:
        # Imported only for explicitly labelled fixed-response integration.
        # These test fixtures never enter the connectivity probe payload.
        sys.path.insert(1, str(ROOT / "tests"))
        from unit.test_semantic_action_plan import base_environment, base_plan
        from unit.test_paired_generation_entry import public_task
        from sylph_tr.benchmark.paired_generation_entry import build_pair_packets, generate_plan_once, evaluate_plan
        from sylph_tr.benchmark.host_contracts import HostContractStore
        from sylph_tr.benchmark.semantic_action_pipeline import SemanticActionPipelineConfig
        from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
        from sylph_tr.verification.environment import collect_proof_toolchain_fingerprint
        env, plan, public = base_environment(), base_plan(), public_task()
        properties = deepcopy(compile_semantic_action_plan(plan, env)["compiled_protocol"]["property_ast"])
        registry = {"schema_version": "sylph-tr.host-task-registry/1.0", "tasks": {"fixture": {
            "natural_language": public["natural_language"], "requirement_environment": env,
            "property_ast": properties, "threat_model": {"network": "Dolev-Yao", "signing_keys": "uncompromised"},
            "review_scope": ["Test fixture chain only; no independent expert review"],
            "interpretation_status": "needs_review", "benchmark_mode": False}}}
        store = HostContractStore(output / "host", registry, source_fingerprint=canonical_sha256(hashes))
        store.freeze("pairedfixture", "fixture", {"natural_language": public["natural_language"], "requirement_environment": env})
        packets = build_pair_packets(public, approved_public_sha256=canonical_sha256(public), environment=env)
        save(output / "packets.json", packets)
        save(output / "fixture-reference.json", {"environment": env, "plan": plan, "properties": properties,
                                                "authority": "hand_authored_development_fixture_not_llm"})
        launcher = str(ROOT / "tools/environment/tamarin-wsl.cmd")
        report["toolchain"] = collect_proof_toolchain_fingerprint(launcher)
        report["fixture_evaluations"] = []
        class FixedResponse:
            def call_once(self, **kwargs):
                return deepcopy(plan)
        for arm in ("A", "B"):
            candidate = generate_plan_once(FixedResponse(), packets[arm], timeout_seconds=5)
            candidate["transport_origin"] = "fixed_response_fixture_not_llm"
            config = SemanticActionPipelineConfig(tamarin=launcher, artifact_dir=output / "models",
                proof_store_dir=output / f"proof-store-{arm}", rule_seal_timeout_seconds=args.timeout,
                static_timeout_seconds=args.timeout, proof_timeout_seconds=args.timeout, max_attempts_per_lemma=1)
            evaluated = evaluate_plan(candidate["plan"], run_id=f"fixture-{arm}", workflow_id="pairedfixture", store=store, config=config)
            save(output / f"evaluation-{arm}.json", {"candidate": candidate, **evaluated})
            report["fixture_evaluations"].append({"arm": arm, "strict_verdict": evaluated["strict_verdict"],
                "pipeline_status": evaluated["result"]["status"], "proof_execution_counts": evaluated["result"].get("proof_execution_counts"),
                "proof_outcomes": evaluated["result"].get("proof_outcome_counts"), "model_sha256": evaluated["result"].get("model_sha256")})
            save(output / "report.json", report)
        report["fixture_checks_passed"] = all(row["strict_verdict"]["status"] == "awaiting_fidelity" and
            row["strict_verdict"]["executability_proved"] and row["strict_verdict"]["security_goal_proved"] and
            not row["strict_verdict"]["accepted"] for row in report["fixture_evaluations"])
        save(output / "report.json", report)
    print(json.dumps({key: value for key, value in report.items() if key not in {"probe_ledger", "source_sha256", "toolchain"}}, ensure_ascii=False, indent=2))
    return 0 if report.get("probe_status") != "failed" and report.get("fixture_checks_passed", True) else 1


if __name__ == "__main__":
    raise SystemExit(main())
