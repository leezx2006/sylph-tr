"""Independent local verification; never reads experiment or catalog/oracle data."""
from __future__ import annotations
import argparse
from dataclasses import asdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "tests")]
from sylph_tr.benchmark.semantic_action_pipeline import SemanticActionPipelineConfig, run_semantic_action_pipeline
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.verification.resumable_proofs import ResumableProofQueue, ResumableProofConfig, proof_endpoint_from_queue
from sylph_tr.verification.proofs import classify_proof_output
from sylph_tr.verification.checker import classify_result
from sylph_tr.source_layout import migration_source_files
from unit.test_semantic_action_plan import base_environment, base_plan


def summarize_outputs(output):
    """Reparse this task's saved outputs; count zero new tool invocations."""
    report = json.loads((output / "report.json").read_text(encoding="utf-8"))
    rows = []
    for variant in ("canonical_positive", "canonical_resume"):
        data = report[variant]
        for index, checkpoint in enumerate(data["rule_seal_report"]["checkpoints"]):
            rows.append((f"{variant}-seal-{index}", "new_static_check", checkpoint["check"]))
        rows.append((f"{variant}-static", "new_static_check", data["static_check"]))
        for proof in data["proofs"]:
            rows.append((f"{variant}-{proof['lemma']}", "retained_proof" if variant.endswith("resume") else "new_proof", proof))
    for row in report["negative"]["lemmas"]:
        rows.append((f"negative-{row['lemma']}", "new_proof", row["result"]))
    receipts = []
    for name, origin, data in rows:
        stdout, stderr = data["stdout"], data["stderr"]
        if "lemma" in data:
            current = classify_proof_output(data["lemma"], data["trace_quantifier"], data["return_code"], stdout, stderr)[0].value
        else:
            current = classify_result(data["return_code"], stdout, stderr)[0].value
        receipts.append({"name": name, "original_origin": origin,
            "input_sha256": data.get("model_sha256", data.get("source_sha256")),
            "stdout_sha256": hashlib.sha256(stdout.encode()).hexdigest(),
            "stderr_sha256": hashlib.sha256(stderr.encode()).hexdigest(),
            "logical_command": data["command"], "execution_command": data["execution_command"],
            "runtime_identity": data["runtime_identity"], "return_code": data["return_code"],
            "original_status": data["status"], "current_reparsed_status": current})
    summary = {"mode": "existing_output_reparse", "new_proof_calls": 0, "new_static_checks": 0,
        "reparsed_receipts": len(receipts), "original_new_proof_calls": sum(r["original_origin"] == "new_proof" for r in receipts),
        "original_new_static_checks": sum(r["original_origin"] == "new_static_check" for r in receipts),
        "all_verdicts_unchanged": all(r["original_status"] == r["current_reparsed_status"] for r in receipts),
        "parser_source_hashes": {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in (ROOT / "src/sylph_tr/verification/proofs.py", ROOT / "src/sylph_tr/verification/checker.py")},
        "receipts": receipts}
    destination = output / "output-reparse-receipts.json"
    with destination.open("x", encoding="utf-8") as stream:
        json.dump(summary, stream, ensure_ascii=False, indent=2)
    print(json.dumps({k: v for k, v in summary.items() if k not in {"receipts", "parser_source_hashes"}}))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--summarize-existing", action="store_true")
    args = parser.parse_args()
    output = args.output.resolve()
    if args.summarize_existing:
        summarize_outputs(output)
        return
    output.mkdir(parents=True, exist_ok=False)
    tamarin = ROOT / "tools/environment/tamarin-wsl.cmd"
    reference = compile_semantic_action_plan(base_plan(), base_environment())
    props = reference["compiled_protocol"]["property_ast"]["properties"]
    config = SemanticActionPipelineConfig(tamarin=str(tamarin), artifact_dir=output / "canonical",
        proof_store_dir=output / "proof-store", rule_seal_timeout_seconds=60,
        static_timeout_seconds=60, proof_timeout_seconds=60)
    original = run_semantic_action_pipeline(run_id="signed-challenge", requirement_environment=base_environment(),
        semantic_action_plan=base_plan(), frozen_properties=props, config=config)
    print(json.dumps({k: original.get(k) for k in ("status", "diagnostic", "proof_execution_counts")}), flush=True)
    (output / "first-result.json").write_text(json.dumps(original, indent=2, ensure_ascii=False), encoding="utf-8")
    if not original.get("executability_proved") or not original.get("security_goal_proved"):
        raise SystemExit("Real canonical positive model did not reach both proof endpoints; inspect preserved evidence.")
    resumed = run_semantic_action_pipeline(run_id="signed-challenge", requirement_environment=base_environment(),
        semantic_action_plan=base_plan(), frozen_properties=props, config=config)
    published = Path(original["model_path"])
    published.write_bytes(published.read_bytes() + b"\n// independent publication drift test\n")
    drift = run_semantic_action_pipeline(run_id="signed-challenge", requirement_environment=base_environment(),
        semantic_action_plan=base_plan(), frozen_properties=props, config=config)
    queue = ResumableProofQueue(ResumableProofConfig(tamarin=str(tamarin), store_dir=output / "negative-store", timeout_seconds=60))
    negative_model = ('theory Replay\nbegin\nrule Start: [Fr(~n)] --[Running(~n)]-> [!Ticket(~n)]\n'
        'rule Finish: [!Ticket(n)] --[Commit(n)]-> []\n'
        'lemma Reach: exists-trace "Ex n #i. Commit(n)@i"\n'
        'lemma Unique: "All n #i #j. Commit(n)@i & Commit(n)@j ==> #i = #j"\nend\n')
    obligations = [{"id": "Reach", "kind": "exists_trace"}, {"id": "Unique", "kind": "trace_property"}]
    queue.create_or_load(run_id="replay", model_source=negative_model, properties=obligations)
    negative = queue.resume("replay", retry_timeouts=False)
    report = {"verified_at": datetime.now(timezone.utc).isoformat(), "canonical_positive": original,
        "canonical_resume": resumed, "publication_drift": drift, "negative": negative,
        "negative_endpoint": proof_endpoint_from_queue(negative, queue=queue),
        "new_proof_calls": original["proof_execution_counts"]["new_proof_calls"] + sum(row["attempt_count"] for row in negative["lemmas"]),
        "strict_acceptance_claim": False,
        "scope": "Real machine proof endpoints only; fixture reference and no independent natural-language fidelity review",
        "git_head": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
        "git_status": subprocess.check_output(["git", "status", "--short"], cwd=ROOT, text=True),
        "source_hashes": {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in (Path(__file__), ROOT / "src/sylph_tr/verification/bounded_process.py",
                ROOT / "src/sylph_tr/verification/proofs.py", ROOT / "src/sylph_tr/verification/resumable_proofs.py",
                *migration_source_files())}}
    report["passed"] = (resumed["proof_execution_counts"]["new_proof_calls"] == 0
        and drift["status"] == "evidence_binding_rejected"
        and [row["state"] for row in negative["lemmas"]] == ["verified", "falsified"])
    (output / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"passed": report["passed"], "new_proof_calls": report["new_proof_calls"], "output": str(output)}))
    if not report["passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
