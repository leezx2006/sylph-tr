"""Controlled compiler-fault evidence; never a production checker bypass."""
import argparse
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import shutil
import tempfile

from sylph_tr.benchmark.semantic_action_pipeline import SemanticActionPipelineConfig, run_semantic_action_pipeline
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan, validate_requirement_environment
from sylph_tr.verification.event_compilation import check_event_compilation
from sylph_tr.verification.proofs import ProofConfig, run_proof
from unit.test_transcript_compilation_check import transcript_fault
from unit.test_verified_state_provenance import verified_state_fixture


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--capture-only", action="store_true")
    mode.add_argument("--captured-dir", type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    output = Path(tempfile.mkdtemp(prefix="transcript-", dir=root / "artifacts"))
    summary = {"development_only": True, "model_calls": 0, "cases": [], "source_sha256": {}}

    def save(path, value):
        path.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8")

    for relative in ["src/sylph_tr/verification/event_compilation.py", "tools/evaluation/run_transcript_binding_development.py",
                     "tests/unit/test_transcript_compilation_check.py", "src/sylph_tr/generation/semantic_action_plan.py"]:
        source = root / relative
        shutil.copyfile(source, output / source.name)
        summary["source_sha256"][relative] = hashlib.sha256(source.read_bytes()).hexdigest()
    if args.capture_only:
        for kind in ["signature", "mac"]:
            env, plan = verified_state_fixture(kind)
            good = compile_semantic_action_plan(plan, env)["compiled_protocol"]
            for label, compiled in [("correct", good), ("constant-transcript", transcript_fault(good))]:
                name = kind + "-" + label
                folder = output / name
                folder.mkdir()
                save(folder / "input.json", {"requirement_environment": env, "semantic_action_plan": plan, "compiled_protocol": compiled})
                model = folder / "model.spthy"
                model.write_text(compiled["model_spthy"], encoding="utf-8", newline="\n")
                check = check_event_compilation(validate_requirement_environment(env), plan, compiled)
                save(folder / "compilation-check.json", check)
                summary["cases"].append({"name": name, "kind": kind, "fault_injected": label != "correct",
                    "checker_passed": check["passed"], "model_sha256": hashlib.sha256(model.read_bytes()).hexdigest()})
        save(output / "summary.json", summary)
        print(output, flush=True)
        return

    captured = json.loads((args.captured_dir / "summary.json").read_text(encoding="utf-8"))
    summary["captured_summary_sha256"] = hashlib.sha256((args.captured_dir / "summary.json").read_bytes()).hexdigest()
    tamarin = str(root / "tools/environment/tamarin-wsl.cmd")
    for row in captured["cases"]:
        source_folder = args.captured_dir / row["name"]
        model = source_folder / "model.spthy"
        if hashlib.sha256(model.read_bytes()).hexdigest() != row["model_sha256"]:
            raise ValueError("captured model hash changed")
        evidence = json.loads((source_folder / "input.json").read_text(encoding="utf-8"))
        if evidence["compiled_protocol"]["model_spthy"].encode("utf-8") != model.read_bytes():
            raise ValueError("captured input and actual model disagree")
        env, plan = evidence["requirement_environment"], evidence["semantic_action_plan"]
        folder = output / row["name"]
        folder.mkdir()
        shutil.copyfile(model, folder / "model.spthy")
        check = check_event_compilation(validate_requirement_environment(env), plan, evidence["compiled_protocol"])
        save(folder / "current-compilation-check.json", check)
        item = {**row, "current_checker_passed": check["passed"]}
        if row["fault_injected"]:
            # Intentionally ask Tamarin about a known fault-injected development
            # model. This does not submit it to a production/certification path.
            proofs = []
            for lemma, quantifier in [("HostDerivedExecutability", "exists-trace"), ("InjectiveAgreement", "all-traces")]:
                proof = asdict(run_proof(folder / "model.spthy", lemma, quantifier,
                    ProofConfig(tamarin=tamarin, timeout_seconds=180, extra_args=("--derivcheck-timeout=59",))))
                save(folder / (lemma + ".json"), proof)
                proofs.append({k: proof[k] for k in ["lemma", "status", "return_code"]})
            item["proofs"] = proofs
        else:
            result = run_semantic_action_pipeline(run_id=row["name"], requirement_environment=env, semantic_action_plan=plan,
                config=SemanticActionPipelineConfig(tamarin=tamarin, artifact_dir=output,
                    rule_seal_timeout_seconds=60, static_timeout_seconds=60, proof_timeout_seconds=180))
            save(folder / "observed-result.json", result)
            item.update(status=result["status"], accepted=result["accepted"],
                proofs=[{k: p[k] for k in ["lemma", "status", "return_code"]} for p in result.get("proofs", [])])
        summary["cases"].append(item)
        save(output / "summary.json", summary)
        print(json.dumps(item), flush=True)
    print(output, flush=True)


if __name__ == "__main__":
    main()
