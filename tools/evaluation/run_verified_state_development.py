"""Local evidence for unverified state-marker laundering; no model calls."""
import argparse
from dataclasses import asdict
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from sylph_tr.verification.lean_development import LeanDevelopmentTool, run_development_lean
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.benchmark.semantic_action_pipeline import SemanticActionPipelineConfig, run_semantic_action_pipeline
from sylph_tr.verification.proofs import ProofConfig, run_proof
from unit.test_verified_state_provenance import verified_state_fixture, unverified_state_fixture


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--capture-only", action="store_true")
    parser.add_argument("--formal-only", action="store_true")
    parser.add_argument("--vulnerable-dir", type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    output = Path(tempfile.mkdtemp(prefix="verified-state-", dir=None if args.formal_only else root / "artifacts"))
    summary = {"development_only": True, "model_calls": 0, "capture_only": args.capture_only, "cases": []}

    def save(path, value):
        path.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8")

    source = root / "src/sylph_tr/generation/semantic_action_plan.py"
    shutil.copyfile(source, output / source.name)
    summary["semantic_action_plan_sha256"] = hashlib.sha256(source.read_bytes()).hexdigest()
    if args.formal_only:
        lean = LeanDevelopmentTool().path
        summary["lean_transport_sha256"] = hashlib.sha256(lean.read_bytes()).hexdigest()
        summary["formal_checks"] = []
        summary["source_sha256"] = {}
        summary["full_refinement_proved"] = False
        summary["certification_unlocked"] = False
        for name in ["SignatureCryptoTerms", "SignatureCryptoTermsTests", "SignatureBlock", "SignatureBlockTests",
                     "VerifiedStateFlow", "VerifiedStateFlowTests", "SignatureStateFrames", "SignatureStateFramesTests",
                     "SignatureStateMatching", "SignatureStateMatchingTests", "SignatureStateMachine", "SignatureStateMachineTests"]:
            source = root / "formal/experimental" / (name + ".lean")
            shutil.copyfile(source, output / source.name)
            summary["source_sha256"][source.name] = hashlib.sha256(source.read_bytes()).hexdigest()
            command = [str(lean)]
            if not name.endswith("Tests"):
                command += ["-o", str(output / (name + ".olean"))]
            command.append(str(output / source.name))
            run = run_development_lean(command, cwd=root, env={**os.environ, "LEAN_PATH": str(output)},
                capture_output=True, text=True, encoding="utf-8", timeout=60)
            summary["formal_checks"].append({"command": run.args, "return_code": run.returncode,
                "stdout": run.stdout, "stderr": run.stderr, "execution": run.execution})
            save(output / "summary.json", summary)
            if run.returncode != 0:
                raise RuntimeError(f"formal check failed: {output}")
        source = root / "formal/experimental/SignatureStateFramesNegative.lean"
        shutil.copyfile(source, output / source.name)
        summary["source_sha256"][source.name] = hashlib.sha256(source.read_bytes()).hexdigest()
        command = [str(lean), str(output / source.name)]
        run = run_development_lean(command, cwd=root, env={**os.environ, "LEAN_PATH": str(output)},
            capture_output=True, text=True, encoding="utf-8", timeout=60)
        rejected = run.returncode != 0 and "Tactic `decide` proved that the proposition" in run.stdout
        summary["state_frame_negative_control"] = {"command": run.args, "return_code": run.returncode,
            "stdout": run.stdout, "stderr": run.stderr, "forgery_rejected": rejected, "execution":run.execution}
        save(output / "summary.json", summary)
        if not rejected:
            raise RuntimeError(f"state frame forgery negative control was not rejected: {output}")
        source = root / "formal/experimental/SignatureStateMachineNegative.lean"
        shutil.copyfile(source, output / source.name)
        summary["source_sha256"][source.name] = hashlib.sha256(source.read_bytes()).hexdigest()
        command = [str(lean), str(output / source.name)]
        run = run_development_lean(command, cwd=root, env={**os.environ, "LEAN_PATH": str(output)},
            capture_output=True, text=True, encoding="utf-8", timeout=60)
        rejected = run.returncode != 0 and "Tactic `decide` proved that the proposition" in run.stdout
        summary["state_machine_negative_control"] = {"command": run.args, "return_code": run.returncode,
            "stdout": run.stdout, "stderr": run.stderr, "linear_reuse_rejected": rejected, "execution":run.execution}
        save(output / "summary.json", summary)
        if not rejected:
            raise RuntimeError(f"linear state reuse negative control was not rejected: {output}")
        print(output, flush=True)
        return
    tamarin = str(root / "tools/environment/tamarin-wsl.cmd")
    if args.capture_only:
        for name in ["network", "public", "initial_state"]:
            env, plan = unverified_state_fixture(name)
            folder = output / name
            folder.mkdir()
            compiled = compile_semantic_action_plan(plan, env)["compiled_protocol"]
            save(folder / "input.json", {"requirement_environment": env, "semantic_action_plan": plan, "compiled_protocol": compiled})
            model = folder / "model.spthy"
            model.write_text(compiled["model_spthy"], encoding="utf-8", newline="\n")
            summary["cases"].append({"name": name, "model_sha256": hashlib.sha256(model.read_bytes()).hexdigest()})
            save(output / "summary.json", summary)
        print(output, flush=True)
        return
    if args.vulnerable_dir is None:
        raise ValueError("provide previously captured vulnerable models; never bypass the current validator")
    captured = json.loads((args.vulnerable_dir / "summary.json").read_text(encoding="utf-8"))
    for row in captured["cases"]:
        model = args.vulnerable_dir / row["name"] / "model.spthy"
        assert hashlib.sha256(model.read_bytes()).hexdigest() == row["model_sha256"]
        folder = output / ("vulnerable-" + row["name"])
        folder.mkdir()
        shutil.copyfile(model, folder / "model.spthy")
        proofs = []
        for lemma, quantifier in [("HostDerivedExecutability", "exists-trace"), ("InjectiveAgreement", "all-traces")]:
            proof = asdict(run_proof(folder / "model.spthy", lemma, quantifier,
                ProofConfig(tamarin=tamarin, timeout_seconds=180, extra_args=("--derivcheck-timeout=59",))))
            save(folder / (lemma + ".json"), proof)
            proofs.append({k: proof[k] for k in ["lemma", "status", "return_code"]})
        item = {**row, "vulnerable_snapshot": True, "proofs": proofs}
        summary["cases"].append(item)
        save(output / "summary.json", summary)
        print(json.dumps(item), flush=True)
    for kind in ["signature", "mac"]:
        env, plan = verified_state_fixture(kind)
        result = run_semantic_action_pipeline(run_id=kind, requirement_environment=env, semantic_action_plan=plan,
            config=SemanticActionPipelineConfig(tamarin=tamarin, artifact_dir=output,
                rule_seal_timeout_seconds=60, static_timeout_seconds=60, proof_timeout_seconds=180))
        folder = output / kind
        folder.mkdir(exist_ok=True)
        save(folder / "observed-result.json", result)
        item = {"name": kind, "vulnerable_snapshot": False, "status": result["status"],
            "accepted": result["accepted"], "proofs": [{k: p[k] for k in ["lemma", "status", "return_code"]}
                for p in result.get("proofs", [])]}
        summary["cases"].append(item)
        save(output / "summary.json", summary)
        print(json.dumps(item), flush=True)
    print(output, flush=True)


if __name__ == "__main__":
    main()
