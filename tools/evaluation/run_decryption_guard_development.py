"""Local compiler regression: an Eq observation must enforce equality.

The no-restriction model is an explicitly injected backend fault, not a repair
candidate or a faithful source model. All inputs are development fixtures.
"""
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import tempfile

from sylph_tr.benchmark.semantic_action_pipeline import SemanticActionPipelineConfig, run_semantic_action_pipeline
from sylph_tr.generation.tamarin_ast import render_tamarin_unit
from sylph_tr.verification.proofs import ProofConfig, run_proof
from unit.test_semantic_asymmetric_encryption import encrypted_secret_fixture


def main():
    root = Path(__file__).resolve().parents[2]
    output = Path(tempfile.mkdtemp(prefix="decrypt-guard-", dir=root / "artifacts"))
    tamarin = str(root / "tools/environment/tamarin-wsl.cmd")
    summary = {"development_only": True, "model_calls": 0, "cases": []}

    def save(path, value):
        path.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8")

    for leak in (False, True):
        env, plan = encrypted_secret_fixture(leak)
        run_id = "explicit-leak" if leak else "encrypted-only"
        folder = output / run_id
        folder.mkdir()
        save(folder / "input.json", {"requirement_environment": env, "semantic_action_plan": plan})
        result = run_semantic_action_pipeline(run_id=run_id, requirement_environment=env, semantic_action_plan=plan,
            config=SemanticActionPipelineConfig(tamarin=tamarin, artifact_dir=output,
                rule_seal_timeout_seconds=60, static_timeout_seconds=60, proof_timeout_seconds=180))
        assert result["event_compilation_check"]["passed"]
        assert not result["accepted"] and not result["semantic_fidelity_passed"]
        base = Path(result["model_path"]).read_text(encoding="utf-8")
        evidence = json.loads((folder / "event-compilation-input.json").read_text(encoding="utf-8"))
        restriction = next(u for u in evidence["compiled_protocol"]["codegen_units"] if u.get("name") == "Equality")
        rendered = render_tamarin_unit(restriction)
        assert base.count(rendered) == 1
        probe = '\nlemma RejectPublicNonCiphertext:\n  "not (Ex y #i. Eq(\'not_a_ciphertext\',y) @ i)"\n'
        item = {"run_id": run_id, "accepted": result["accepted"], "proofs": result["proof_outcome_counts"], "probes": []}
        for fault in (False, True):
            body = base.replace(rendered, "", 1) if fault else base
            model = body.rsplit("end", 1)[0] + probe + "\nend\n"
            path = folder / ("fault-no-equality.spthy" if fault else "guarded-probe.spthy")
            path.write_text(model, encoding="utf-8")
            proof = asdict(run_proof(path, "RejectPublicNonCiphertext", "all-traces",
                ProofConfig(tamarin=tamarin, timeout_seconds=180, extra_args=("--derivcheck-timeout=59",))))
            record = {"parent_model_sha256": result["model_sha256"], "model_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "fault": "remove exactly the Equality restriction" if fault else None,
                "proof": proof, "expected": "falsified" if fault else "verified"}
            save(path.with_suffix(".json"), record)
            item["probes"].append({"fault": fault, "status": proof["status"], "return_code": proof["return_code"], "expected": record["expected"]})
        summary["cases"].append(item)
        save(output / "summary.json", summary)
        print(json.dumps(item), flush=True)
    print(str(output), flush=True)


if __name__ == "__main__":
    main()
