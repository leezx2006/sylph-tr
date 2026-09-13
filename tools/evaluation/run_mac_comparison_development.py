"""Real local MAC/comparison checks; no model calls or hidden references."""
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import tempfile

from sylph_tr.benchmark.semantic_action_pipeline import SemanticActionPipelineConfig, run_semantic_action_pipeline
from sylph_tr.generation.tamarin_ast import render_tamarin_unit
from sylph_tr.verification.proofs import ProofConfig, run_proof
from unit.test_mac_comparison_compilation import mac_fixture, comparison_fixture


def main():
    root = Path(__file__).resolve().parents[2]
    output = Path(tempfile.mkdtemp(prefix="mac-compare-", dir=root / "artifacts"))
    tamarin = str(root / "tools/environment/tamarin-wsl.cmd")
    summary = {"development_only": True, "model_calls": 0, "cases": []}

    def save(path, value):
        path.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8")

    for name, (env, plan) in [("mac", mac_fixture()), ("equal", comparison_fixture()), ("unequal", comparison_fixture(False))]:
        folder = output / name
        folder.mkdir()
        save(folder / "input.json", {"requirement_environment": env, "semantic_action_plan": plan})
        result = run_semantic_action_pipeline(run_id=name, requirement_environment=env, semantic_action_plan=plan,
            config=SemanticActionPipelineConfig(tamarin=tamarin, artifact_dir=output,
                rule_seal_timeout_seconds=60, static_timeout_seconds=60, proof_timeout_seconds=180))
        save(folder / "observed-result.json", result)
        if not result.get("event_compilation_check", {}).get("passed") or "model_path" not in result:
            raise RuntimeError(f"{name}: {result.get('status')}; see {folder}")
        item = {"run_id": name, "status": result["status"], "accepted": result["accepted"],
            "proofs": [{k: p[k] for k in ("lemma", "status", "return_code")} for p in result.get("proofs", [])], "probes": []}
        if name != "equal":
            model = Path(result["model_path"]).read_text(encoding="utf-8")
            evidence = json.loads((folder / "event-compilation-input.json").read_text(encoding="utf-8"))
            restriction = render_tamarin_unit(next(u for u in evidence["compiled_protocol"]["codegen_units"] if u.get("name") == "Equality"))
            assert model.count(restriction) == 1
            formula = "not (Ex x #i. Eq('not_a_mac',x) @ i)" if name == "mac" else "not (Ex #i. Eq('alice_id','bob_id') @ i)"
            for fault in (False, True):
                body = model.replace(restriction, "", 1) if fault else model
                source = body.rsplit("end", 1)[0] + f'\nlemma RejectInvalidInput:\n  "{formula}"\n\nend\n'
                path = folder / ("fault-no-equality.spthy" if fault else "guarded-probe.spthy")
                path.write_text(source, encoding="utf-8")
                proof = asdict(run_proof(path, "RejectInvalidInput", "all-traces", ProofConfig(tamarin=tamarin,
                    timeout_seconds=180, extra_args=("--derivcheck-timeout=59",))))
                record = {"parent_model_sha256": result["model_sha256"], "model_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                    "fault": "remove exactly Equality restriction" if fault else None, "expected": "falsified" if fault else "verified", "proof": proof}
                save(path.with_suffix(".json"), record)
                item["probes"].append({"fault": fault, "status": proof["status"], "return_code": proof["return_code"]})
        summary["cases"].append(item)
        save(output / "summary.json", summary)
        print(json.dumps(item), flush=True)
    print(str(output), flush=True)


if __name__ == "__main__":
    main()
