"""Local compiler controls only; no LLM, blind data, or certification issuance.

Run with PYTHONPATH=src;tests. Each invocation creates a new artifact directory.
"""
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import tempfile

from sylph_tr.benchmark.semantic_action_pipeline import SemanticActionPipelineConfig, run_semantic_action_pipeline
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.verification.proofs import ProofConfig, run_proof
from unit.test_key_initialization_policy import initialization_fixture
from unit.test_sigfox_document_branches import sigfox_frozen_payload


def main():
    root = Path(__file__).resolve().parents[2]
    output = Path(tempfile.mkdtemp(prefix="key-init-", dir=root / "artifacts"))
    tamarin = str(root / "tools/environment/tamarin-wsl.cmd")
    summary = {"development_only": True, "model_calls": 0, "output": str(output), "cases": []}

    def save(path, obj):
        path.write_text(json.dumps(obj, ensure_ascii=False, indent=2), encoding="utf-8")

    for policy in ("repeatable", "at_most_once"):
        env, plan = initialization_fixture(policy)
        run_id = "challenge-" + policy
        folder = output / run_id
        folder.mkdir()
        save(folder / "input.json", {"requirement_environment": env, "semantic_action_plan": plan})
        result = run_semantic_action_pipeline(run_id=run_id, requirement_environment=env, semantic_action_plan=plan,
            config=SemanticActionPipelineConfig(tamarin=tamarin, artifact_dir=output,
                rule_seal_timeout_seconds=60, static_timeout_seconds=60, proof_timeout_seconds=180))
        model = compile_semantic_action_plan(plan, env)["compiled_protocol"]["model_spthy"]
        # Independent analysis probes, not new protocol constraints or changes to
        # the original candidate's goal list. Preserve both model files.
        probes = '''
lemma RegistrationUnique:
  "All owner #i #j. Registered_alice_sk(owner) @ i & Registered_alice_sk(owner) @ j ==> #i = #j"
lemma RegistrationPossible: exists-trace
  "Ex owner #i. Registered_alice_sk(owner) @ i"
'''
        probe_model = folder / "registration-probes.spthy"
        probe_model.write_text(model.rsplit("end", 1)[0] + probes + "\nend\n", encoding="utf-8")
        probe_results = [asdict(run_proof(probe_model, name, quantifier,
            ProofConfig(tamarin=tamarin, timeout_seconds=180, extra_args=("--derivcheck-timeout=59",))))
            for name, quantifier in (("RegistrationUnique", "all-traces"), ("RegistrationPossible", "exists-trace"))]
        save(folder / "registration-probes.json", {"model_sha256": hashlib.sha256(probe_model.read_bytes()).hexdigest(), "proofs": probe_results})
        summary["cases"].append({"run_id": run_id, "status": result["status"],
            "proofs": [{"lemma": p["lemma"], "status": p["status"]} for p in result.get("proofs", [])],
            "probes": [{"lemma": p["lemma"], "status": p["status"], "return_code": p["return_code"]} for p in probe_results]})
        save(output / "summary.json", summary)
        print(json.dumps(summary["cases"][-1]), flush=True)

    source = json.loads((root / "artifacts/autosm-sigfox-signature-test-20260904/REQUEST.json").read_text(encoding="utf-8"))["natural_language"].strip()
    for branch in ("public_key", "identity"):
        payload = sigfox_frozen_payload(branch, source)
        env, plan, contract = (payload["requirement_environment"], payload["fixed_semantic_action_plan"], payload["document_contract"])
        parent = json.loads(json.dumps(payload))
        variant = env["protocol_id"] + "SingleRegistration"
        env["protocol_id"] = plan["protocol_id"] = contract["protocol_id"] = variant
        for key in env["keys"]:
            if key["kind"] in {"signing_private", "decryption_private"}:
                key["initialization"] = "at_most_once"
        contract["source"]["revision"] = "development-single-registration-variant-1"
        contract["assumptions"].append({"id": "key_registration_cardinality", "origin": "modeling", "source_spans": [],
            "description": "NEW development interpretation: each declared private key is registered at most once for its fixed owner. This explicit trace restriction was not established by independent source review. It is not key rotation, an existence claim, or a replay repair."})
        for obligation in contract["obligations"]:
            obligation["expected"] = json.loads(json.dumps(env if obligation["target"]["artifact"] == "requirement_environment" else plan))
        run_id = "sigfox-" + branch
        folder = output / run_id
        folder.mkdir()
        save(folder / "parent-input.json", parent)
        save(folder / "input.json", payload)
        result = run_semantic_action_pipeline(run_id=run_id, requirement_environment=env, semantic_action_plan=plan,
            document_contract=contract, source_text=source,
            config=SemanticActionPipelineConfig(tamarin=tamarin, artifact_dir=output,
                rule_seal_timeout_seconds=60, static_timeout_seconds=60, proof_timeout_seconds=180))
        summary["cases"].append({"run_id": run_id, "status": result["status"],
            "proofs": [{"lemma": p["lemma"], "status": p["status"]} for p in result.get("proofs", [])]})
        save(output / "summary.json", summary)
        print(json.dumps(summary["cases"][-1]), flush=True)
    print(str(output), flush=True)


if __name__ == "__main__":
    main()
