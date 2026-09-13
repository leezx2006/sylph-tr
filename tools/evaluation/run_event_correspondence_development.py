"""Real local semantic-action controls; explicit instrumentation, no LLM calls."""
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import tempfile

from sylph_tr.benchmark.semantic_action_pipeline import SemanticActionPipelineConfig, run_semantic_action_pipeline
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.verification.proofs import ProofConfig, run_proof
from unit.test_event_argument_correspondence import field_agreement_fixture
from unit.test_sigfox_document_branches import sigfox_frozen_payload


def main():
    root = Path(__file__).resolve().parents[2]
    output = Path(tempfile.mkdtemp(prefix="event-binding-", dir=root / "artifacts"))
    tamarin = str(root / "tools/environment/tamarin-wsl.cmd")
    source = json.loads((root / "artifacts/autosm-sigfox-signature-test-20260904/REQUEST.json").read_text(encoding="utf-8"))["natural_language"].strip()
    summary = {"development_only": True, "model_calls": 0, "output": str(output), "cases": []}

    def save(path, data):
        path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

    for branch in ("identity", "public_key"):
        for corrupt in (False, True):
            env, plan = field_agreement_fixture(branch, corrupt)
            suffix = "CorruptDelivery" if corrupt else "ObservedDelivery"
            env["protocol_id"] += suffix
            plan["protocol_id"] = env["protocol_id"]
            parent = sigfox_frozen_payload(branch, source)
            contract = json.loads(json.dumps(parent["document_contract"]))
            contract["protocol_id"] = env["protocol_id"]
            contract["source"]["revision"] = "development-local-field-correspondence-1"
            contract["assumptions"].append({"id": "local_field_instrumentation", "origin": "modeling", "source_spans": [],
                "description": "Development instrumentation: explicit at-most-once private-key registration; new sender/receiver events observe decrypted identity and nonce, with a full field correspondence goal. Not independent natural-language fidelity approval. " +
                    ("NEGATIVE CONTROL: receiver deliberately delivers an unrelated locally fresh nonce instead of the decrypted nonce; this is a new faulty variant, not a claimed source interpretation." if corrupt else "Observer events do not add wire messages, replay state, or cryptographic checks.")})
            for obligation in contract["obligations"]:
                obligation["expected"] = json.loads(json.dumps(env if obligation["target"]["artifact"] == "requirement_environment" else plan))
            run_id = branch + ("-corrupt" if corrupt else "-observed")
            folder = output / run_id
            folder.mkdir()
            save(folder / "parent-input.json", parent)
            save(folder / "input.json", {"requirement_environment": env, "semantic_action_plan": plan, "document_contract": contract, "source_text": source})
            result = run_semantic_action_pipeline(run_id=run_id, requirement_environment=env, semantic_action_plan=plan,
                document_contract=contract, source_text=source,
                config=SemanticActionPipelineConfig(tamarin=tamarin, artifact_dir=output,
                    rule_seal_timeout_seconds=60, static_timeout_seconds=60, proof_timeout_seconds=180))
            item = {"run_id": run_id, "status": result["status"], "accepted": result["accepted"],
                "proofs": [{"lemma": p["lemma"], "status": p["status"], "return_code": p["return_code"]} for p in result.get("proofs", [])]}
            if corrupt:
                model = compile_semantic_action_plan(plan, env)["compiled_protocol"]["model_spthy"]
                probe = '''
lemma WeakExistenceOnly:
  "All delivered_id delivered_nonce #j. Event_FieldsDelivered(delivered_id,delivered_nonce) @ j ==>
    (Ex sent_id sent_nonce #i. Event_FieldsSent(sent_id,sent_nonce) @ i & #i < #j)"
'''
                path = folder / "weak-existence-probe.spthy"
                path.write_text(model.rsplit("end", 1)[0] + probe + "\nend\n", encoding="utf-8")
                proof = asdict(run_proof(path, "WeakExistenceOnly", "all-traces", ProofConfig(tamarin=tamarin, timeout_seconds=180, extra_args=("--derivcheck-timeout=59",))))
                save(folder / "weak-existence-probe.json", {"model_sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "proof": proof})
                item["weak_probe"] = {k: proof[k] for k in ("lemma", "status", "return_code")}
            summary["cases"].append(item)
            save(output / "summary.json", summary)
            print(json.dumps(item), flush=True)
    print(str(output), flush=True)


if __name__ == "__main__":
    main()
