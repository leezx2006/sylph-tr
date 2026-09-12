"""Prepare an explicit public pilot; optionally verify independent models. No LLM.

Only the named public files below are read. No legacy loaders, proof stores,
private goals, certificates, oracle files or directory walks are used.
"""
from __future__ import annotations
import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from sylph_tr.hashing import canonical_sha256
from sylph_tr.generation.benchmark_rag_isolation import resolve_public_rag_policy
from sylph_tr.generation.retrieval_search import prepare_retrieval_search_context, validate_retrieval_search_context

SOURCE = "knowledge_base/protocol_census/sources/tamarin-prover-official/examples/features/derivation-checks/signatureDerivationTest.spthy"
SKETCH = "knowledge_base/semantic_sketches-v3/catalog.json"
LITERATURE = "knowledge_base/verified_sketches-v2/families/iso9798-3-4-signature-challenge/literature-mapping.json"
LICENSE = "knowledge_base/protocol_census/sources/tamarin-prover-official/LICENSE"
READ_PATHS = [SOURCE, SKETCH, LITERATURE, LICENSE, "knowledge_base/protocol_census/source_manifest.json",
              "examples/bounded-signature-v1/normal/requirement.json", "examples/bounded-signature-v1/normal/plan.json"]


def save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def pilot():
    source = (ROOT / SOURCE).read_text(encoding="utf-8")
    fragment = source[source.index("rule Sign_Message:"):source.index("/* Valid Verification")].strip()
    # Deliberately do not copy the upstream rule which emits ValidSignature
    # merely by computing verify(...); it is not evidence of successful verification.
    catalog = json.loads((ROOT / SKETCH).read_text(encoding="utf-8"))
    sketch = next(p for p in catalog["pilots"] if p["family_id"] == "iso9798-3-4-signature-challenge")
    revision = next(s for s in json.loads((ROOT / READ_PATHS[4]).read_text(encoding="utf-8"))["sources"] if s["source_id"] == "tamarin-prover-official")["revision"]
    common = dict(forbidden_oracle_material_present=False, proof_authority="none")
    metadata = dict(schema_version="sylph-tr.public-knowledge/1.0", evidence_level="reference_only",
                    proof_scope="No local proof claimed for this advice; not standard conformity or current candidate certification.",
                    allowed_uses=["generation", "repair"], inputs=["public requirement and declared values"], outputs=["advisory action choices"],
                    state_effects=["none until host compiles a candidate"], negative_conditions=["no message recovery from ordinary signing"],
                    assumptions={"signature_theory": "signing", "compromise": "unknown"})
    mechanism = {**common, "document_id": "pilot:signature-binding", "pilot_id": "pilot:signature-binding",
        "family_id": sketch["family_id"], "source_ids": ["local:semantic-sketches-v3"],
        "semantic_intent": "Signature authentication challenge transcript binding: preserve peer identity, fresh challenges and application context. Reconstruct the expected transcript before verification.",
        "knowledge": {**metadata, "kind": "sketch_mechanism", "operator_ids": ["construct_transcript", "verify_signature", "bind_identity", "bind_context"],
            "ir_operations": ["build_transcript", "verify_registered_signature"],
            "preconditions": ["Select only bindings required by the public task; never replace its requirement contract.", "Peer verification key has a declared trusted source."],
            "abstractions": ["Mechanism advice only, not the complete ISO message flow.", "Exact ISO text and independent expert review remain pending."],
            "provenance": {"source_path": SKETCH, "source_sha256": hashlib.sha256((ROOT / SKETCH).read_bytes()).hexdigest(),
                "locator": "pilots[family_id=iso9798-3-4-signature-challenge].authenticated_bindings",
                "repository": "local Sylph-TR", "revision": "local content hash", "license": "project-owned summary; upstream ISO text not reproduced",
                "literature_path": LITERATURE, "review": "engineering mechanism review only; not independent expert certification"}}}
    reference = {**common, "document_id": "pilot:ordinary-signing-fragment", "pilot_id": "pilot:ordinary-signing-fragment",
        "family_id": "signing-derivability-feature", "source_ids": ["tamarin-prover-official:signature-derivation"],
        "semantic_intent": "Sign a known message with an owned private signing key. Ordinary signatures do not let the receiver recover message or private key. Send or reconstruct the message separately.",
        "knowledge": {**metadata, "kind": "modeling_fragment", "operator_ids": ["sign", "send", "reconstruct_transcript"],
            "ir_operations": ["sign_registered", "send_message", "build_transcript"],
            "reference_fragment": fragment, "preconditions": ["sign_registered key_ref must name an authorized signing_private key", "message_ref must be derivable at the signer; receiving a signature alone does not make its message available"],
            "abstractions": ["Feature test fragment, not a protocol security proof; reference code is never executed."],
            "provenance": {"source_path": SOURCE, "source_sha256": hashlib.sha256((ROOT / SOURCE).read_bytes()).hexdigest(),
                "locator": "rule Sign_Message", "repository": "https://github.com/tamarin-prover/tamarin-prover", "revision": revision,
                "revision_status": "recorded upstream revision; actual local bytes separately hashed", "license": "GPL-3.0", "license_path": LICENSE}}}
    repair = deepcopy(reference)
    repair.update(document_id="pilot:verification-input-repair", pilot_id="pilot:verification-input-repair",
        semantic_intent="Repair verify_signature missing transcript input: receive explicit fields or reconstruct_transcript from known values before verify_registered_signature. Computing verify is not checking that its result is true.")
    repair["knowledge"].update(kind="repair_case", allowed_uses=["repair"], operator_ids=["receive", "reconstruct_transcript", "verify_signature"],
        ir_operations=["receive_message", "build_transcript", "verify_registered_signature"], reference_fragment="",
        preconditions=["Keep the required transcript bindings and completion event unchanged.", "Do not create Verified evidence merely by evaluating verify(sig, message, public_key).", "Verify with the registered peer public key and guard the following event on successful verification."],
        usage_notes="Engineering repair guidance derived from explicit invalid derivability examples, not a measured attack-repair pair.")
    repair["knowledge"]["provenance"]["locator"] = "Invalid_Extract_From_Sign and Protocol_Verify (negative caveat, not a verified repair)"
    rows = [mechanism, reference, repair]
    manifest = dict(schema_version="sylph-tr.benchmark-rag-policy/1.0", policy_version="public-pilot-20260910-v1",
        family_aliases={"ISO9798-3": "iso9798-3-4-signature-challenge"},
        tasks={"ordinary": {"usage": "ordinary", "target_family_ids": []}},
        documents=[dict(document_id=r["document_id"], kind="repair_case" if r["knowledge"]["kind"] == "repair_case" else "protocol_unit",
                       family_ids=[r["family_id"]], source_ids=r["source_ids"], content_sha256=canonical_sha256(r),
                       derived_from=[reference["document_id"]] if r is repair else []) for r in rows])
    return rows, manifest


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--verify", action="store_true", help="Call existing real Tamarin only; never an LLM")
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    rows, manifest = pilot()
    save(out / "public-catalog.json", rows)
    save(out / "ordinary-policy.json", manifest)
    policy = resolve_public_rag_policy(host_manifest=manifest)
    env = json.loads((ROOT / READ_PATHS[5]).read_text(encoding="utf-8"))
    plan = json.loads((ROOT / READ_PATHS[6]).read_text(encoding="utf-8"))
    probes = []
    for query, phase, environment, candidate in [
        ("Signature authentication challenge transcript identity binding", "initial", env, None),
        ("Repair verify_signature missing message and transcript source", "repair", env, plan),
        ("Bananas orchestra gardening", "initial", None, None),
    ]:
        context = prepare_retrieval_search_context(natural_language=query, candidate_id="public-pilot:" + phase,
            phase=phase, rag_enabled=True, requirement_environment=environment, plan=candidate,
            benchmark_policy=policy, trusted_catalog=rows)
        validate_retrieval_search_context(context, benchmark_policy=policy)
        probes.append(context)
    save(out / "english-probes.json", probes)
    save(out / "source-manifest.json", {"files": {p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest() for p in READ_PATHS},
         "independent_expert_review": "not_done", "automatic_trust_installation": False,
         "excluded_examples": ["auth-signing-simple uses asymmetric-encryption, not the current ordinary signing semantics",
            "Protocol_Verify only emits Out(verify(...)); this is not a checked verification guard"],
         "historical_files_modified": False, "real_llm_calls": 0})
    save(out / "paired-experiment-preparation.json", {"status": "prepared_not_executed", "max_tasks": 5,
        "groups": {"A": [rows[0]["document_id"]], "B": [r["document_id"] for r in rows]},
        "same_base_interface": True, "model": "gpt-5.6-sol", "reasoning": "low", "outer_calls": 2,
        "max_repairs": 1, "max_context_chars": 60000, "max_output_tokens": 4096, "tamarin_timeout_seconds": 180,
        "tasks": ["Verifier-issued challenge with both identity bindings", "Application-context-bound signature over two public fields",
            "Two independently issued challenges bound into one signature transcript", "Linear pending challenge consumed only after successful verification",
            "Advertised verification key pinned against the registered peer key before use"],
        "prerequisites": ["Freeze reviewed public Requirement AST for each task before calls", "Do not expose reference plans or models",
                          "Host must register benchmark task policies separately; ordinary-policy.json is NOT a benchmark policy"],
        "endpoints": ["first_compile", "typed_error_counts", "repair_success", "rule_seal", "executability", "security_goals", "manual_fidelity_review"],
        "claim": "No LLM improvement measured; natural-language fidelity still requires independent review"})
    if args.verify:
        from sylph_tr.verification.environment import collect_proof_toolchain_fingerprint
        from sylph_tr.benchmark.semantic_action_pipeline import run_semantic_action_pipeline, SemanticActionPipelineConfig
        tamarin = str(ROOT / "tools/environment/tamarin-wsl.cmd")
        toolchain = collect_proof_toolchain_fingerprint(tamarin)
        save(out / "toolchain.json", toolchain)
        if not toolchain.get("verified_identity"):
            save(out / "real-verification.json", {"status": "tool_identity_unavailable", "strict_success": False})
            return
        bad = deepcopy(plan)
        for step in bad["steps"]:
            for operation in step["operations"]:
                if operation["kind"] == "sign_registered":
                    operation["key_ref"] = next(k["id"] for k in env["keys"] if k["kind"] == "verification_public")
        config = SemanticActionPipelineConfig(tamarin=tamarin, artifact_dir=out / "canonical-runs",
            rule_seal_timeout_seconds=60, static_timeout_seconds=60, proof_timeout_seconds=60,
            derivation_check_timeout_seconds=10, proof_store_dir=out / "proof-store", max_attempts_per_lemma=1)
        results = {}
        for name, candidate in (("correct", plan), ("wrong-key", bad)):
            results[name] = run_semantic_action_pipeline(run_id=name, requirement_environment=env,
                semantic_action_plan=candidate, config=config)
            print(name, results[name]["status"], flush=True)
        save(out / "real-verification.json", results)
    print(out, flush=True)


if __name__ == "__main__":
    main()
