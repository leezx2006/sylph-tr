"""Rebuild synthetic contract examples; no LLM, prover, or training invocation."""
from copy import deepcopy
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.requirements.layer1_schema import FIELDS, MODULE_BUCKETS, STRUCTURE_VERSION
from sylph_tr.requirements.requirement_outline import build_outline, resolve_outline
from sylph_tr.requirements.layer2_input import build_layer2_input
from sylph_tr.requirements.layer2_outcome import response_contract
from sylph_tr.generation.planning.semantic_action_plan import semantic_action_plan_contract, semantic_action_plan_patch_contract
from sylph_tr.generation.planning.semantic_action_context import public_requirement_environment
from sylph_tr.training import build_manifest, export_sft_rows, validate_dataset


def _known(value):
    return {"status": "specified", "value": value, "question": ""}


def make_bundle(*, missing_trust=False):
    paragraphs = {
        "participants": "Alice is the signer and Bob is the verifier. Their public identities are alice_id and bob_id. Object identifiers have protocol scope.",
        "cryptography": "Bob creates a fresh challenge. Alice and Bob each build auth_transcript as the ordered tuple (alice_id, bob_id, challenge). Alice signs auth_transcript with alice_sk, producing alice_signature. Bob checks alice_signature over the same auth_transcript with alice_pk, producing verified_auth.",
        "initial_trust": "Alice owns the uncompromised signing private key alice_sk, initialized at most once. Only Alice knows this private key. Its paired verification public key is alice_pk. Both roles initially know the public identities. " + (
            "The source does not state how Bob authenticates alice_pk." if missing_trust else
            "Before the protocol starts, Bob obtains Alice's authentic alice_pk from the trusted registration infrastructure; this is an explicit model assumption."),
        "interaction": "Bob sends ChallengeMessage containing challenge to Alice. Alice then sends AuthenticationMessage containing only alice_signature to Bob. Bob verifies the signature before accepting; failed verification does not accept. Repeated execution policy is not specified.",
        "state_and_threat": "Bob creates the noninitial linear PendingChallenge state containing challenge when issuing the challenge, and consumes it on acceptance. The network attacker may intercept, replay and construct messages. Signing keys remain uncompromised.",
        "goals": "Alice emits AliceRunning before sending her response. Bob emits BobCommit only after verified_auth. These events carry alice_id, bob_id, challenge and auth_transcript. The stated goal is noninjective agreement by Bob with Alice on these data, under the uncompromised-key assumption. No injectivity claim is made.",
    }
    source = "\n".join(paragraphs.values())

    def evidence(module):
        quote = paragraphs[module]
        start = source.index(quote)
        return {"document_id": "original", "kind": "original_explicit", "spans": [{"start": start, "end": start + len(quote), "quote": quote}]}

    structure = {"schema_version": STRUCTURE_VERSION, "objects": [],
                 "modules": {m: {b: [] for b in buckets} for m, buckets in MODULE_BUCKETS.items()}, "relations": [], "statements": []}
    for kind, module, ids in (
        ("role", "participants", ["Alice", "Bob"]),
        ("data", "participants", ["alice_id", "bob_id"]),
        ("data", "cryptography", ["challenge", "auth_transcript", "alice_signature", "verified_auth"]),
        ("key", "initial_trust", ["alice_sk", "alice_pk"]),
        ("message", "interaction", ["ChallengeMessage", "AuthenticationMessage"]),
        ("state", "state_and_threat", ["PendingChallenge"]),
    ):
        for identity in ids:
            structure["objects"].append({"id": identity, "kind": kind, "name": identity, "aliases": [],
                                          "scope": _known("protocol"), "source": evidence(module)})

    def fact(module, bucket, fact_id, kind, **values):
        fields = {name: {"status": "not_stated", "value": None, "question": f"The source does not specify {name}."} for name in FIELDS[kind]}
        fields.update({name: _known(value) for name, value in values.items()})
        structure["modules"][module][bucket].append({"id": fact_id, "kind": kind, "fields": fields, "source": evidence(module)})

    for role, duty, identity in (("Alice", "signer", "alice_id"), ("Bob", "verifier", "bob_id")):
        fact("participants", "facts", "role_" + role, "participant", role=role, duties=duty, identity=identity)
        fact("initial_trust", "facts", "initial_" + role, "knowledge", holder=role, values=["alice_id", "bob_id"], when="initial", acquisition="public")
    fact("initial_trust", "facts", "signing_key", "key", key="alice_sk", owners=["Alice"], knowers=["Alice"], knowers_complete=True,
         uses=["sign"], key_kind="signing_private", acquisition="initial", paired_with="alice_pk")
    trust = {} if missing_trust else {"trust_basis": "trusted registration infrastructure", "acquisition": "registered"}
    fact("initial_trust", "facts", "verification_key", "key", key="alice_pk", owners=["Alice"], uses=["verify_signature"],
         key_kind="verification_public", paired_with="alice_sk", **trust)
    if not missing_trust:
        fact("initial_trust", "facts", "bob_has_verification_key", "knowledge", holder="Bob", values=["alice_pk"],
             when="initial", acquisition="registered")
    fact("cryptography", "facts", "fresh_challenge", "operation", primitive="fresh", actor="Bob", inputs=[], outputs=["challenge"], scope="protocol")
    for role in ("Alice", "Bob"):
        fact("cryptography", "facts", "tuple_" + role, "operation", primitive="build_transcript", actor=role,
             inputs=["alice_id", "bob_id", "challenge"], outputs=["auth_transcript"], composition="ordered tuple", scope="protocol")
    fact("cryptography", "facts", "sign_auth", "operation", primitive="sign", actor="Alice", inputs=["auth_transcript"], key="alice_sk",
         outputs=["alice_signature"], binds=["auth_transcript"], scope="protocol")
    fact("cryptography", "facts", "verify_auth", "operation", primitive="verify_signature", actor="Bob", inputs=["auth_transcript", "alice_signature"],
         key="alice_pk", outputs=["verified_auth"], binds=["auth_transcript"], scope="protocol")
    fact("interaction", "facts", "challenge_message", "message", message="ChallengeMessage", sender="Bob", receiver="Alice", contents=["challenge"], scope="protocol")
    fact("interaction", "facts", "auth_message", "message", message="AuthenticationMessage", sender="Alice", receiver="Bob", contents=["alice_signature"],
         checks=["verify_auth"], on_success="accept", on_failure="do not accept", scope="protocol")
    fact("state_and_threat", "state_facts", "pending", "state", state="PendingChallenge", owner="Bob", lifecycle="linear", initial=False,
         contents=["challenge"], scope="protocol")
    fact("state_and_threat", "state_facts", "consume_pending", "state_access", state="PendingChallenge", actor="Bob", access="consume", execution_scope="protocol")
    fact("state_and_threat", "threat_facts", "network_threat", "threat", capabilities=["intercept", "replay", "construct messages"],
         conditions="signing keys uncompromised", scope="protocol")
    fact("goals", "functional_facts", "accept", "function", subject="Bob", peer="Alice", behavior="emit BobCommit", when="after verified_auth",
         data=["alice_id", "bob_id", "challenge", "auth_transcript"])
    fact("goals", "security_facts", "agreement", "security", property="noninjective_agreement", subject="Bob", peer="Alice",
         data=["alice_id", "bob_id", "challenge", "auth_transcript"], when="BobCommit", threats=["network_threat"])
    for identity, kind, before, after, module in (
        ("message_order", "before", "challenge_message", "auth_message", "interaction"),
        ("accept_order", "before", "verify_auth", "accept", "goals"),
        ("signature_binding", "verifies", "verify_auth", "sign_auth", "cryptography"),
    ):
        structure["relations"].append({"id": identity, "kind": kind, "from_id": before, "to_id": after, "source": evidence(module)})
    for module, buckets in structure["modules"].items():
        structure["statements"].append({"id": "statement_" + module, "source": evidence(module),
            "fact_ids": [f["id"] for rows in buckets.values() for f in rows], "status": "mapped", "note": "Synthetic example; independent fidelity review is pending."})
    sections = {m: {"text": text, "quotes": [text], "question": ""} for m, text in paragraphs.items()}
    draft = build_outline({"intent": "extract_protocol_requirements", "natural_language": source, "protocol_id": "SignedChallenge",
                           "task_mode": "synthesize_new", "provider": "codex_app_cli", "confirm_model_calls": True},
                          {"sections": sections, "structure": structure})
    reply = {"draft_sha256": draft["draft_sha256"], "confirmed": True, "sections": {m: {"text": row["text"], "retain_unknown": False} for m, row in sections.items()},
             "structure_review": {"decisions": [], "supplements": []}}
    return resolve_outline(draft, reply)["generation_input"]["layer1_output"]


def build_samples():
    base = ROOT / "examples/bounded-signature-v1/normal"
    environment = json.loads((base / "requirement.json").read_text(encoding="utf-8"))
    plan = json.loads((base / "plan.json").read_text(encoding="utf-8"))
    rows = []
    for task in ("SemanticPlanGenerate", "SemanticPlanRepair", "SemanticPlanClarify"):
        bundle = make_bundle(missing_trust=task == "SemanticPlanClarify")
        contract = semantic_action_plan_contract(environment)
        output, candidate = deepcopy(plan), None
        if task == "SemanticPlanRepair":
            bad = deepcopy(plan)
            step = next(s for s in bad["steps"] if s["step_id"] == "AliceResponse")
            original = deepcopy(step["operations"])
            next(o for o in step["operations"] if o["kind"] == "sign_registered")["key_ref"] = "alice_pk"
            contract = semantic_action_plan_patch_contract(environment, failed_step_id="AliceResponse", role="Alice")
            output = {"schema_version": "sylph-tr.semantic-action-plan-patch/1.0", "protocol_id": "SignedChallenge", "step_id": "AliceResponse", "operations": original}
            candidate = {"candidate": bad, "public_diagnostics": [{"code": "key.kind", "path": "steps[1].operations[2]"}],
                         "dependencies": {}, "modification_scope": {"kind": "replace_step_operations", "step_id": "AliceResponse"}}
        if task == "SemanticPlanClarify":
            output = {"status": "needs_clarification", "items": [{"target": {"kind": "field", "id": "verification_key", "field": "trust_basis"},
                                                                   "reason": "What authenticates Bob's copy of Alice's verification key?"}]}
        task_context = {"protocol_id": bundle["binding"]["protocol_id"], "instruction": {
            "SemanticPlanGenerate": "Produce a complete source-bound Semantic Action Plan under the host operation contract.",
            "SemanticPlanRepair": "Replace only the operations of the authorized failed step; preserve every other step.",
            "SemanticPlanClarify": "Locate the missing source field and return a clarification result, not a guessed plan.",
        }[task]}
        packet = build_layer2_input(bundle, operation_contract=response_contract(contract), retrieval_context={"status": "no_match", "evidence": []},
                                    candidate_context=candidate, environment_public=None if task == "SemanticPlanClarify" else public_requirement_environment(environment),
                                    task_context=task_context)
        rows.append({"id": "synthetic-" + task, "task": task, "split": "train", "protocol_family": "synthetic-signed-challenge",
            "source": {"uri": "fixture://layer1-structured-handoff/signed-challenge", "revision": "1", "license": "local-development-example",
                       "sha256": bundle["binding"]["source_sha256"]}, "instruction": "Model only the supplied source-bound requirements.",
            "input": packet, "output": output, "lineage": {"source_group": "synthetic-signed-challenge", "structure_group": "synthetic-signed-challenge", "parent_ids": []},
            "audit": {"layer1_input_kind": "synthetic_fixture", "annotation_status": "test_fixture_only", "validation_environment": environment,
                      "limitations": "Hand-authored input for contract tests, not an independently certified correct interpretation or a real protocol dataset."}})
    return rows


if __name__ == "__main__":
    directory = Path(__file__).resolve().parent
    samples = build_samples()
    report = validate_dataset(samples)
    if not report["passed"]:
        raise SystemExit(json.dumps(report, ensure_ascii=False, indent=2))
    for name, rows in (("samples.jsonl", samples), ("sft.jsonl", export_sft_rows(samples))):
        (directory / name).write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows), encoding="utf-8")
    (directory / "manifest.json").write_text(json.dumps(build_manifest(samples, report), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"sample_count": len(samples), "validation_passed": report["passed"], "real_protocol_evaluation": False}))
