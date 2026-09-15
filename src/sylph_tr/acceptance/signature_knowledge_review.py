"""Independent replay of the bounded signature knowledge witness.

No synthesis or lowering functions are called. This validates an honest-path
construction certificate and its observable action projection, not adversarial
trace semantics, state refinement, or optimality of the search.
"""

from copy import deepcopy
from typing import Any, Mapping

from sylph_tr.hashing import canonical_sha256
from sylph_tr.generation.planning.semantic_action_plan import SemanticActionError


def reviewed_transcript_tree(environment, root):
    """Interpret declared tuple trees, rejecting cycles and unbounded expansion.

    This does not call the generator and does not treat equal leaf sets as
    equal messages: the returned tuple preserves grouping and field order.
    """
    relations = environment["semantic_relations"]["transcripts"]
    types = {row["id"]: row["type"]["kind"] for row in environment["values"]}
    visited_nodes = 0
    def visit(ref, ancestors):
        nonlocal visited_nodes
        visited_nodes += 1
        if visited_nodes > 64 or ref in ancestors or ref not in types:
            raise SemanticActionError("fidelity.transcript_tree_invalid", "transcripts", "cyclic, unknown or oversized transcript")
        if types[ref] != "Transcript":
            return ref
        children = relations.get(ref)
        if not isinstance(children, list) or len(children) < 2:
            raise SemanticActionError("fidelity.transcript_tree_invalid", "transcripts", "missing tuple constructor")
        return tuple(visit(child, ancestors | {ref}) for child in children)
    return visit(root, set())


def reviewed_signature_components(goal, environment) -> list[str]:
    """Validate a candidate's field choice without trusting its search metadata."""
    has_challenge = any(row["id"] == "HostSignatureChallenge" for row in environment["values"])
    if goal["injective"] and not has_challenge:
        raise SemanticActionError("fidelity.missing_freshness", "values", "injective goal requires protocol freshness in this grammar")
    required = ["HostSignerIdentity", "HostVerifierIdentity", *goal["agreement_fields"],
                *(["HostSignatureChallenge"] if has_challenge else [])]
    tree = reviewed_transcript_tree(environment, "HostSignatureTranscript")
    components = []
    def flatten(node):
        if isinstance(node, tuple):
            for child in node:
                flatten(child)
        else:
            components.append(node)
    flatten(tree)
    optional = {row["value_id"] for row in goal["inputs"]} - set(goal["agreement_fields"])
    if (not isinstance(components, list) or any(not isinstance(ref, str) for ref in components)
            or not set(required) <= set(components)
            or not set(components) <= set(required) | optional
            or len(components) != len(set(components))):
        raise SemanticActionError("fidelity.signature_fields_invalid", "transcripts",
                                  "signature must retain every required binding and only add declared optional inputs")
    return list(components)


def review_signature_state_carry(environment, plan) -> dict[str, Any]:
    """Conservative liveness check for the current single-continuation grammar.

    Initial facts are not exempt: rereading a persistent Initial fact in a later
    rule can select another instance. Values already chosen and used later must
    travel with the continuation. This is not a general state refinement proof.
    """
    messages = {row["id"]: row for row in environment["messages"]}
    events = {row["id"]: row for row in environment["events"]}
    states = {row["id"]: row for row in environment["states"]}
    globally_reusable = {row["id"] for row in environment["values"] if row["public"]}
    globally_reusable.update(row["id"] for row in environment["keys"])
    known = {row["id"]: set(row["initial_values"]) for row in environment["roles"]}
    operations = [{**op, "role": step["role"], "step_index": step_index}
                  for step_index, step in enumerate(plan["steps"]) for op in step["operations"]]

    def required(op):
        kind = op["kind"]
        if kind == "send_message":
            return set(messages[op["message_id"]]["fields"])
        if kind == "build_transcript":
            return set(op["components"])
        if kind in {"emit_running", "emit_commit", "emit_secret"}:
            return set(events[op["event_id"]]["arguments"])
        return {op[key] for key in ("key_ref", "message_ref", "signature_ref", "left_ref", "right_ref",
                                    "transcript_ref", "identity_ref", "context_ref", "public_key_ref") if key in op}

    records = []
    for index, op in enumerate(operations):
        role, kind = op["role"], op["kind"]
        if kind == "create_state":
            # A state carries values across rule boundaries, not across the
            # textual operations within the same atomic rule (e.g. its send).
            later_reads = set().union(*(required(later) for later in operations[index + 1:]
                                       if later["role"] == role and later["step_index"] > op["step_index"]))
            needed = (known[role] & later_reads) - globally_reusable
            state = states[op["state_id"]]
            missing = needed - set(state["fields"])
            records.append({"state_id": op["state_id"], "required_carry": sorted(needed),
                            "missing": sorted(missing), "owner_preserved": state["owner"] == role
                            and state["access_roles"] == [role]})
        elif kind == "receive_message":
            known[role].update(messages[op["message_id"]]["fields"])
        elif kind in {"consume_state", "read_state", "read_persistent_state"}:
            known[role].update(states[op["state_id"]]["fields"])
        elif kind == "fresh_value":
            known[role].add(op["value_ref"])
        elif "output_ref" in op:
            known[role].add(op["output_ref"])
    return {"passed": all(not row["missing"] and row["owner_preserved"] for row in records),
            "states": records, "scope": "conservative_single_continuation_live_value_carry"}


def review_signature_knowledge_witness(goal, environment, plan, witness) -> dict[str, Any]:
    def fail(message):
        raise SemanticActionError("fidelity.knowledge_witness_invalid", "knowledge_plan", message)

    if not isinstance(witness, Mapping) or not isinstance(witness.get("actions"), list):
        fail("expected a witness with an action array")
    signer, verifier = goal["signer"], goal["verifier"]
    challenge, transcript, local, signature, verified = (
        "HostSignatureChallenge", "HostSignatureTranscript", "HostSignatureLocalReconstruction",
        "HostSignatureEvidence", "HostSignatureVerified",
    )
    components = reviewed_signature_components(goal, environment)
    if reviewed_transcript_tree(environment, transcript) != reviewed_transcript_tree(environment, local):
        fail("local reconstruction has a different tuple tree from the signed message")
    keys = {row["kind"]: row["id"] for row in environment["keys"]}
    private, public_key = keys["signing_private"], keys["verification_public"]
    challenge_value = next((row for row in environment["values"] if row["id"] == challenge), None)
    challenge_owner = challenge_value["creator"] if challenge_value is not None else None
    if ((challenge_value is not None and (challenge_owner not in {signer, verifier} or not goal["freshness_allowed"]))
            or (challenge_owner != verifier and goal["before_challenge"])):
        fail("challenge origin or cross-role prechallenge ordering is unsupported")
    knowledge = {role: {"HostSignerIdentity", "HostVerifierIdentity"} for role in (signer, verifier)}
    knowledge[signer].add(private)
    knowledge[verifier].add(public_key)
    for row in goal["inputs"]:
        owners = (signer, verifier) if row["source"] == "public" else (row["source_role"],)
        for owner in owners:
            knowledge[owner].add(row["value_id"])
    # Reconstruct provenance from evaluator policy and actual actions. Never
    # import the search frontier implementation or trust its reported sources.
    sources = {role: {ref: {"source": "initial_knowledge", "action_index": None}
                      for ref in refs} for role, refs in knowledge.items()}
    verified_facts = {role: set() for role in knowledge}
    emitted_events = {role: set() for role in knowledge}
    # Primitive preconditions are evaluator policy, never supplied by the witness.
    rules = {
        "fresh": (challenge_owner, goal["before_challenge"], [challenge]),
        "construct_transcript": (signer, components, [transcript]),
        "sign": (signer, [transcript, private], [signature]),
        "reconstruct_transcript": (verifier, components, [local]),
        "verify_signature": (verifier, [local, transcript, signature, public_key], [verified]),
    }
    if challenge_value is None:
        rules.pop("fresh")
    agreement_id = "HostInjectiveAgreement" if goal["injective"] else "HostNoninjectiveAgreement"
    event_arguments = ["HostSignerIdentity", "HostVerifierIdentity", *goal["agreement_fields"],
                       *([challenge] if goal["injective"] else [])]
    rules["emit_running"] = (signer, [signature, *event_arguments], [agreement_id + "Running"])
    rules["emit_commit"] = (verifier, [verified, *event_arguments], [agreement_id + "Commit"])
    expansions = {
        "fresh": [{"kind": "fresh_value", "value_ref": challenge}],
        "construct_transcript": [{"kind": "build_transcript", "output_ref": transcript, "components": components}],
        "sign": [
            {"kind": "sign_registered", "key_ref": private, "message_ref": transcript, "output_ref": signature},
        ],
        "emit_running": [{"kind": "emit_running", "event_id": agreement_id + "Running"}],
        "emit_commit": [{"kind": "emit_commit", "event_id": agreement_id + "Commit"}],
        "reconstruct_transcript": [{"kind": "build_transcript", "output_ref": local, "components": components}],
        "verify_signature": [
            {"kind": "compare_bound_field", "left_ref": local, "right_ref": transcript},
            {"kind": "verify_registered_signature", "key_ref": public_key, "message_ref": local,
             "signature_ref": signature, "output_ref": verified},
        ],
    }
    advertised = next((row for row in environment["values"] if row["id"] == "HostSignaturePublicKey"), None)
    if advertised is not None:
        if advertised != {"id": "HostSignaturePublicKey", "type": {"kind": "VerificationKey", "owner": signer}, "creator": None, "public": False}:
            fail("advertised public key must be a non-initial derived value of the signer")
        if any(advertised["id"] in row["initial_values"] for row in environment["roles"]):
            fail("advertised key was not derived by the witness")
        rules["derive_public_key"] = (signer, [private], [advertised["id"]])
        rules["verify_signature"] = (verifier, [local, transcript, signature, public_key, advertised["id"]], [verified])
        expansions["derive_public_key"] = [{"kind": "derive_public_key", "key_ref": private, "output_ref": advertised["id"]}]
        expansions["verify_signature"][1]["public_key_ref"] = advertised["id"]
    # Independently enumerate the declared constructor trees. Distinct staged
    # bindings may use the same primitive more than once; replay keys bind each
    # primitive to its actual role and output, rather than a bare operator name.
    for operator in ("construct_transcript", "reconstruct_transcript"):
        rules.pop(operator)
        expansions.pop(operator)
    keyed_rules = {(operator, role, produces[0]): (role, requires, produces)
                   for operator, (role, requires, produces) in rules.items()}
    keyed_expansions = {(operator, rule[0], rule[2][0]): expansions[operator] for operator, rule in rules.items()}
    relations = environment["semantic_relations"]["transcripts"]
    types = {row["id"]: row["type"]["kind"] for row in environment["values"]}
    for role, root, builder in ((signer, transcript, "construct_transcript"), (verifier, local, "reconstruct_transcript")):
        reached = set()
        def constructor(ref):
            if ref in reached:
                return
            reached.add(ref)
            inputs = relations[ref]
            nested = [child for child in inputs if types[child] == "Transcript"]
            if nested:
                if len(inputs) != 2 or nested != [inputs[0]]:
                    fail("only left-prefix binary binding is supported in the staged grammar")
                constructor(inputs[0])
                if types[inputs[1]] == "Agent":
                    operator, field = "bind_identity", "identity_ref"
                elif types[inputs[1]] in {"Request", "Payload", "SessionId"}:
                    operator, field = "bind_context", "context_ref"
                else:
                    fail("invalid binding input type")
                expansion = {"kind": operator, "transcript_ref": inputs[0], field: inputs[1], "output_ref": ref}
            else:
                operator = builder
                expansion = {"kind": "build_transcript", "output_ref": ref, "components": list(inputs)}
            key = (operator, role, ref)
            keyed_rules[key] = (role, list(inputs), [ref])
            keyed_expansions[key] = [expansion]
        constructor(root)
    rules, expansions = keyed_rules, keyed_expansions
    operations = [{**op, "role": step["role"]} for step in plan["steps"] for op in step["operations"]]
    sends = [op for op in operations if op["kind"] == "send_message"]
    declarations = {row["id"]: row for row in environment["messages"]}
    messages, expected_operations = [], []
    fired, fired_rules, derivation_ids = set(), set(), set()
    notified = False
    transferable = {ref for ref in components if ref not in {"HostSignerIdentity", "HostVerifierIdentity"}} | {transcript, signature}
    if advertised is not None:
        transferable.add(advertised["id"])
    for action_index, action in enumerate(witness["actions"]):
        if not isinstance(action, Mapping):
            fail("each action must be an object")
        if action.get("kind") == "derive":
            if set(action) != {"kind", "derivation_id", "operator", "role", "requires", "produces"}:
                fail("unknown derivation fields")
            operator = action["operator"]
            outputs = action.get("produces")
            if not isinstance(outputs, list) or len(outputs) != 1 or not isinstance(outputs[0], str):
                fail("expected exactly one typed derivation output")
            key = (operator, action.get("role"), outputs[0])
            if key not in rules or key in fired_rules:
                fail("unsupported or repeated derivation")
            role, requires, produces = rules[key]
            if action["role"] != role or action["requires"] != requires or action["produces"] != produces:
                fail("primitive ports differ from frozen goal policy")
            if not set(requires) <= knowledge[role]:
                fail("derivation consumes unavailable knowledge")
            identifier = action["derivation_id"]
            if not isinstance(identifier, str) or not identifier or identifier in derivation_ids:
                fail("derivation identifiers must be unique")
            derivation_ids.add(identifier)
            fired.add(operator)
            fired_rules.add(key)
            knowledge[role].update(produces)
            if operator in {"emit_running", "emit_commit"}:
                emitted_events[role].update(produces)
            else:
                if operator == "verify_signature":
                    verified_facts[role].update(produces)
                source = ("freshly_generated" if operator == "fresh" else
                          "cryptographically_derived" if operator in {"sign", "verify_signature", "derive_public_key"}
                          else "deterministically_derived")
                for ref in produces:
                    sources[role].setdefault(ref, {"source": source, "action_index": action_index,
                                                  "operator": operator, "inputs": list(requires)})
            expected_operations.extend({**op, "role": role} for op in expansions[key])
        elif action.get("kind") == "transfer":
            if set(action) not in ({"kind", "sender", "receiver", "fields"},
                                   {"kind", "sender", "receiver", "fields", "satisfies_delivery"}):
                fail("unknown transfer fields")
            sender, receiver, fields = action["sender"], action["receiver"], action["fields"]
            if sender not in knowledge or receiver not in knowledge or sender == receiver:
                fail("invalid transfer endpoints")
            if not isinstance(fields, list) or not fields or any(not isinstance(ref, str) for ref in fields):
                fail("invalid transfer fields")
            if len(set(fields)) != len(fields) or not set(fields) <= transferable & knowledge[sender]:
                fail("transfer contains unavailable or forbidden values")
            notification_ref = challenge if challenge_value is not None else transcript
            notification = (sender == verifier and receiver == signer and notification_ref in fields
                            and "emit_commit" in fired)
            if "satisfies_delivery" in action and (
                action["satisfies_delivery"] != "notification" or not goal["confirmation_required"] or not notification
            ):
                fail("false notification assertion")
            notified |= notification
            if len(messages) >= len(sends):
                fail("witness contains extra transfers")
            message_id = sends[len(messages)]["message_id"]
            message = {"sender": sender, "receiver": receiver, "fields": fields}
            if declarations[message_id] != {"id": message_id, **message}:
                fail("transfer differs from actual message declaration")
            messages.append(message)
            for ref in fields:
                sources[receiver].setdefault(ref, {"source": "received_from_network",
                    "action_index": action_index, "sender": sender,
                    "sender_source": deepcopy(sources[sender][ref])})
            knowledge[receiver].update(fields)
            expected_operations.extend([
                {"kind": "send_message", "message_id": message_id, "role": sender},
                {"kind": "receive_message", "message_id": message_id, "role": receiver},
            ])
        else:
            fail("unknown action kind")
    if fired_rules != set(rules) or (goal["confirmation_required"] and not notified):
        fail("required derivations or notification are missing")
    projected = [op for op in operations if op["kind"] not in {"create_state", "consume_state", "read_state", "read_persistent_state", "terminate"}]
    if projected != expected_operations:
        fail("knowledge witness does not correspond to the action plan")
    if witness.get("messages") != messages or len(messages) > goal["max_messages"]:
        fail("message record or budget mismatch")
    if witness.get("final_knowledge") != {role: sorted(refs) for role, refs in knowledge.items()}:
        fail("final knowledge is not the replay result")
    value_types = {row["id"]: row["type"]["kind"] for row in environment["values"]}
    value_owners = {row["id"]: owner for row in environment["values"]
                    if (owner := row.get("creator") or row["type"].get("signer") or row["type"].get("owner"))}
    for row in environment["keys"]:
        value_types[row["id"]] = "SigningKey" if row["kind"] == "signing_private" else "VerificationKey"
        value_owners[row["id"]] = row["owner"]
    value_owners[verified] = verifier
    for suffix, kind, owner in (("Running", "RunningEvent", signer), ("Commit", "CommitEvent", verifier)):
        value_types[agreement_id + suffix] = kind
        value_owners[agreement_id + suffix] = owner
    expected_frontier = {
        "schema_version": "sylph-tr.typed-knowledge-frontier/1",
        "role_knowledge": {role: sorted(refs - verified_facts[role] - emitted_events[role])
                           for role, refs in knowledge.items()},
        "verified_evidence": {role: sorted(refs) for role, refs in verified_facts.items()},
        "emitted_events": {role: sorted(refs) for role, refs in emitted_events.items()},
        "value_types": value_types, "value_owners": value_owners, "value_sources": sources,
        "proof_authority": "none", "lifecycle_scope": "monotone_planning_facts_not_linear_session_state",
    }
    # Canonical JSON equality also distinguishes boolean/number substitutions.
    if canonical_sha256(witness.get("typed_frontier")) != canonical_sha256(expected_frontier):
        fail("typed frontier differs from independent action replay")
    cost = {"messages": len(messages), "fields": sum(len(row["fields"]) for row in messages)}
    if witness.get("cost") != cost or witness.get("witness_sha256") != canonical_sha256(witness["actions"]):
        fail("cost or action hash mismatch")
    if witness.get("found") is not True or witness.get("status") != "witness_found" or witness.get("proof_authority") != "none":
        fail("invalid witness outcome or proof authority")
    return {"replayed": True, "typed_frontier_replayed": True, "action_projection_matches": True, "cost": cost,
            "advertised_public_key_pinned": advertised is not None,
            "witness_sha256": canonical_sha256(witness["actions"]),
            "scope": "honest_path_knowledge_and_nonstate_action_projection_only"}
