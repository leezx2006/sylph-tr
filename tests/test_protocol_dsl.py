import copy
import hashlib
import json
import unittest

from sylph_tr.generation import (
    compile_protocol_dsl,
    apply_dsl_repair,
    apply_protocol_dsl_patch,
    enumerate_dsl_repairs,
    protocol_dsl_patch_contract,
    protocol_ir_projection,
    validate_protocol_dsl,
    validate_protocol_intent,
    normalize_protocol_dsl_representation,
)
from sylph_tr.obligations import dsl_generation_constraint_report


def var(name: str, term_type: str) -> dict:
    return {"kind": "variable", "name": name, "type": term_type}


def agent(role: str) -> dict:
    return {"kind": "agent", "role": role}


def pair(*items: dict) -> dict:
    return {"kind": "tuple", "items": list(items)}


def challenge_response() -> dict:
    return {
        "schema_version": "1.0",
        "protocol_id": "MutualChallenge",
        "roles": [
            {"id": "Alice", "initial_knowledge": []},
            {"id": "Bob", "initial_knowledge": []},
        ],
        "terms": [
            {"id": "Na", "type": "nonce", "owner": "Alice"},
            {"id": "Nb", "type": "nonce", "owner": "Bob"},
        ],
        "long_term_keys": [],
        "shared_keys": [],
        "states": [
            {
                "id": "AliceWaiting",
                "owner": "Alice",
                "persistent": False,
                "initial": False,
                "fields": [{"name": "Na", "type": "nonce"}],
            }
        ],
        "transitions": [
            {
                "id": "alice_challenge",
                "role": "Alice",
                "pre_state": None,
                "receive": None,
                "fresh": [{"name": "Na", "type": "nonce", "owner": "Alice"}],
                "requires_knowledge": [],
                "let_bindings": [],
                "send": pair(agent("Alice"), agent("Bob"), var("Na", "nonce")),
                "post_state": {"state": "AliceWaiting", "arguments": [var("Na", "nonce")]},
                "knowledge_effects": [{"term": "Na", "origin": "fresh"}],
                "emitted_actions": [
                    {"name": "SendChallenge", "arguments": [agent("Alice"), agent("Bob"), var("Na", "nonce")]}
                ],
            },
            {
                "id": "bob_response",
                "role": "Bob",
                "pre_state": None,
                "receive": pair(agent("Alice"), agent("Bob"), var("Na", "nonce")),
                "fresh": [{"name": "Nb", "type": "nonce", "owner": "Bob"}],
                "requires_knowledge": [],
                "let_bindings": [],
                "send": pair(var("Na", "nonce"), var("Nb", "nonce")),
                "post_state": None,
                "knowledge_effects": [
                    {"term": "Na", "origin": "received"},
                    {"term": "Nb", "origin": "fresh"},
                ],
                "emitted_actions": [
                    {"name": "SendResponse", "arguments": [agent("Bob"), agent("Alice"), var("Na", "nonce"), var("Nb", "nonce")]}
                ],
            },
            {
                "id": "alice_finish",
                "role": "Alice",
                "pre_state": {"state": "AliceWaiting", "arguments": [var("Na", "nonce")]},
                "receive": pair(var("Na", "nonce"), var("Nb", "nonce")),
                "fresh": [],
                "requires_knowledge": [],
                "let_bindings": [],
                "send": var("Nb", "nonce"),
                "post_state": None,
                "knowledge_effects": [{"term": "Nb", "origin": "received"}],
                "emitted_actions": [
                    {"name": "Complete", "arguments": [agent("Alice"), agent("Bob"), var("Na", "nonce"), var("Nb", "nonce")]}
                ],
            },
        ],
        "compromise_capabilities": [],
        "honest_trace": ["alice_challenge", "bob_response", "alice_finish"],
        "security_properties": [
            {
                "id": "executable",
                "kind": "exists_trace",
                "events": [
                    {"action": "SendChallenge", "arguments": [agent("Alice"), agent("Bob"), var("Na", "nonce")]},
                    {"action": "SendResponse", "arguments": [agent("Bob"), agent("Alice"), var("Na", "nonce"), var("Nb", "nonce")]},
                    {"action": "Complete", "arguments": [agent("Alice"), agent("Bob"), var("Na", "nonce"), var("Nb", "nonce")]},
                ],
                "compromise_exceptions": [],
            },
            {
                "id": "alice_authenticates_challenge",
                "kind": "noninjective_agreement",
                "events": [
                    {"action": "SendChallenge", "arguments": [agent("Alice"), agent("Bob"), var("Na", "nonce")]},
                    {"action": "Complete", "arguments": [agent("Alice"), agent("Bob"), var("Na", "nonce"), var("Nb", "nonce")]},
                ],
                "compromise_exceptions": [],
            },
        ],
        "ambiguities": [],
    }


def encrypted_protocol(mode: str) -> dict:
    dsl = challenge_response()
    dsl["protocol_id"] = mode.title().replace("_", "")
    dsl["states"] = []
    dsl["terms"] = [{"id": "M", "type": "message", "owner": "Alice"}]
    dsl["security_properties"] = [
        {
            "id": "executable",
            "kind": "exists_trace",
            "events": [
                {"action": "Sent", "arguments": [agent("Alice"), agent("Bob"), var("M", "message")]},
                {"action": "Delivered", "arguments": [agent("Alice"), agent("Bob"), var("M", "message")]},
            ],
            "compromise_exceptions": [],
        },
        {
            "id": "delivery_authentication",
            "kind": "noninjective_agreement",
            "events": [
                {"action": "Sent", "arguments": [agent("Alice"), agent("Bob"), var("M", "message")]},
                {"action": "Delivered", "arguments": [agent("Alice"), agent("Bob"), var("M", "message")]},
            ],
            "compromise_exceptions": [],
        },
    ]
    if mode == "symmetric":
        dsl["shared_keys"] = [{"id": "kab", "owners": ["Alice", "Bob"]}]
        key = {"kind": "shared_key", "key_id": "kab"}
        message = {"kind": "symmetric_encrypt", "message": var("M", "message"), "key": key}
        sender_required = ["kab"]
        receiver_required = ["kab"]
        receive = message
        receiver_bindings = []
    else:
        dsl["long_term_keys"] = [{"id": "bob_key", "owner": "Bob", "public": "pk_bob"}]
        if mode == "public_key":
            key = {"kind": "public_key", "key_id": "bob_key"}
            message = {"kind": "asymmetric_encrypt", "message": var("M", "message"), "key": key}
            sender_required = []
            receiver_required = ["bob_key"]
            receive = message
            receiver_bindings = []
        else:
            dsl["long_term_keys"] = [{"id": "alice_key", "owner": "Alice", "public": "pk_alice"}]
            key = {"kind": "long_term_private_key", "key_id": "alice_key"}
            signature = {"kind": "signature", "message": var("M", "message"), "key": key}
            message = pair(var("M", "message"), signature)
            dsl["terms"].append({"id": "Sig", "type": "signature", "owner": None})
            receive = pair(var("M", "message"), var("Sig", "signature"))
            sender_required = ["alice_key"]
            receiver_required = []
            receiver_bindings = [
                {
                    "name": "Valid",
                    "term": {
                        "kind": "signature_verify",
                        "signature": var("Sig", "signature"),
                        "message": var("M", "message"),
                        "key": {"kind": "public_key", "key_id": "alice_key"},
                    },
                }
            ]
    dsl["transitions"] = [
        {
            "id": "alice_send",
            "role": "Alice",
            "pre_state": None,
            "receive": None,
            "fresh": [{"name": "M", "type": "message", "owner": "Alice"}],
            "requires_knowledge": sender_required,
            "let_bindings": [],
            "send": message,
            "post_state": None,
            "knowledge_effects": [{"term": "M", "origin": "fresh"}],
            "emitted_actions": [
                {"name": "Sent", "arguments": [agent("Alice"), agent("Bob"), var("M", "message")]}
            ],
        },
        {
            "id": "bob_receive",
            "role": "Bob",
            "pre_state": None,
            "receive": receive,
            "fresh": [],
            "requires_knowledge": receiver_required,
            "let_bindings": receiver_bindings,
            "send": None,
            "post_state": None,
            "knowledge_effects": [{"term": "M", "origin": "received"}],
            "emitted_actions": [
                {"name": "Delivered", "arguments": [agent("Alice"), agent("Bob"), var("M", "message")]}
            ],
        },
    ]
    dsl["honest_trace"] = ["alice_send", "bob_receive"]
    if mode == "public_key":
        # Encryption provides confidentiality here; it does not authenticate
        # the sender, so an authentication lemma would correctly be false.
        dsl["security_properties"][1] = {
            "id": "message_secrecy",
            "kind": "secrecy",
            "events": [
                {"action": "Sent", "arguments": [agent("Alice"), agent("Bob"), var("M", "message")]}
            ],
            "secret": var("M", "message"),
            "compromise_exceptions": [],
        }
    return dsl


class ProtocolDslTests(unittest.TestCase):
    def test_prompt_metadata_is_stripped_but_other_unknown_top_level_fields_fail(self) -> None:
        candidate = challenge_response()
        candidate["concrete_term_examples"] = {"kind": "variable", "name": "ignored"}
        normalized, records = normalize_protocol_dsl_representation(candidate)
        self.assertNotIn("concrete_term_examples", normalized)
        self.assertIn("dsl.normalize.prompt_contract_metadata", {row["code"] for row in records})
        self.assertTrue(validate_protocol_dsl(normalized)["passed"])

        candidate = challenge_response()
        candidate["silently_ignored_semantics"] = {"disable_adversary": True}
        report = validate_protocol_dsl(candidate)
        self.assertFalse(report["passed"])
        self.assertIn(
            "dsl.unknown_top_level_field",
            {row["code"] for row in report["violations"]},
        )

    def test_explicit_crypto_shorthand_is_normalized_without_semantic_inference(self) -> None:
        dsl = encrypted_protocol("symmetric")
        canonical_send = dsl["transitions"][0]["send"]
        dsl["transitions"][0]["send"] = {
            "kind": "symmetric_encrypt",
            "key_id": "kab",
            "term": canonical_send["message"],
        }
        dsl["transitions"][1]["let_bindings"] = [{
            "name": "Plain",
            "kind": "symmetric_decrypt",
            "key_id": "kab",
            "term": var("M", "message"),
        }]

        normalized, changes = normalize_protocol_dsl_representation(dsl)

        self.assertEqual(normalized["transitions"][0]["send"], canonical_send)
        binding = normalized["transitions"][1]["let_bindings"][0]
        self.assertEqual(set(binding), {"name", "term"})
        self.assertEqual(binding["term"]["key"], {"kind": "shared_key", "key_id": "kab"})
        self.assertGreaterEqual(len(changes), 4)
        missing = copy.deepcopy(dsl)
        del missing["transitions"][0]["send"]["key_id"]
        unchanged, _ = normalize_protocol_dsl_representation(missing)
        self.assertNotIn("key", unchanged["transitions"][0]["send"])

    def test_unary_message_alias_is_normalized_to_canonical_term(self) -> None:
        dsl = challenge_response()
        dsl["transitions"][0]["send"] = {
            "kind": "hash",
            "message": var("Na", "nonce"),
        }

        normalized, changes = normalize_protocol_dsl_representation(dsl)

        self.assertEqual(
            normalized["transitions"][0]["send"],
            {"kind": "hash", "term": var("Na", "nonce")},
        )
        self.assertIn(
            "dsl.normalize.unary_term_message_alias",
            {row["code"] for row in changes},
        )
        self.assertNotIn(
            "dsl.term.object",
            {row["code"] for row in validate_protocol_dsl(normalized)["violations"]},
        )

    def test_requires_knowledge_term_object_fails_closed_without_exception(self) -> None:
        dsl = challenge_response()
        dsl["transitions"][0]["requires_knowledge"] = [
            {"kind": "agent", "role": "Alice"}
        ]

        report = validate_protocol_dsl(dsl)

        self.assertFalse(report["passed"])
        self.assertIn(
            "dsl.knowledge.identifier",
            {row["code"] for row in report["violations"]},
        )

    def test_receive_hash_cannot_bind_unknown_preimage(self) -> None:
        dsl = challenge_response()
        dsl["transitions"][1]["receive"] = {
            "kind": "hash",
            "term": var("Na", "nonce"),
        }

        report = validate_protocol_dsl(dsl)

        self.assertIn(
            "dsl.receive.noninvertible_binding",
            {row["code"] for row in report["violations"]},
        )

        already_bound = challenge_response()
        already_bound["transitions"][2]["receive"] = {
            "kind": "hash",
            "term": var("Na", "nonce"),
        }
        codes = {
            row["code"] for row in validate_protocol_dsl(already_bound)["violations"]
        }
        self.assertNotIn("dsl.receive.noninvertible_binding", codes)

    def test_same_rule_fresh_receive_conflict_is_rejected(self) -> None:
        dsl = challenge_response()
        dsl["transitions"][1]["fresh"] = [
            {"name": "Nb", "type": "nonce", "owner": "Bob"}
        ]
        dsl["transitions"][1]["receive"] = {
            "kind": "hash",
            "term": var("Nb", "nonce"),
        }

        report = validate_protocol_dsl(dsl)
        codes = {row["code"] for row in report["violations"]}

        self.assertIn("dsl.receive.fresh_conflict", codes)
        self.assertIn("dsl.receive.noninvertible_binding", codes)

    def test_dead_terminal_state_and_explicit_decryption_type_are_normalized(self) -> None:
        dsl = encrypted_protocol("symmetric")
        dsl["states"] = [{
            "id": "DeadTerminal", "owner": "Bob", "persistent": False,
            "initial": False, "fields": [],
        }]
        dsl["transitions"][1]["post_state"] = {"state": "DeadTerminal", "arguments": []}
        dsl["transitions"][1]["receive"] = var("Cipher", "ciphertext")
        dsl["transitions"][1]["let_bindings"] = [{
            "name": "Plain",
            "term": {
                "kind": "symmetric_decrypt",
                "message": var("Cipher", "ciphertext"),
                "key": {"kind": "shared_key", "key_id": "kab"},
            },
        }]
        dsl["transitions"][1]["emitted_actions"][0]["arguments"][-1] = var("Plain", "message")

        normalized, changes = normalize_protocol_dsl_representation(dsl)
        report = validate_protocol_dsl(normalized)

        self.assertIsNone(normalized["transitions"][1]["post_state"])
        self.assertFalse(normalized["states"])
        self.assertTrue(any(row["code"] == "dsl.normalize.unobservable_terminal_state" for row in changes))
        self.assertNotIn("dsl.variable_type", {row["code"] for row in report["violations"]})

    def test_typed_role_variable_aliases_are_canonicalized_without_relaxing_scope(self) -> None:
        dsl = challenge_response()

        def rewrite(value):
            if isinstance(value, list):
                for child in value:
                    rewrite(child)
            elif isinstance(value, dict):
                if value.get("kind") == "agent":
                    role = value.pop("role")
                    value.update({"kind": "variable", "name": role, "type": "agent"})
                else:
                    for child in value.values():
                        rewrite(child)

        rewrite(dsl)
        report = validate_protocol_dsl(dsl)
        self.assertTrue(report["passed"], report["violations"])
        aliases = [
            row for row in report["normalizations"]
            if row["code"] == "dsl.role_variable_alias"
        ]
        self.assertTrue(aliases)
        self.assertEqual(
            report["protocol_dsl"]["transitions"][0]["send"]["items"][0],
            {"kind": "agent", "role": "Alice"},
        )

    def test_public_role_constants_are_valid_explicit_knowledge(self) -> None:
        dsl = challenge_response()
        for role in dsl["roles"]:
            role["initial_knowledge"] = ["Alice", "Bob"]
        for transition in dsl["transitions"]:
            transition["requires_knowledge"] = ["Alice", "Bob"]
        report = validate_protocol_dsl(dsl)
        self.assertTrue(report["passed"], report["violations"])
        compiled = compile_protocol_dsl(report["protocol_dsl"])
        self.assertIn("theory SylphTR_MutualChallenge", compiled["model_spthy"])

    def test_agent_name_alias_is_normalized_but_unknown_role_is_rejected(self) -> None:
        dsl = challenge_response()
        dsl["transitions"][0]["send"]["items"][0] = {
            "kind": "agent",
            "name": "Alice",
        }
        report = validate_protocol_dsl(dsl)
        self.assertTrue(report["passed"], report["violations"])
        self.assertTrue(
            any(row["code"] == "dsl.agent_name_alias" for row in report["normalizations"])
        )
        self.assertEqual(
            report["protocol_dsl"]["transitions"][0]["send"]["items"][0],
            {"kind": "agent", "role": "Alice"},
        )
        compile_protocol_dsl(report["protocol_dsl"])

        invalid = challenge_response()
        invalid["transitions"][0]["send"]["items"][0] = {
            "kind": "agent",
            "role": "Mallory",
        }
        codes = {row["code"] for row in validate_protocol_dsl(invalid)["violations"]}
        self.assertIn("dsl.agent.role", codes)

    def test_valid_dsl_compiles_without_llm_and_is_byte_deterministic(self) -> None:
        dsl = challenge_response()
        first = compile_protocol_dsl(dsl)
        reordered = json.loads(json.dumps(dsl, sort_keys=True))
        second = compile_protocol_dsl(reordered)
        self.assertEqual(first["model_spthy"], second["model_spthy"])
        self.assertEqual(first["model_sha256"], second["model_sha256"])
        self.assertEqual(first["compiler_report"]["artifact_binding"], second["compiler_report"]["artifact_binding"])
        self.assertFalse(first["compiler_report"]["llm_codegen"])
        changed = copy.deepcopy(dsl)
        changed["protocol_id"] = "ChangedProtocol"
        self.assertNotEqual(first["model_sha256"], compile_protocol_dsl(changed)["model_sha256"])
        self.assertEqual(first["model_sha256"], hashlib.sha256(first["model_spthy"].encode()).hexdigest())

    def test_actions_emitted_by_same_transition_share_trace_timepoint(self) -> None:
        dsl = challenge_response()
        dsl["transitions"][0]["emitted_actions"].append(
            {
                "name": "ChallengeStarted",
                "arguments": [agent("Alice"), agent("Bob"), var("Na", "nonce")],
            }
        )
        dsl["security_properties"][0]["events"].insert(
            1,
            {
                "action": "ChallengeStarted",
                "arguments": [agent("Alice"), agent("Bob"), var("Na", "nonce")],
            },
        )

        compiled = compile_protocol_dsl(dsl)
        source = compiled["model_spthy"]

        self.assertIn("SendChallenge('Alice', 'Bob', Na) @ #i", source)
        self.assertIn("ChallengeStarted('Alice', 'Bob', Na) @ #i", source)
        self.assertNotIn("#i < #i", source)

    def test_reversed_agreement_events_are_rejected_before_compilation(self) -> None:
        dsl = challenge_response()
        agreement = dsl["security_properties"][1]
        agreement["events"] = list(reversed(agreement["events"]))

        validation = validate_protocol_dsl(dsl)
        codes = {row["code"] for row in validation["violations"]}

        self.assertIn("dsl.property.event_order", codes)
        with self.assertRaisesRegex(ValueError, "validation failed"):
            compile_protocol_dsl(dsl)

    def test_unknown_variable_key_owner_and_crypto_type_are_rejected(self) -> None:
        unknown = challenge_response()
        unknown["transitions"][0]["send"]["items"][-1] = var("Missing", "nonce")
        codes = {row["code"] for row in validate_protocol_dsl(unknown)["violations"]}
        self.assertIn("dsl.unknown_variable", codes)
        self.assertIn("knowledge.unknown_term", codes)

        owner = encrypted_protocol("signature")
        owner["transitions"][0]["role"] = "Bob"
        codes = {row["code"] for row in validate_protocol_dsl(owner)["violations"]}
        self.assertIn("dsl.invalid_key_ownership", codes)

        wrong_type = encrypted_protocol("symmetric")
        wrong_type["transitions"][0]["send"]["key"] = {"kind": "public_key", "key_id": "missing"}
        codes = {row["code"] for row in validate_protocol_dsl(wrong_type)["violations"]}
        self.assertIn("dsl.invalid_crypto_operand_type", codes)

        missing_requirement = encrypted_protocol("symmetric")
        missing_requirement["transitions"][1]["requires_knowledge"] = []
        codes = {row["code"] for row in validate_protocol_dsl(missing_requirement)["violations"]}
        self.assertIn("dsl.knowledge.requirement_missing", codes)

        fresh_owner = challenge_response()
        fresh_owner["transitions"][0]["fresh"][0]["owner"] = "Bob"
        codes = {row["code"] for row in validate_protocol_dsl(fresh_owner)["violations"]}
        self.assertIn("dsl.fresh.owner", codes)

    def test_knowledge_flow_receive_binding_counterfactual(self) -> None:
        valid = challenge_response()
        self.assertTrue(validate_protocol_dsl(valid)["knowledge_flow"]["passed"])
        broken = copy.deepcopy(valid)
        broken["transitions"][2]["receive"] = var("Na", "nonce")
        codes = {row["code"] for row in validate_protocol_dsl(broken)["knowledge_flow"]["violations"]}
        self.assertIn("knowledge.unknown_term", codes)
        evidence = validate_protocol_dsl(valid)["knowledge_flow"]["records"]
        self.assertTrue(any(row.get("term") == "Nb" and row.get("used_at") for row in evidence))

    def test_lifecycle_payload_counterfactual_fails_before_tamarin(self) -> None:
        valid = challenge_response()
        self.assertTrue(validate_protocol_dsl(valid)["state_lifecycle"]["passed"])
        broken = copy.deepcopy(valid)
        broken["transitions"][0]["post_state"]["arguments"] = []
        report = validate_protocol_dsl(broken)
        codes = {row["code"] for row in report["violations"]}
        self.assertTrue({"dsl.state.arity", "lifecycle.dropped_future_variable"} & codes)
        with self.assertRaisesRegex(ValueError, "validation failed"):
            compile_protocol_dsl(broken)

    def test_cegis_machine_repair_closes_fixed_lifecycle_failure(self) -> None:
        broken = challenge_response()
        broken["transitions"][0]["post_state"]["arguments"] = []
        enumeration = enumerate_dsl_repairs(broken)
        self.assertEqual(len(enumeration["options"]), 1)
        self.assertTrue(enumeration["options"][0]["machine_unique"])
        repaired = apply_dsl_repair(broken, enumeration["options"][0])
        self.assertTrue(repaired["strictly_shrunk"])
        self.assertTrue(repaired["dsl_validation"]["passed"])
        self.assertIsNotNone(repaired["compiled"])

        invalid_owner = encrypted_protocol("signature")
        invalid_owner["transitions"][0]["role"] = "Bob"
        no_safe = enumerate_dsl_repairs(invalid_owner)
        self.assertEqual(no_safe["options"], [])
        self.assertEqual(no_safe["terminal_reason"], "upstream_ambiguity")

    def test_model_patch_is_hash_bound_structural_and_property_frozen(self) -> None:
        base = challenge_response()
        replacement = copy.deepcopy(base["transitions"][0])
        replacement["requires_knowledge"] = ["Alice"]
        patch = {
            "schema_version": "1.0",
            "base_dsl_sha256": hashlib.sha256(
                json.dumps(
                    base,
                    ensure_ascii=False,
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
            ).hexdigest(),
            "repair_template": "role_knowledge_flow",
            "operations": [
                {
                    "op": "replace_transition",
                    "target_id": replacement["id"],
                    "value": replacement,
                }
            ],
            "expected_failure_codes": ["authentication_failure"],
            "rationale": "Bind the transition to the role's declared public identity.",
        }

        self.assertEqual(protocol_dsl_patch_contract()["additionalProperties"], False)
        applied = apply_protocol_dsl_patch(
            base,
            patch,
            required_template="role_knowledge_flow",
        )
        self.assertTrue(applied["dsl_validation"]["passed"])
        self.assertTrue(applied["property_ast_frozen"])
        self.assertNotEqual(applied["base_dsl_sha256"], applied["result_dsl_sha256"])
        self.assertEqual(applied["typed_patch"], patch)
        self.assertEqual(len(applied["patch_signature"]), 64)

        drifted = copy.deepcopy(patch)
        drifted["base_dsl_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "base_dsl_sha256"):
            apply_protocol_dsl_patch(base, drifted)

    def test_model_patch_contract_has_no_property_mutation_operation(self) -> None:
        base = challenge_response()
        patch = {
            "schema_version": "1.0",
            "base_dsl_sha256": "0" * 64,
            "repair_template": "forbidden_property_change",
            "operations": [
                {
                    "op": "replace_security_property",
                    "target_id": base["security_properties"][0]["id"],
                    "value": base["security_properties"][0],
                }
            ],
            "expected_failure_codes": [],
            "rationale": "This operation must be rejected.",
        }
        with self.assertRaisesRegex(ValueError, "patch validation failed"):
            apply_protocol_dsl_patch(base, patch)

        leaked_full_dsl = {
            **patch,
            "operations": [
                {
                    "op": "set_honest_trace",
                    "value": list(base["honest_trace"]),
                }
            ],
            "protocol_dsl": base,
        }
        with self.assertRaisesRegex(ValueError, "patch validation failed"):
            apply_protocol_dsl_patch(base, leaked_full_dsl)

        no_change = {
            **patch,
            "base_dsl_sha256": hashlib.sha256(
                json.dumps(
                    base,
                    ensure_ascii=False,
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
            ).hexdigest(),
            "repair_template": "honest_trace_structure",
            "operations": [
                {
                    "op": "set_honest_trace",
                    "value": list(base["honest_trace"]),
                }
            ],
        }
        with self.assertRaisesRegex(ValueError, "no structural change"):
            apply_protocol_dsl_patch(base, no_change)

    def test_property_action_and_private_key_leak_are_rejected(self) -> None:
        missing_action = challenge_response()
        missing_action["transitions"][2]["emitted_actions"] = [
            {"name": "Different", "arguments": [agent("Alice"), agent("Bob"), var("Na", "nonce"), var("Nb", "nonce")]}
        ]
        codes = {row["code"] for row in validate_protocol_dsl(missing_action)["violations"]}
        self.assertIn("dsl.property.action_missing", codes)

        leak = encrypted_protocol("signature")
        leak["transitions"][0]["send"] = {"kind": "long_term_private_key", "key_id": "alice_key"}
        codes = {row["code"] for row in validate_protocol_dsl(leak)["violations"]}
        self.assertIn("dsl.private_key_network_leak", codes)

    def test_witness_receive_and_dead_state_counterfactuals_fail(self) -> None:
        witness = challenge_response()
        witness["security_properties"][0]["events"] = witness["security_properties"][0]["events"][1:]
        codes = {row["code"] for row in validate_protocol_dsl(witness)["violations"]}
        self.assertIn("dsl.honest_trace.witness_coverage", codes)

        destructor = encrypted_protocol("symmetric")
        destructor["transitions"][1]["receive"] = {
            "kind": "symmetric_decrypt",
            "message": var("M", "message"),
            "key": {"kind": "shared_key", "key_id": "kab"},
        }
        codes = {row["code"] for row in validate_protocol_dsl(destructor)["violations"]}
        self.assertIn("dsl.receive.destructor", codes)

        dead = challenge_response()
        dead["states"].append(
            {"id": "Dead", "owner": "Bob", "persistent": False, "initial": False, "fields": []}
        )
        dead["transitions"][1]["post_state"] = {"state": "Dead", "arguments": []}
        codes = {row["code"] for row in validate_protocol_dsl(dead)["state_lifecycle"]["violations"]}
        self.assertIn("lifecycle.unconsumed_state", codes)

    def test_symmetric_public_key_and_signature_families_compile(self) -> None:
        for mode in ("symmetric", "public_key", "signature"):
            with self.subTest(mode=mode):
                compiled = compile_protocol_dsl(encrypted_protocol(mode))
                self.assertIn("lemma executable", compiled["model_spthy"])
                self.assertTrue(compiled["dsl_validation"]["passed"])

    def test_compromise_capability_and_exception_are_typed_and_compiled(self) -> None:
        dsl = encrypted_protocol("public_key")
        dsl["compromise_capabilities"] = [
            {"id": "reveal_bob", "kind": "reveal_long_term_key", "key_id": "bob_key"}
        ]
        dsl["security_properties"][1]["compromise_exceptions"] = ["reveal_bob"]
        compiled = compile_protocol_dsl(dsl)
        self.assertIn("rule Compromise_reveal_bob", compiled["model_spthy"])
        self.assertIn("Reveal_bob_key('Bob')", compiled["model_spthy"])

        broken = copy.deepcopy(dsl)
        broken["compromise_capabilities"][0]["kind"] = "reveal_shared_key"
        broken["security_properties"][1]["compromise_exceptions"] = ["missing"]
        codes = {row["code"] for row in validate_protocol_dsl(broken)["violations"]}
        self.assertIn("dsl.compromise.kind", codes)
        self.assertIn("dsl.property.compromise_exception", codes)

    def test_protocol_intent_goal_binding_and_legacy_projection(self) -> None:
        goal = "Alice authenticates Bob"
        intent = {
            "schema_version": "1.0",
            "protocol_family": "challenge_response",
            "roles": ["Alice", "Bob"],
            "message_topology": [],
            "primitives": [],
            "threat_model": ["dolev_yao"],
            "security_goals": [goal],
            "ambiguities": [],
        }
        self.assertTrue(validate_protocol_intent(intent, {"security_goals": [goal]})["passed"])
        wrong = copy.deepcopy(intent)
        wrong["security_goals"] = ["paraphrase"]
        self.assertFalse(validate_protocol_intent(wrong, {"security_goals": [goal]})["passed"])
        compiled = compile_protocol_dsl(challenge_response())
        projection = protocol_ir_projection(compiled["protocol_dsl"], compiled)
        self.assertEqual(projection["source"], "typed_protocol_dsl_projection")
        self.assertEqual(projection["protocol_dsl_sha256"], compiled["protocol_dsl_sha256"])

    def test_workflow_gate_recompiles_and_rejects_source_or_intent_drift(self) -> None:
        dsl = challenge_response()
        compiled = compile_protocol_dsl(dsl)
        intent = {
            "schema_version": "1.0",
            "protocol_family": "challenge_response",
            "roles": ["Alice", "Bob"],
            "message_topology": [],
            "primitives": [],
            "threat_model": ["dolev_yao"],
            "security_goals": [],
            "ambiguities": [],
        }
        report = dsl_generation_constraint_report(
            source=compiled["model_spthy"],
            protocol_intent=intent,
            protocol_dsl=dsl,
            input_packet={"security_goals": []},
        )
        self.assertTrue(report["passed"], report["violations"])
        changed = dsl_generation_constraint_report(
            source=compiled["model_spthy"].replace("Complete", "Tampered", 1),
            protocol_intent=intent,
            protocol_dsl=dsl,
            input_packet={"security_goals": []},
        )
        self.assertFalse(changed["passed"])
        self.assertIn("dsl.source_binding", {row["code"] for row in changed["violations"]})


if __name__ == "__main__":
    unittest.main()
