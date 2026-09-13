from __future__ import annotations

import unittest

from sylph_tr.generation import (
    compile_property_ast,
    normalize_property_ast_event_aliases,
    validate_property_ast,
)


def protocol_ir() -> dict:
    goals = {
        "secret_message": "the message remains secret",
        "receive_auth": "every receive has a prior send",
        "session_agreement": "commit agrees with a prior running event",
    }
    return {
        "theory_name": "PropertyAstDemo",
        "action_facts": [
            {"name": "Target", "arity": 1, "parameters": ["value"]},
            {"name": "Secret", "arity": 1, "parameters": ["secret"]},
            {"name": "Reveal", "arity": 1, "parameters": ["identity"]},
            {
                "name": "Send",
                "arity": 3,
                "parameters": ["sender", "receiver", "data"],
            },
            {
                "name": "Receive",
                "arity": 3,
                "parameters": ["receiver", "sender", "data"],
            },
            {
                "name": "Commit",
                "arity": 3,
                "parameters": ["actor", "peer", "data"],
            },
            {
                "name": "Running",
                "arity": 3,
                "parameters": ["peer", "actor", "data"],
            },
        ],
        "goal_lemma_map": [
            {"goal": goal, "lemma": lemma} for lemma, goal in goals.items()
        ],
    }


def property_document() -> dict:
    return {
        "schema_version": "1.0",
        "properties": [
            {
                "kind": "reachability",
                "lemma_name": "executable",
                "goal": None,
                "events": [
                    {"action": "Target", "arguments": ["value"]},
                    {"action": "Receive", "arguments": ["bob", "alice", "value"]},
                ],
                "ordered": True,
            },
            {
                "kind": "secrecy",
                "lemma_name": "secret_message",
                "goal": "the message remains secret",
                "secret_event": {"action": "Secret", "arguments": ["message"]},
                "secret_variable": "message",
                "compromise_exceptions": [
                    {
                        "event": {"action": "Reveal", "arguments": ["actor"]},
                        "timing": "before_secret",
                    }
                ],
            },
            {
                "kind": "correspondence",
                "lemma_name": "receive_auth",
                "goal": "every receive has a prior send",
                "trigger": {
                    "action": "Receive",
                    "arguments": ["receiver", "sender", "data"],
                },
                "witness": {
                    "action": "Send",
                    "arguments": ["sender", "receiver", "data"],
                },
                "strictly_before": True,
            },
            {
                "kind": "agreement",
                "lemma_name": "session_agreement",
                "goal": "commit agrees with a prior running event",
                "trigger": {
                    "action": "Commit",
                    "arguments": ["actor", "peer", "data"],
                },
                "witness": {
                    "action": "Running",
                    "arguments": ["peer", "actor", "data"],
                },
                "agreement_variables": ["actor", "peer", "data"],
                "injective": True,
                "unique_by": ["data"],
            },
        ],
    }


class PropertyAstTests(unittest.TestCase):
    def test_four_property_families_compile_deterministically(self) -> None:
        ir = protocol_ir()
        document = property_document()
        expected = [
            "executable",
            "secret_message",
            "receive_auth",
            "session_agreement",
        ]
        first = compile_property_ast(document, ir, expected_lemmas=expected)
        second = compile_property_ast(document, ir, expected_lemmas=expected)
        self.assertTrue(first["passed"], first["violations"])
        self.assertEqual(first["property_ast_sha256"], second["property_ast_sha256"])
        self.assertEqual(first["rendered_lemmas"], second["rendered_lemmas"])
        source = "\n\n".join(first["rendered_lemmas"])
        self.assertIn("lemma executable:", source)
        self.assertIn("exists-trace", source)
        self.assertIn("K(message) @ #k", source)
        self.assertIn("Reveal(actor) @ #r1", source)
        self.assertIn("#r1 < #i", source)
        self.assertIn("Send(sender, receiver, data) @ #j", source)
        self.assertIn("Running(peer, actor, data) @ #j", source)
        self.assertIn("not (", source)
        self.assertIn("Commit(actor2, peer2, data) @ #i2", source)

    def test_validation_rejects_arity_secret_and_binding_errors(self) -> None:
        ir = protocol_ir()
        document = property_document()
        document["properties"][0]["events"][0]["arguments"] = []
        document["properties"][1]["secret_variable"] = "other"
        document["properties"][3]["agreement_variables"] = ["missing"]
        report = validate_property_ast(document, ir)
        codes = {item["code"] for item in report["violations"]}
        self.assertIn("property.event.arity", codes)
        self.assertIn("property.secrecy.secret_variable", codes)
        self.assertIn("property.agreement.binding", codes)

    def test_validation_enforces_exact_goal_and_lemma_bijection(self) -> None:
        ir = protocol_ir()
        document = property_document()
        document["properties"][1]["goal"] = "a paraphrase"
        report = validate_property_ast(
            document,
            ir,
            expected_lemmas=["executable", "secret_message"],
        )
        codes = {item["code"] for item in report["violations"]}
        self.assertIn("property.goal", codes)
        self.assertIn("property.lemma_bijection", codes)

    def test_declared_event_name_alias_is_canonicalized_but_unknown_is_not(self) -> None:
        raw = {
            "schema_version": "1.0",
            "properties": [
                {
                    "kind": "reachability",
                    "lemma_name": "executable",
                    "goal": None,
                    "events": [{"name": "Target", "arguments": ["value"]}],
                    "ordered": False,
                }
            ],
        }
        normalized, events = normalize_property_ast_event_aliases(raw, protocol_ir())
        self.assertEqual(normalized["properties"][0]["events"][0]["action"], "Target")
        self.assertNotIn("name", normalized["properties"][0]["events"][0])
        self.assertEqual(events[0]["code"], "property.event.name_alias")
        raw["properties"][0]["events"][0]["name"] = "Invented"
        untouched, events = normalize_property_ast_event_aliases(raw, protocol_ir())
        self.assertEqual(untouched["properties"][0]["events"][0]["name"], "Invented")
        self.assertEqual(events, [])


if __name__ == "__main__":
    unittest.main()
