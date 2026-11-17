#!/usr/bin/env python3
"""Build the audited Tamarin security-property template library."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sylph_tr.rag.property_templates import (  # noqa: E402
    SCHEMA_VERSION,
    build_property_template_index,
)
from sylph_tr.rag.template_proof_evidence import bound_pair_evidence  # noqa: E402


LIBRARY = ROOT / "knowledge_base" / "security_property_templates"


def _model(name: str, rules: str, lemma: str, *, builtins: str = "") -> str:
    builtin_line = f"builtins: {builtins}\n\n" if builtins else ""
    return f"theory {name}\nbegin\n\n{builtin_line}{rules.strip()}\n\n{lemma.strip()}\n\nend\n"


def _template(
    template_id: str,
    *,
    family: str,
    property_type: str,
    name_zh: str,
    name_en: str,
    intent: str,
    actions: list[tuple[str, int, list[str]]],
    formula: str,
    applicability: list[str],
    anti_patterns: list[str],
    tags: list[str],
    positive: str,
    negative: str,
    sources: list[dict[str, str]],
    confidence: str = "high",
) -> dict[str, Any]:
    lemma_name = "template_" + template_id.split("_", 1)[1].lower()
    return {
        "schema_version": SCHEMA_VERSION,
        "template_id": template_id,
        "family": family,
        "property_type": property_type,
        "name_zh": name_zh,
        "name_en": name_en,
        "intent": intent,
        "applicability": applicability,
        "required_actions": [
            {"name": name, "arity": arity, "parameters": parameters}
            for name, arity, parameters in actions
        ],
        "parameter_contract": (
            "The same semantic object must occupy the same argument position in every "
            "related action. Identity order, session identifier, payload, and key positions "
            "must be fixed before instantiating the formula."
        ),
        "formula_shape": formula,
        "generation_checklist": [
            "Instantiate every placeholder with a declared action fact of matching arity.",
            "Add an independent exists-trace witness for the antecedent event.",
            "Action facts emitted by one rule share one timepoint; never impose strict ordering between them.",
            "If a witness needs strict event order, emit the events in separate rules connected by a linear state fact.",
            "Keep compromise exceptions explicit; never add them merely to make a lemma verify.",
            "Run Tamarin and preserve verified, falsified, timeout, and error as distinct outcomes.",
        ],
        "anti_patterns": anti_patterns,
        "retrieval_tags": sorted(set(tags + [family, property_type, name_en.lower()])),
        "confidence": confidence,
        "fixtures": {
            "positive": {
                "path": f"fixtures/{template_id}/positive.spthy",
                "lemma_name": lemma_name,
                "expected": "verified",
                "model": positive,
            },
            "negative": {
                "path": f"fixtures/{template_id}/negative.spthy",
                "lemma_name": lemma_name,
                "expected": "falsified",
                "model": negative,
            },
        },
        "sources": sources,
    }


def definitions() -> list[dict[str, Any]]:
    benchmark_source = {
        "kind": "validated_local_benchmark",
        "url": "local:benchmarks/sylph_tr_legacy/cases",
        "license": "project-local",
    }
    official_source = {
        "kind": "official_tamarin_examples",
        "url": "https://github.com/tamarin-prover/tamarin-prover/tree/develop/examples",
        "license": "GPL-3.0",
    }

    reach_formula = """lemma {{LEMMA}}: exists-trace
  \"Ex x #i. {{EVENT}}(x) @ i\""""
    reach_positive = _model(
        "Template_Reachability_Positive",
        "rule Emit: [ Fr(~x) ] --[ Target(~x) ]-> [ ]",
        'lemma template_reachability_event: exists-trace\n  "Ex x #i. Target(x) @ i"',
    )
    reach_negative = _model(
        "Template_Reachability_Negative",
        """rule EmitButForbidden:
  [ Fr(~x) ] --[ Target(~x) ]-> [ ]

restriction NoTargetEvent:
  \"All x #i. Target(x) @ i ==> F\"""",
        'lemma template_reachability_event: exists-trace\n  "Ex x #i. Target(x) @ i"',
    )

    secrecy_formula = """lemma {{LEMMA}}:
  \"All secret #i. {{SECRET_EVENT}}(secret) @ i
   ==> not (Ex #j. K(secret) @ j)\""""
    secrecy_positive = _model(
        "Template_Secrecy_Positive",
        "rule Generate: [ Fr(~secret) ] --[ Secret(~secret) ]-> [ Private(~secret) ]",
        'lemma template_secrecy_event:\n  "All secret #i. Secret(secret) @ i ==> not (Ex #j. K(secret) @ j)"',
    )
    secrecy_negative = _model(
        "Template_Secrecy_Negative",
        "rule GenerateAndLeak: [ Fr(~secret) ] --[ Secret(~secret) ]-> [ Out(~secret) ]",
        'lemma template_secrecy_event:\n  "All secret #i. Secret(secret) @ i ==> not (Ex #j. K(secret) @ j)"',
    )

    weak_formula = """lemma {{LEMMA}}:
  \"All actor peer #i. {{COMMIT}}(actor,peer) @ i
   ==> (Ex #j. {{RUNNING}}(peer,actor) @ j & j < i)\""""
    weak_positive = _model(
        "Template_Weak_Agreement_Positive",
        """rule Start:
  [ Fr(~sid) ] --[ Running('Bob','Alice') ]-> [ State(~sid) ]

rule Finish:
  [ State(sid) ] --[ Commit('Alice','Bob') ]-> [ ]""",
        'lemma template_weak_agreement:\n  "All actor peer #i. Commit(actor,peer) @ i ==> (Ex #j. Running(peer,actor) @ j & j < i)"',
    )
    weak_negative = _model(
        "Template_Weak_Agreement_Negative",
        """rule WrongPeerRun:
  [ Fr(~sid) ] --[ Running('Mallory','Alice') ]-> [ State(~sid) ]

rule Finish:
  [ State(sid) ] --[ Commit('Alice','Bob') ]-> [ ]""",
        'lemma template_weak_agreement:\n  "All actor peer #i. Commit(actor,peer) @ i ==> (Ex #j. Running(peer,actor) @ j & j < i)"',
    )

    niagree_formula = """lemma {{LEMMA}}:
  \"All actor peer data #i. {{COMMIT}}(actor,peer,data) @ i
   ==> (Ex #j. {{RUNNING}}(peer,actor,data) @ j & j < i)\""""
    niagree_positive = _model(
        "Template_Noninjective_Agreement_Positive",
        """rule Start:
  [ Fr(~data) ] --[ Running('Bob','Alice',~data) ]-> [ State(~data) ]

rule Finish:
  [ State(data) ] --[ Commit('Alice','Bob',data) ]-> [ ]""",
        'lemma template_noninjective_agreement:\n  "All actor peer data #i. Commit(actor,peer,data) @ i ==> (Ex #j. Running(peer,actor,data) @ j & j < i)"',
    )
    niagree_negative = _model(
        "Template_Noninjective_Agreement_Negative",
        """rule Start:
  [ Fr(~data) ] --[ Running('Bob','Alice',~data) ]-> [ State(~data) ]

rule FinishWithDifferentData:
  [ State(data), Fr(~other) ] --[ Commit('Alice','Bob',~other) ]-> [ ]""",
        'lemma template_noninjective_agreement:\n  "All actor peer data #i. Commit(actor,peer,data) @ i ==> (Ex #j. Running(peer,actor,data) @ j & j < i)"',
    )

    injective_formula = """lemma {{LEMMA}}:
  \"All actor peer data #i. {{COMMIT}}(actor,peer,data) @ i
   ==> (Ex #j. {{RUNNING}}(peer,actor,data) @ j & j < i
        & not (Ex actor2 peer2 #i2.
                 {{COMMIT}}(actor2,peer2,data) @ i2 & not (#i = #i2)))\""""
    injective_positive = _model(
        "Template_Injective_Agreement_Positive",
        """rule Start:
  [ Fr(~data) ] --[ Running('Bob','Alice',~data) ]-> [ Once(~data) ]

rule FinishOnce:
  [ Once(data) ] --[ Commit('Alice','Bob',data) ]-> [ ]""",
        'lemma template_injective_agreement:\n  "All actor peer data #i. Commit(actor,peer,data) @ i ==> (Ex #j. Running(peer,actor,data) @ j & j < i & not (Ex actor2 peer2 #i2. Commit(actor2,peer2,data) @ i2 & not (#i = #i2)))"',
    )
    injective_negative = _model(
        "Template_Injective_Agreement_Negative",
        """rule StartReusable:
  [ Fr(~data) ] --[ Running('Bob','Alice',~data) ]-> [ !Reusable(~data) ]

rule FinishMany:
  [ !Reusable(data) ] --[ Commit('Alice','Bob',data) ]-> [ ]""",
        'lemma template_injective_agreement:\n  "All actor peer data #i. Commit(actor,peer,data) @ i ==> (Ex #j. Running(peer,actor,data) @ j & j < i & not (Ex actor2 peer2 #i2. Commit(actor2,peer2,data) @ i2 & not (#i = #i2)))"',
    )

    key_agreement_formula = """lemma {{LEMMA}}:
  \"All actor peer key #i. {{COMMIT}}(actor,peer,key) @ i
   ==> (Ex #j. {{PEER_KEY}}(peer,actor,key) @ j & j < i)\""""
    key_agreement_positive = _model(
        "Template_Key_Agreement_Positive",
        """rule PeerDerives:
  [ Fr(~key) ] --[ ResponderKey('Bob','Alice',~key) ]-> [ KeyState(~key) ]

rule ActorCommits:
  [ KeyState(key) ] --[ Commit('Alice','Bob',key) ]-> [ ]""",
        'lemma template_key_agreement:\n  "All actor peer key #i. Commit(actor,peer,key) @ i ==> (Ex #j. ResponderKey(peer,actor,key) @ j & j < i)"',
    )
    key_agreement_negative = _model(
        "Template_Key_Agreement_Negative",
        """rule PeerDerives:
  [ Fr(~key) ] --[ ResponderKey('Bob','Alice',~key) ]-> [ KeyState(~key) ]

rule ActorCommitsWrongKey:
  [ KeyState(key), Fr(~other) ] --[ Commit('Alice','Bob',~other) ]-> [ ]""",
        'lemma template_key_agreement:\n  "All actor peer key #i. Commit(actor,peer,key) @ i ==> (Ex #j. ResponderKey(peer,actor,key) @ j & j < i)"',
    )

    replay_formula = """lemma {{LEMMA}}:
  \"All actor token #i #j.
     {{ACCEPT}}(actor,token) @ i & {{ACCEPT}}(actor,token) @ j
   ==> #i = #j\""""
    replay_positive = _model(
        "Template_Replay_Resistance_Positive",
        """rule Issue:
  [ Fr(~token) ] --> [ OneUse(~token) ]

rule AcceptOnce:
  [ OneUse(token) ] --[ Accept('Server',token) ]-> [ ]""",
        'lemma template_replay_resistance:\n  "All actor token #i #j. Accept(actor,token) @ i & Accept(actor,token) @ j ==> #i = #j"',
    )
    replay_negative = _model(
        "Template_Replay_Resistance_Negative",
        """rule IssueReusable:
  [ Fr(~token) ] --> [ !Reusable(~token) ]

rule AcceptMany:
  [ !Reusable(token) ] --[ Accept('Server',token) ]-> [ ]""",
        'lemma template_replay_resistance:\n  "All actor token #i #j. Accept(actor,token) @ i & Accept(actor,token) @ j ==> #i = #j"',
    )

    consistency_formula = """lemma {{LEMMA}}:
  \"All actor peer sid key1 key2 #i #j.
     {{ESTABLISHED}}(actor,peer,sid,key1) @ i
   & {{ESTABLISHED}}(actor,peer,sid,key2) @ j
   ==> key1 = key2\""""
    consistency_positive = _model(
        "Template_Session_Key_Consistency_Positive",
        """rule CreateSession:
  [ Fr(~sid), Fr(~key) ] --> [ SessionOnce(~sid,~key) ]

rule EstablishOnce:
  [ SessionOnce(sid,key) ] --[ Established('Alice','Bob',sid,key) ]-> [ ]""",
        'lemma template_session_key_consistency:\n  "All actor peer sid key1 key2 #i #j. Established(actor,peer,sid,key1) @ i & Established(actor,peer,sid,key2) @ j ==> key1 = key2"',
    )
    consistency_negative = _model(
        "Template_Session_Key_Consistency_Negative",
        """rule CreateReusableSession:
  [ Fr(~sid) ] --> [ !SessionSeed(~sid) ]

rule EstablishDifferentKeys:
  [ !SessionSeed(sid), Fr(~key) ] --[ Established('Alice','Bob',sid,~key) ]-> [ ]""",
        'lemma template_session_key_consistency:\n  "All actor peer sid key1 key2 #i #j. Established(actor,peer,sid,key1) @ i & Established(actor,peer,sid,key2) @ j ==> key1 = key2"',
    )

    pfs_formula = """lemma {{LEMMA}}:
  \"All actor peer key #i #j.
     {{SESSION_KEY}}(actor,peer,key) @ i & K(key) @ j
   ==> (Ex #r. {{LTK_REVEAL}}(actor) @ r & r < i)
      | (Ex #r. {{LTK_REVEAL}}(peer) @ r & r < i)\""""
    pfs_rules = """rule Register:
  [ Fr(~ltkA), Fr(~ltkB) ]
  --> [ !Ltk('Alice',~ltkA), !Ltk('Bob',~ltkB) ]

rule Establish:
  [ !Ltk('Alice',ltkA), !Ltk('Bob',ltkB), Fr(~key) ]
  --[ SessionKey('Alice','Bob',~key) ]->
  [ SessionState(~key), Out(h(~key)) ]

rule RevealAlice:
  [ !Ltk('Alice',ltk) ] --[ LtkReveal('Alice') ]-> [ Out(ltk) ]

rule RevealBob:
  [ !Ltk('Bob',ltk) ] --[ LtkReveal('Bob') ]-> [ Out(ltk) ]"""
    pfs_positive = _model(
        "Template_Forward_Secrecy_Positive",
        pfs_rules,
        'lemma template_forward_secrecy:\n  "All actor peer key #i #j. SessionKey(actor,peer,key) @ i & K(key) @ j ==> (Ex #r. LtkReveal(actor) @ r & r < i) | (Ex #r. LtkReveal(peer) @ r & r < i)"',
        builtins="hashing",
    )
    pfs_negative = _model(
        "Template_Forward_Secrecy_Negative",
        pfs_rules + "\n\nrule LeakSessionKey:\n  [ SessionState(key) ] --> [ Out(key) ]",
        'lemma template_forward_secrecy:\n  "All actor peer key #i #j. SessionKey(actor,peer,key) @ i & K(key) @ j ==> (Ex #r. LtkReveal(actor) @ r & r < i) | (Ex #r. LtkReveal(peer) @ r & r < i)"',
        builtins="hashing",
    )

    kci_formula = """lemma {{LEMMA}}:
  \"All actor peer data #i. {{COMMIT}}(actor,peer,data) @ i
   ==> (Ex #j. {{RUNNING}}(peer,actor,data) @ j & j < i)
      | (Ex #r. {{LTK_REVEAL}}(peer) @ r)\""""
    kci_setup = """rule Register:
  [ Fr(~skA), Fr(~skB) ]
  --> [ !Ltk('Alice',~skA), !Ltk('Bob',~skB),
        !Pk('Alice',pk(~skA)), !Pk('Bob',pk(~skB)),
        Out(pk(~skA)), Out(pk(~skB)) ]

rule Start:
  [ Fr(~nonce) ]
  --[ InitiatorStart('Alice','Bob',~nonce) ]->
  [ IState(~nonce), Out(<'Alice','Bob',~nonce>) ]

rule Respond:
  [ !Ltk('Bob',skB), In(<'Alice','Bob',nonce>) ]
  --[ Running('Bob','Alice',nonce) ]->
  [ Out(sign(<'Alice','Bob',nonce>,skB)) ]

rule RevealAlice:
  [ !Ltk('Alice',skA) ] --[ LtkReveal('Alice') ]-> [ Out(skA) ]

rule RevealBob:
  [ !Ltk('Bob',skB) ] --[ LtkReveal('Bob') ]-> [ Out(skB) ]"""
    kci_positive = _model(
        "Template_KCI_Positive",
        kci_setup
        + """

rule FinishWithPeerSignature:
  [ IState(nonce), !Ltk('Bob',skB), In(sign(<'Alice','Bob',nonce>,skB)) ]
  --[ Commit('Alice','Bob',nonce) ]-> [ ]""",
        'lemma template_kci_resilient_authentication:\n  "All actor peer data #i. Commit(actor,peer,data) @ i ==> (Ex #j. Running(peer,actor,data) @ j & j < i) | (Ex #r. LtkReveal(peer) @ r)"',
        builtins="signing",
    )
    kci_negative = _model(
        "Template_KCI_Negative",
        kci_setup
        + """

rule FinishWithOwnSignature:
  [ IState(nonce), !Ltk('Alice',skA), In(sign(<'Alice','Bob',nonce>,skA)) ]
  --[ Commit('Alice','Bob',nonce) ]-> [ ]""",
        'lemma template_kci_resilient_authentication:\n  "All actor peer data #i. Commit(actor,peer,data) @ i ==> (Ex #j. Running(peer,actor,data) @ j & j < i) | (Ex #r. LtkReveal(peer) @ r)"',
        builtins="signing",
    )

    common_anti = [
        "Do not omit an executability witness; otherwise a universal lemma may verify vacuously.",
        "Do not reorder identity, payload, session-id, or key arguments between actions.",
        "Do not write #i < #j for two action facts emitted by the same rule; they occur at the same timepoint.",
        "Do not treat a verified template fixture as a proof of an instantiated protocol.",
    ]
    return [
        _template(
            "D_REACHABILITY_EVENT",
            family="D",
            property_type="reachability",
            name_zh="事件可达性",
            name_en="Event reachability",
            intent="Show that an honest execution can reach the target action event.",
            actions=[("{{EVENT}}", 1, ["witness"])],
            formula=reach_formula,
            applicability=["Every generated model", "Every antecedent used by a universal security lemma"],
            anti_patterns=["Do not use a public attacker-controlled event as the only executability witness."],
            tags=["exists-trace", "executability", "honest trace", "可达性"],
            positive=reach_positive,
            negative=reach_negative,
            sources=[benchmark_source, official_source],
        ),
        _template(
            "A_SECRECY_EVENT",
            family="A",
            property_type="secrecy",
            name_zh="事件触发机密性",
            name_en="Event-based secrecy",
            intent="A value marked secret must never become attacker knowledge.",
            actions=[("{{SECRET_EVENT}}", 1, ["secret"])],
            formula=secrecy_formula,
            applicability=["Fresh messages", "Passwords", "Session keys", "Long-term secret material"],
            anti_patterns=common_anti + ["Do not mark a value secret after it was already output."],
            tags=["secrecy", "K", "attacker knowledge", "机密性"],
            positive=secrecy_positive,
            negative=secrecy_negative,
            sources=[benchmark_source, official_source],
        ),
        _template(
            "A_WEAK_AGREEMENT",
            family="A",
            property_type="weak_agreement",
            name_zh="弱一致认证",
            name_en="Weak agreement",
            intent="If one role commits believing in a peer, that peer previously ran the protocol with it.",
            actions=[("{{COMMIT}}", 2, ["actor", "peer"]), ("{{RUNNING}}", 2, ["peer", "actor"])],
            formula=weak_formula,
            applicability=["Authentication without agreement on application data"],
            anti_patterns=common_anti + ["Do not call this data agreement; no payload is compared."],
            tags=["authentication", "weak agreement", "running commit", "弱一致"],
            positive=weak_positive,
            negative=weak_negative,
            sources=[official_source],
        ),
        _template(
            "A_NONINJECTIVE_AGREEMENT",
            family="A",
            property_type="noninjective_agreement",
            name_zh="非注入一致",
            name_en="Non-injective agreement",
            intent="Each commit has a prior peer run agreeing on the same protocol data; runs may be reused.",
            actions=[("{{COMMIT}}", 3, ["actor", "peer", "data"]), ("{{RUNNING}}", 3, ["peer", "actor", "data"])],
            formula=niagree_formula,
            applicability=["Entity authentication", "Message integrity", "Session-data binding"],
            anti_patterns=common_anti + ["Do not claim replay resistance; the matching run need not be unique."],
            tags=["authentication", "niagree", "data agreement", "非注入一致"],
            positive=niagree_positive,
            negative=niagree_negative,
            sources=[benchmark_source, official_source],
        ),
        _template(
            "A_INJECTIVE_AGREEMENT",
            family="A",
            property_type="injective_agreement",
            name_zh="注入一致",
            name_en="Injective agreement",
            intent="Each commit has a unique prior peer run agreeing on the same protocol data.",
            actions=[("{{COMMIT}}", 3, ["actor", "peer", "data"]), ("{{RUNNING}}", 3, ["peer", "actor", "data"])],
            formula=injective_formula,
            applicability=["Replay-resistant authentication", "Unique session agreement"],
            anti_patterns=common_anti + ["Do not omit the second-commit exclusion; that reduces the claim to non-injective agreement."],
            tags=["authentication", "injective agreement", "replay", "注入一致"],
            positive=injective_positive,
            negative=injective_negative,
            sources=[official_source],
        ),
        _template(
            "A_KEY_AGREEMENT",
            family="A",
            property_type="key_agreement",
            name_zh="会话密钥一致",
            name_en="Peer key agreement",
            intent="An actor commitment on a key must match a prior peer key event for the same identities and key.",
            actions=[("{{COMMIT}}", 3, ["actor", "peer", "key"]), ("{{PEER_KEY}}", 3, ["peer", "actor", "key"])],
            formula=key_agreement_formula,
            applicability=["Authenticated key exchange", "Key confirmation"],
            anti_patterns=common_anti + ["Do not compare only identities; the derived key must be an action parameter."],
            tags=["key agreement", "key confirmation", "AKE", "密钥一致"],
            positive=key_agreement_positive,
            negative=key_agreement_negative,
            sources=[benchmark_source, official_source],
        ),
        _template(
            "B_REPLAY_RESISTANCE",
            family="B",
            property_type="replay_resistance",
            name_zh="重放抵抗与唯一接受",
            name_en="Replay resistance and unique acceptance",
            intent="The same actor and token/session value cannot cause two distinct acceptance events.",
            actions=[("{{ACCEPT}}", 2, ["actor", "token_or_session"] )],
            formula=replay_formula,
            applicability=["One-time challenges", "Tickets", "Nonces", "State-consuming authorization"],
            anti_patterns=common_anti + ["A persistent acceptance state usually violates this template unless another uniqueness restriction exists."],
            tags=["replay resistance", "unique commit", "freshness", "重放"],
            positive=replay_positive,
            negative=replay_negative,
            sources=[benchmark_source, official_source],
        ),
        _template(
            "B_SESSION_KEY_CONSISTENCY",
            family="B",
            property_type="session_key_consistency",
            name_zh="会话标识到密钥的一致绑定",
            name_en="Session identifier to key consistency",
            intent="A fixed actor, peer, and session identifier must not bind to two different keys.",
            actions=[("{{ESTABLISHED}}", 4, ["actor", "peer", "session_id", "key"])],
            formula=consistency_formula,
            applicability=["Key updates", "Ratchets", "Resumption", "Multi-stage key exchange"],
            anti_patterns=common_anti + ["Do not omit the session identifier; key equality across unrelated sessions is not required."],
            tags=["session binding", "key consistency", "session id", "会话绑定"],
            positive=consistency_positive,
            negative=consistency_negative,
            sources=[official_source],
        ),
        _template(
            "C_FORWARD_SECRECY",
            family="C",
            property_type="forward_secrecy",
            name_zh="前向保密",
            name_en="Forward secrecy with compromise timing",
            intent="Learning a completed session key must imply a relevant compromise before completion.",
            actions=[("{{SESSION_KEY}}", 3, ["actor", "peer", "key"]), ("{{LTK_REVEAL}}", 1, ["identity"])],
            formula=pfs_formula,
            applicability=["Authenticated key exchange", "Post-compromise analysis with explicit reveal rules"],
            anti_patterns=common_anti + ["Do not use an untimed reveal exception; a reveal after completion must not excuse loss of forward secrecy."],
            tags=["forward secrecy", "PFS", "compromise timing", "key reveal", "前向保密"],
            positive=pfs_positive,
            negative=pfs_negative,
            sources=[official_source],
        ),
        _template(
            "C_KCI_RESILIENT_AUTHENTICATION",
            family="C",
            property_type="kci_resilient_authentication",
            name_zh="抗密钥泄露冒充认证",
            name_en="KCI-resilient authentication",
            intent="Compromise of the actor's own long-term key must not let an attacker impersonate an uncompromised peer to that actor.",
            actions=[("{{COMMIT}}", 3, ["actor", "peer", "data"]), ("{{RUNNING}}", 3, ["peer", "actor", "data"]), ("{{LTK_REVEAL}}", 1, ["identity"])],
            formula=kci_formula,
            applicability=["Mutual authentication", "Authenticated key exchange with role-specific compromise"],
            anti_patterns=common_anti + ["Do not excuse compromise of the actor; KCI specifically tests security despite that compromise."],
            tags=["KCI", "key compromise impersonation", "authentication", "密钥泄露冒充"],
            positive=kci_positive,
            negative=kci_negative,
            sources=[official_source],
            confidence="medium",
        ),
    ]


def _read_validation() -> dict[str, dict[str, Any]]:
    path = LIBRARY / "validation_results.jsonl"
    if not path.is_file():
        return {}
    return {
        item["template_id"]: item
        for item in (json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip())
    }


def _schema() -> dict[str, Any]:
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://sylph-tr.local/security-property-template.schema.json",
        "title": "Sylph-TR Tamarin security-property template",
        "type": "object",
        "required": [
            "schema_version", "template_id", "family", "property_type", "intent",
            "required_actions", "formula_shape", "anti_patterns", "fixtures", "validation",
        ],
        "properties": {
            "schema_version": {"const": SCHEMA_VERSION},
            "template_id": {"type": "string", "pattern": "^[A-Z]_[A-Z0-9_]+$"},
            "family": {"enum": ["A", "B", "C", "D"]},
            "property_type": {"type": "string"},
            "required_actions": {"type": "array", "minItems": 1},
            "formula_shape": {"type": "string"},
            "validation": {"type": "object"},
        },
        "additionalProperties": True,
    }


def _readme(count: int, verified: int) -> str:
    return f"""# Tamarin 安全性质模板库

该目录包含 {count} 个面向 LLM/RAG 的安全性质模板，其中 {verified} 个已经完成正反例配对验证。

每个模板不仅保存 lemma 公式，还保存：适用条件、Action 参数契约、生成检查表、常见误用、正例、反例、来源和真实 Tamarin 验证结果。模板只帮助生成性质，不能替代目标协议上的 Tamarin 证明。

## 产物

- `templates.jsonl`：完整模板记录。
- `property_templates.sqlite3`：FTS5/BM25 检索索引。
- `fixtures/<template_id>/positive.spthy`：应得到 `verified` 的最小实例。
- `fixtures/<template_id>/negative.spthy`：应得到 `falsified` 的最小实例。
- `validation_results.jsonl`：真实 Tamarin 验证证据。
- `VALIDATION_REPORT.md`：验证口径、覆盖率与适用边界。
- `manifest.json`：数量、哈希和验证覆盖率。

## 使用原则

1. 先按性质族、协议类型、攻击者和 reveal 时序做硬过滤。
2. 检索模板时同时返回 Action 参数契约和 anti-patterns。
3. 为目标协议单独生成 antecedent 的 `exists-trace` witness，避免空洞证明。
4. 只有 `validation.status=verified_pair` 的模板可以进入默认生成上下文。
5. 实例化后的 lemma 必须重新运行 Tamarin；fixture 验证不代表目标协议验证。

## 当前覆盖与边界

- A：机密性、弱一致、非注入一致、注入一致、密钥一致。
- B：重放抵抗、会话密钥一致性。
- C：前向保密、KCI 抵抗认证。
- D：事件可达性。

隐私、匿名性、不可链接性和 observational equivalence 暂不纳入本 trace-property
模板库。它们需要 diff theory／等价性验证、不同的 fixture 与检索约束，后续应建立独立子库，
避免 LLM 把 trace lemma 错当成隐私证明。

## 构建与查询

```bash
python tools/rag/build_security_property_templates.py --output D:/SylphTR-RAG-20260928/new-template-library
python tools/rag/query_security_property_templates.py "long-term key compromise forward secrecy"
```

构建目标必须是未发布的新目录，或仅含证明收据及原始 job 的证据目录。
已有模板正文、SQLite、清单或被修改的夹具时，构建器会在写入前拒绝；
仅隔离证明重跑可显式使用 `--allow-in-place`。
"""


def _validation_report(templates: list[dict[str, Any]]) -> str:
    verified = [item for item in templates if item["validation"]["status"] == "verified_pair"]
    version = next(
        (item["validation"].get("tamarin_version") for item in verified if item["validation"].get("tamarin_version")),
        "not recorded",
    )
    rows = "\n".join(
        f"| `{item['template_id']}` | {item['name_zh']} | {item['family']} | "
        f"{item['fixtures']['positive']['expected']} | {item['fixtures']['negative']['expected']} | "
        f"{item['validation']['status']} |"
        for item in templates
    )
    return f"""# 安全性质模板验证报告

验证日期以 `validation_results.jsonl` 中各条记录为准。本报告覆盖 {len(templates)} 个模板，
其中 {len(verified)} 个通过严格正反例配对验证。

## 通过标准

一个模板只有同时满足以下条件，才标记为 `verified_pair` 并进入默认检索：

1. 正例语法与 wellformedness 检查通过，目标 lemma 结果为 `verified`；
2. 反例语法与 wellformedness 检查通过，目标 lemma 结果为 `falsified`；
3. 正反例使用同一性质公式，只改变协议行为；
4. 每次重建都保留验证证据，未验证模板默认为 `pending`。

验证工具：`{version}`。

| 模板 | 名称 | 族 | 正例期望 | 反例期望 | 状态 |
|---|---|---:|---|---|---|
{rows}

## 可行性结论

当前 {len(verified) * 2}/{len(templates) * 2} 个 fixture 具有与当前字节、原始证明收据和工具摘要一致的正反例配对证据。
只有这些已核验实例能支持相应公式骨架区分最小安全／不安全行为；历史 `pair_passed` 若缺此绑定则保持待核验。
这不代表模板实例化到
任意目标协议后必然正确。生成流程仍必须增加 antecedent 可达性 witness，并对最终 theory
重新运行 Tamarin。
"""


def main() -> int:
    global LIBRARY
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=LIBRARY)
    parser.add_argument(
        "--allow-in-place", action="store_true",
        help="Explicitly rebuild an existing template library; use only for an isolated proof run",
    )
    args = parser.parse_args()
    LIBRARY = args.output.resolve()
    templates = definitions()
    if LIBRARY.exists() and not LIBRARY.is_dir():
        parser.error(f"template output is not a directory: {LIBRARY}")
    if not args.allow_in_place:
        generated = (
            "templates.jsonl", "property_templates.sqlite3", "schema.json",
            "manifest.json", "README.md", "VALIDATION_REPORT.md",
        )
        existing = [name for name in generated if (LIBRARY / name).exists()]
        changed_fixtures = [
            fixture["path"]
            for item in templates
            for fixture in item["fixtures"].values()
            if (path := LIBRARY / fixture["path"]).exists()
            and (not path.is_file() or path.read_bytes() != fixture["model"].encode("utf-8"))
        ]
        if existing or changed_fixtures:
            parser.error(
                "refusing to overwrite existing template output; choose a fresh --output "
                "or pass --allow-in-place for an isolated proof rebuild "
                f"(generated={existing}, changed_fixtures={changed_fixtures})"
            )
    LIBRARY.mkdir(parents=True, exist_ok=True)
    (LIBRARY / "fixtures").mkdir(exist_ok=True)

    validation = _read_validation()
    for item in templates:
        evidence = validation.get(item["template_id"])
        status = "verified_pair" if bound_pair_evidence(item, evidence, LIBRARY) else "pending"
        item["validation"] = {
            "status": status,
            "positive_expected": "verified",
            "negative_expected": "falsified",
            "evidence_file": "validation_results.jsonl" if evidence else None,
            "tamarin_version": evidence.get("tamarin_version") if evidence else None,
            "tamarin_binary_sha256": evidence.get("tamarin_binary_sha256") if evidence else None,
        }
        for polarity in ("positive", "negative"):
            fixture = item["fixtures"][polarity]
            path = LIBRARY / fixture["path"]
            path.parent.mkdir(parents=True, exist_ok=True)
            model_bytes = fixture.pop("model").encode("utf-8")
            if not path.is_file() or path.read_bytes() != model_bytes:
                path.write_bytes(model_bytes)

    jsonl = LIBRARY / "templates.jsonl"
    jsonl.write_text(
        "".join(json.dumps(item, ensure_ascii=False, sort_keys=True) + "\n" for item in templates),
        encoding="utf-8",
    )
    build_property_template_index(templates, LIBRARY / "property_templates.sqlite3")
    (LIBRARY / "schema.json").write_text(json.dumps(_schema(), ensure_ascii=False, indent=2), encoding="utf-8")
    counts = Counter(item["family"] for item in templates)
    verified = sum(item["validation"]["status"] == "verified_pair" for item in templates)
    evidence_file = LIBRARY / "validation_results.jsonl"
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "built_at": datetime.now(timezone.utc).isoformat(),
        "template_count": len(templates),
        "verified_pair_count": verified,
        "families": dict(sorted(counts.items())),
        "fixture_count": len(templates) * 2,
        "templates_sha256": hashlib.sha256(jsonl.read_bytes()).hexdigest(),
        "property_templates_sqlite_sha256": hashlib.sha256(
            (LIBRARY / "property_templates.sqlite3").read_bytes()
        ).hexdigest(),
        "validation_results_sha256": (
            hashlib.sha256(evidence_file.read_bytes()).hexdigest() if evidence_file.is_file() else None
        ),
        "default_retrieval_policy": "verified_pair_only",
    }
    (LIBRARY / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    (LIBRARY / "README.md").write_text(_readme(len(templates), verified), encoding="utf-8")
    (LIBRARY / "VALIDATION_REPORT.md").write_text(_validation_report(templates), encoding="utf-8")
    print(json.dumps(manifest, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
