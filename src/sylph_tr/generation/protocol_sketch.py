"""Finite, auditable protocol sketches compiled through the typed Protocol DSL.

A sketch freezes the protocol topology and exposes only explicitly typed holes.
Neither a caller nor an LLM can inject raw Tamarin or arbitrary DSL fragments:
the host validates the completion and deterministically constructs the DSL.
"""

from __future__ import annotations

import copy
import re
from typing import Any, Mapping

from sylph_tr.hashing import canonical_sha256

from sylph_tr.compiler.protocol_dsl import compile_protocol_dsl
from sylph_tr.compiler.protocol_dsl import validate_protocol_dsl
from sylph_tr.rag.sketches.certified_protocol_sketch import CertifiedSketchError
from sylph_tr.rag.sketches.certified_protocol_sketch import compile_certified_protocol_sketch
from sylph_tr.rag.sketches.certified_protocol_sketch import completion_contract as certified_completion_contract
from sylph_tr.rag.sketches.certified_protocol_sketch import get_certified_protocol_sketch
from sylph_tr.rag.sketches.certified_protocol_sketch import list_certified_protocol_sketches
from sylph_tr.rag.sketches.certified_protocol_sketch import validate_completion as validate_certified_completion


SKETCH_SCHEMA_VERSION = "sylph-tr.protocol-sketch/1.0"
COMPLETION_SCHEMA_VERSION = "sylph-tr.protocol-sketch-completion/1.0"
IDENTIFIER_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,79}\Z")


class ProtocolSketchError(ValueError):
    """Raised when a sketch id or completion violates the finite contract."""


def _enum_hole(
    hole_id: str,
    label: str,
    values: list[str],
    default: str,
    description: str,
) -> dict[str, Any]:
    return {
        "id": hole_id,
        "kind": "enum",
        "label": label,
        "description": description,
        "allowed_values": values,
        "default": default,
        "required": True,
    }


def _identifier_hole(default: str) -> dict[str, Any]:
    return {
        "id": "protocol_id",
        "kind": "identifier",
        "label": "协议名称",
        "description": "只影响生成理论的标识，不改变协议语义。",
        "pattern": r"^[A-Za-z][A-Za-z0-9_]{0,79}$",
        "default": default,
        "required": True,
    }


_COMMON_HOLES = [
    _enum_hole(
        "payload_type",
        "载荷类型",
        ["nonce", "message"],
        "nonce",
        "选择新鲜载荷的类型；发送方始终在本次会话中生成该载荷。",
    ),
    _enum_hole(
        "authentication_kind",
        "认证强度",
        ["noninjective_agreement", "injective_agreement"],
        "noninjective_agreement",
        (
            "选择非注入式或注入式一致性；单向可重放骨架默认只主张"
            "非注入一致性，显式选择注入一致性必须通过 Tamarin 重放检查。"
        ),
    ),
]


_SKETCHES: dict[str, dict[str, Any]] = {
    "needham_schroeder_lowe/v1": {
        "schema_version": SKETCH_SCHEMA_VERSION,
        "sketch_id": "needham_schroeder_lowe/v1",
        "title": "Needham–Schroeder–Lowe 公钥认证",
        "summary": "经典三消息 NSL 公钥协议；Lowe 身份绑定被冻结在第二条消息中。",
        "family": "public_key_authentication",
        "builder": "needham_schroeder_lowe",
        "provenance": {
            "reference_repository": "https://github.com/tamarin-prover/tamarin-prover",
            "reference_revision": "ef3f0468f6f12b81f43289aa64f5d1b9e53eaf59",
            "reference_path": "examples/classic/NSLPK3.spthy",
            "license": "GPL-3.0",
            "relationship": "independently reconstructed finite-hole abstraction; not a byte-for-byte copy",
        },
        "frozen_skeleton": {
            "roles": ["Alice", "Bob"],
            "message_flow": [
                "Alice -> Bob: aenc(<Alice, Na>, pk(Bob))",
                "Bob -> Alice: aenc(<Na, Nb, Bob>, pk(Alice))",
                "Alice -> Bob: aenc(Nb, pk(Bob))",
            ],
            "cryptography": ["Alice and Bob long-term public encryption keys"],
            "bindings": ["initiator identity", "responder identity in message 2", "Na", "Nb"],
            "event_contract": [
                "Initiated(Alice, Bob, Na)",
                "Responded(Bob, Alice, Na, Nb)",
                "AliceCommit(Alice, Bob, Na, Nb)",
                "BobCommit(Bob, Alice, Na, Nb)",
            ],
            "security_contract": ["executability", "mutual agreement", "nonce secrecy"],
        },
        "holes": [
            _identifier_hole("NeedhamSchroederLowe"),
            _enum_hole(
                "authentication_kind",
                "认证强度",
                ["noninjective_agreement", "injective_agreement"],
                "injective_agreement",
                "只改变认证引理强度，不改变三消息协议骨架。",
            ),
        ],
        "certificate": {
            "scope": "reference_backed_structural_abstraction_and_instantiated_model",
            "reference_status": "requires_runtime_reverification",
            "host_enforced": [
                "finite typed completion",
                "Lowe responder-identity binding in message two",
                "three-message nonce echo and confirmation order",
                "deterministic Protocol DSL and Tamarin compilation",
            ],
            "not_established": [
                "semantic equivalence to every upstream NSL modeling choice",
                "computational cryptographic security",
                "security of an instance until its Tamarin run succeeds",
            ],
        },
    },
    "signed_delivery/v1": {
        "schema_version": SKETCH_SCHEMA_VERSION,
        "sketch_id": "signed_delivery/v1",
        "title": "签名绑定的单向交付",
        "summary": "Alice 对发送方、接收方与新鲜载荷组成的 transcript 签名，Bob 验证后提交认证事件。",
        "family": "signed_challenge_response",
        "builder": "signed_delivery",
        "frozen_skeleton": {
            "roles": ["Alice", "Bob"],
            "message_flow": ["Alice -> Bob: <Alice, Bob, Payload, Signature>"],
            "cryptography": ["Alice long-term signing key", "public verification key"],
            "bindings": ["sender identity", "receiver identity", "fresh payload"],
            "event_contract": ["Sent(Alice, Bob, Payload)", "Delivered(Alice, Bob, Payload)"],
            "security_contract": ["executability", "agreement"],
        },
        "holes": [_identifier_hole("SignedDelivery"), *_COMMON_HOLES],
        "certificate": {
            "scope": "structural_and_instantiated_model",
            "reference_status": "requires_runtime_reverification",
            "host_enforced": [
                "finite typed completion",
                "identity and transcript binding",
                "signature verification before Delivered",
                "deterministic Protocol DSL and Tamarin compilation",
            ],
            "not_established": [
                "natural-language semantic fidelity",
                "security outside the declared Dolev-Yao model",
                "injective agreement without responder-side replay protection",
                "security of an instance until its Tamarin run succeeds",
            ],
        },
    },
    "symmetric_confidential_delivery/v1": {
        "schema_version": SKETCH_SCHEMA_VERSION,
        "sketch_id": "symmetric_confidential_delivery/v1",
        "title": "对称密钥机密交付",
        "summary": "Alice 与 Bob 使用预共享密钥保护新鲜载荷，同时验证可执行性、认证与机密性。",
        "family": "authenticated_encryption_symbolic",
        "builder": "symmetric_delivery",
        "frozen_skeleton": {
            "roles": ["Alice", "Bob"],
            "message_flow": ["Alice -> Bob: senc(<Alice, Bob, Payload>, kab)"],
            "cryptography": ["Alice/Bob pre-shared symmetric key"],
            "bindings": ["sender identity", "receiver identity", "fresh payload"],
            "event_contract": ["Sent(Alice, Bob, Payload)", "Delivered(Alice, Bob, Payload)"],
            "security_contract": ["executability", "agreement", "secrecy"],
        },
        "holes": [_identifier_hole("SymmetricConfidentialDelivery"), *_COMMON_HOLES],
        "certificate": {
            "scope": "structural_and_instantiated_model",
            "reference_status": "requires_runtime_reverification",
            "host_enforced": [
                "finite typed completion",
                "identity and payload binding inside encryption",
                "decryption before Delivered",
                "deterministic Protocol DSL and Tamarin compilation",
            ],
            "not_established": [
                "natural-language semantic fidelity",
                "computational cryptographic security",
                "injective agreement without responder-side replay protection",
                "security of an instance until its Tamarin run succeeds",
            ],
        },
    },
}


def _public_sketch(sketch: Mapping[str, Any]) -> dict[str, Any]:
    result = copy.deepcopy(dict(sketch))
    result.pop("builder", None)
    result["sketch_sha256"] = canonical_sha256(result)
    result["completion_contract"] = protocol_sketch_completion_contract(
        str(result["sketch_id"]), _sketch=sketch
    )
    return result


def list_protocol_sketches() -> list[dict[str, Any]]:
    """Return stable public registry entries without executable builder names."""

    legacy = [_public_sketch(_SKETCHES[key]) for key in sorted(_SKETCHES)]
    certified = []
    for row in list_certified_protocol_sketches():
        public = copy.deepcopy(row)
        public["completion_contract"] = certified_completion_contract(row["sketch_id"])
        certified.append(public)
    return [*legacy, *certified]


def get_protocol_sketch(sketch_id: str) -> dict[str, Any]:
    sketch = _SKETCHES.get(sketch_id)
    if sketch is not None:
        return _public_sketch(sketch)
    try:
        result = get_certified_protocol_sketch(sketch_id)
        result["completion_contract"] = certified_completion_contract(sketch_id)
        return result
    except CertifiedSketchError as exc:
        raise ProtocolSketchError(str(exc)) from exc


def protocol_sketch_completion_contract(
    sketch_id: str, *, _sketch: Mapping[str, Any] | None = None
) -> dict[str, Any]:
    sketch = _sketch or _SKETCHES.get(sketch_id)
    if sketch is None:
        try:
            return certified_completion_contract(sketch_id)
        except CertifiedSketchError as exc:
            raise ProtocolSketchError(str(exc)) from exc
    properties: dict[str, Any] = {}
    required: list[str] = []
    for hole in sketch["holes"]:
        hole_id = str(hole["id"])
        required.append(hole_id)
        if hole["kind"] == "enum":
            properties[hole_id] = {
                "type": "string",
                "enum": list(hole["allowed_values"]),
            }
        else:
            properties[hole_id] = {
                "type": "string",
                "pattern": str(hole["pattern"]),
            }
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": f"Completion for {sketch_id}",
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": False,
    }


def validate_sketch_completion(
    sketch_id: str, completion: Mapping[str, Any] | None
) -> dict[str, Any]:
    sketch = _SKETCHES.get(sketch_id)
    if sketch is None:
        try:
            return validate_certified_completion(sketch_id, completion)
        except CertifiedSketchError as exc:
            raise ProtocolSketchError(str(exc)) from exc
    supplied = dict(completion or {})
    holes = {str(row["id"]): row for row in sketch["holes"]}
    unknown = sorted(set(supplied) - set(holes))
    if unknown:
        raise ProtocolSketchError(
            "completion contains undeclared holes: " + ", ".join(unknown)
        )
    normalized: dict[str, str] = {}
    for hole_id, hole in holes.items():
        value = supplied.get(hole_id, hole.get("default"))
        if not isinstance(value, str):
            raise ProtocolSketchError(f"hole {hole_id} must be a string")
        if hole["kind"] == "enum":
            if value not in hole["allowed_values"]:
                raise ProtocolSketchError(
                    f"hole {hole_id} must be one of: "
                    + ", ".join(hole["allowed_values"])
                )
        elif not IDENTIFIER_RE.fullmatch(value):
            raise ProtocolSketchError(
                f"hole {hole_id} must be a bounded Tamarin identifier"
            )
        normalized[hole_id] = value
    return {
        "schema_version": COMPLETION_SCHEMA_VERSION,
        "sketch_id": sketch_id,
        "passed": True,
        "completion": normalized,
        "completion_sha256": canonical_sha256(normalized),
    }


def _var(name: str, term_type: str) -> dict[str, str]:
    return {"kind": "variable", "name": name, "type": term_type}


def _agent(role: str) -> dict[str, str]:
    return {"kind": "agent", "role": role}


def _constant(value: str, term_type: str = "message") -> dict[str, str]:
    return {"kind": "public_constant", "value": value, "type": term_type}


def _tuple(*items: dict[str, Any]) -> dict[str, Any]:
    return {"kind": "tuple", "items": list(items)}


def _base_delivery(completion: Mapping[str, str]) -> dict[str, Any]:
    payload_type = completion["payload_type"]
    sent = {
        "action": "Sent",
        "arguments": [_agent("Alice"), _agent("Bob"), _var("Payload", payload_type)],
    }
    delivered = {
        "action": "Delivered",
        "arguments": [_agent("Alice"), _agent("Bob"), _var("Payload", payload_type)],
    }
    return {
        "schema_version": "1.0",
        "protocol_id": completion["protocol_id"],
        "roles": [
            {"id": "Alice", "initial_knowledge": []},
            {"id": "Bob", "initial_knowledge": []},
        ],
        "terms": [{"id": "Payload", "type": payload_type, "owner": "Alice"}],
        "long_term_keys": [],
        "shared_keys": [],
        "states": [],
        "transitions": [],
        "compromise_capabilities": [],
        "honest_trace": ["alice_send", "bob_receive"],
        "security_properties": [
            {
                "id": "executable",
                "kind": "exists_trace",
                "events": [sent, delivered],
                "compromise_exceptions": [],
            },
            {
                "id": "delivery_authentication",
                "kind": completion["authentication_kind"],
                "events": [sent, delivered],
                "compromise_exceptions": [],
            },
        ],
        "ambiguities": [],
    }


def _signed_delivery(completion: Mapping[str, str]) -> dict[str, Any]:
    dsl = _base_delivery(completion)
    payload_type = completion["payload_type"]
    transcript = _tuple(
        _agent("Alice"), _agent("Bob"), _var("Payload", payload_type)
    )
    signature = {
        "kind": "signature",
        "message": transcript,
        "key": {"kind": "long_term_private_key", "key_id": "alice_signing"},
    }
    dsl["long_term_keys"] = [
        {"id": "alice_signing", "owner": "Alice", "public": "pk_alice"}
    ]
    dsl["terms"].append({"id": "Sig", "type": "signature", "owner": None})
    dsl["transitions"] = [
        {
            "id": "alice_send",
            "role": "Alice",
            "pre_state": None,
            "receive": None,
            "fresh": [
                {"name": "Payload", "type": payload_type, "owner": "Alice"}
            ],
            "requires_knowledge": ["alice_signing"],
            "let_bindings": [],
            "send": _tuple(
                _agent("Alice"),
                _agent("Bob"),
                _var("Payload", payload_type),
                signature,
            ),
            "post_state": None,
            "knowledge_effects": [{"term": "Payload", "origin": "fresh"}],
            "emitted_actions": [
                {
                    "name": "Sent",
                    "arguments": copy.deepcopy(
                        dsl["security_properties"][0]["events"][0]["arguments"]
                    ),
                }
            ],
        },
        {
            "id": "bob_receive",
            "role": "Bob",
            "pre_state": None,
            "receive": _tuple(
                _agent("Alice"),
                _agent("Bob"),
                _var("Payload", payload_type),
                _var("Sig", "signature"),
            ),
            "fresh": [],
            "requires_knowledge": [],
            "let_bindings": [
                {
                    "name": "Valid",
                    "term": {
                        "kind": "signature_verify",
                        "signature": _var("Sig", "signature"),
                        "message": transcript,
                        "key": {"kind": "public_key", "key_id": "alice_signing"},
                    },
                }
            ],
            "send": None,
            "post_state": None,
            "knowledge_effects": [
                {"term": "Payload", "origin": "received"},
                {"term": "Sig", "origin": "received"},
            ],
            "emitted_actions": [
                {
                    "name": "Delivered",
                    "arguments": copy.deepcopy(
                        dsl["security_properties"][0]["events"][1]["arguments"]
                    ),
                }
            ],
        },
    ]
    return dsl


def _symmetric_delivery(completion: Mapping[str, str]) -> dict[str, Any]:
    dsl = _base_delivery(completion)
    payload_type = completion["payload_type"]
    transcript = _tuple(
        _agent("Alice"), _agent("Bob"), _var("Payload", payload_type)
    )
    encrypted = {
        "kind": "symmetric_encrypt",
        "message": transcript,
        "key": {"kind": "shared_key", "key_id": "kab"},
    }
    dsl["shared_keys"] = [{"id": "kab", "owners": ["Alice", "Bob"]}]
    dsl["security_properties"].append(
        {
            "id": "payload_secrecy",
            "kind": "secrecy",
            "events": [dsl["security_properties"][0]["events"][0]],
            "secret": _var("Payload", payload_type),
            "compromise_exceptions": [],
        }
    )
    dsl["transitions"] = [
        {
            "id": "alice_send",
            "role": "Alice",
            "pre_state": None,
            "receive": None,
            "fresh": [
                {"name": "Payload", "type": payload_type, "owner": "Alice"}
            ],
            "requires_knowledge": ["kab"],
            "let_bindings": [],
            "send": encrypted,
            "post_state": None,
            "knowledge_effects": [{"term": "Payload", "origin": "fresh"}],
            "emitted_actions": [
                {
                    "name": "Sent",
                    "arguments": copy.deepcopy(
                        dsl["security_properties"][0]["events"][0]["arguments"]
                    ),
                }
            ],
        },
        {
            "id": "bob_receive",
            "role": "Bob",
            "pre_state": None,
            "receive": encrypted,
            "fresh": [],
            "requires_knowledge": ["kab"],
            "let_bindings": [],
            "send": None,
            "post_state": None,
            "knowledge_effects": [{"term": "Payload", "origin": "received"}],
            "emitted_actions": [
                {
                    "name": "Delivered",
                    "arguments": copy.deepcopy(
                        dsl["security_properties"][0]["events"][1]["arguments"]
                    ),
                }
            ],
        },
    ]
    return dsl


def _needham_schroeder_lowe(completion: Mapping[str, str]) -> dict[str, Any]:
    na = _var("Na", "nonce")
    nb = _var("Nb", "nonce")
    initiated = {"action": "Initiated", "arguments": [_agent("Alice"), _agent("Bob"), na]}
    responded = {"action": "Responded", "arguments": [_agent("Bob"), _agent("Alice"), na, nb]}
    alice_commit = {"action": "AliceCommit", "arguments": [_agent("Alice"), _agent("Bob"), na, nb]}
    bob_commit = {"action": "BobCommit", "arguments": [_agent("Bob"), _agent("Alice"), na, nb]}
    message_one = {
        "kind": "asymmetric_encrypt",
        "message": _tuple(_constant("NSL1"), na, _agent("Alice")),
        "key": {"kind": "public_key", "key_id": "bob_encryption"},
    }
    message_two = {
        "kind": "asymmetric_encrypt",
        "message": _tuple(_constant("NSL2"), na, nb, _agent("Bob")),
        "key": {"kind": "public_key", "key_id": "alice_encryption"},
    }
    message_three = {
        "kind": "asymmetric_encrypt",
        "message": _tuple(_constant("NSL3"), nb),
        "key": {"kind": "public_key", "key_id": "bob_encryption"},
    }
    return {
        "schema_version": "1.0",
        "protocol_id": completion["protocol_id"],
        "roles": [
            {"id": "Alice", "initial_knowledge": []},
            {"id": "Bob", "initial_knowledge": []},
        ],
        "terms": [
            {"id": "Na", "type": "nonce", "owner": "Alice"},
            {"id": "Nb", "type": "nonce", "owner": "Bob"},
        ],
        "long_term_keys": [
            {"id": "alice_encryption", "owner": "Alice", "public": "pk_alice"},
            {"id": "bob_encryption", "owner": "Bob", "public": "pk_bob"},
        ],
        "shared_keys": [],
        "states": [
            {
                "id": "AliceWaiting",
                "owner": "Alice",
                "persistent": False,
                "initial": False,
                "fields": [{"name": "Na", "type": "nonce"}],
            },
            {
                "id": "BobWaiting",
                "owner": "Bob",
                "persistent": False,
                "initial": False,
                "fields": [
                    {"name": "Na", "type": "nonce"},
                    {"name": "Nb", "type": "nonce"},
                ],
            },
        ],
        "transitions": [
            {
                "id": "alice_initiate",
                "role": "Alice",
                "pre_state": None,
                "receive": None,
                "fresh": [{"name": "Na", "type": "nonce", "owner": "Alice"}],
                "requires_knowledge": [],
                "let_bindings": [],
                "send": message_one,
                "post_state": {"state": "AliceWaiting", "arguments": [na]},
                "knowledge_effects": [{"term": "Na", "origin": "fresh"}],
                "emitted_actions": [{"name": "Initiated", "arguments": initiated["arguments"]}],
            },
            {
                "id": "bob_respond",
                "role": "Bob",
                "pre_state": None,
                "receive": message_one,
                "fresh": [{"name": "Nb", "type": "nonce", "owner": "Bob"}],
                "requires_knowledge": ["bob_encryption"],
                "let_bindings": [],
                "send": message_two,
                "post_state": {"state": "BobWaiting", "arguments": [na, nb]},
                "knowledge_effects": [
                    {"term": "Na", "origin": "received"},
                    {"term": "Nb", "origin": "fresh"},
                ],
                "emitted_actions": [{"name": "Responded", "arguments": responded["arguments"]}],
            },
            {
                "id": "alice_confirm",
                "role": "Alice",
                "pre_state": {"state": "AliceWaiting", "arguments": [na]},
                "receive": message_two,
                "fresh": [],
                "requires_knowledge": ["alice_encryption"],
                "let_bindings": [],
                "send": message_three,
                "post_state": None,
                "knowledge_effects": [{"term": "Nb", "origin": "received"}],
                "emitted_actions": [{"name": "AliceCommit", "arguments": alice_commit["arguments"]}],
            },
            {
                "id": "bob_finish",
                "role": "Bob",
                "pre_state": {"state": "BobWaiting", "arguments": [na, nb]},
                "receive": message_three,
                "fresh": [],
                "requires_knowledge": ["bob_encryption"],
                "let_bindings": [],
                "send": None,
                "post_state": None,
                "knowledge_effects": [],
                "emitted_actions": [{"name": "BobCommit", "arguments": bob_commit["arguments"]}],
            },
        ],
        "compromise_capabilities": [],
        "honest_trace": ["alice_initiate", "bob_respond", "alice_confirm", "bob_finish"],
        "security_properties": [
            {
                "id": "executable",
                "kind": "exists_trace",
                "events": [initiated, responded, alice_commit, bob_commit],
                "compromise_exceptions": [],
            },
            {
                "id": "alice_authentication",
                "kind": completion["authentication_kind"],
                "events": [responded, alice_commit],
                "compromise_exceptions": [],
            },
            {
                "id": "bob_authentication",
                "kind": completion["authentication_kind"],
                "events": [alice_commit, bob_commit],
                "compromise_exceptions": [],
            },
            {
                "id": "initiator_nonce_secrecy",
                "kind": "secrecy",
                "events": [alice_commit],
                "secret": na,
                "compromise_exceptions": [],
            },
            {
                "id": "responder_nonce_secrecy",
                "kind": "secrecy",
                "events": [bob_commit],
                "secret": nb,
                "compromise_exceptions": [],
            },
        ],
        "ambiguities": [],
    }


_BUILDERS = {
    "needham_schroeder_lowe": _needham_schroeder_lowe,
    "signed_delivery": _signed_delivery,
    "symmetric_delivery": _symmetric_delivery,
}


def instantiate_protocol_sketch(
    sketch_id: str, completion: Mapping[str, Any] | None = None
) -> dict[str, Any]:
    sketch = _SKETCHES.get(sketch_id)
    if sketch is None:
        try:
            return compile_certified_protocol_sketch(sketch_id, completion)
        except CertifiedSketchError as exc:
            raise ProtocolSketchError(str(exc)) from exc
    completion_report = validate_sketch_completion(sketch_id, completion)
    normalized = completion_report["completion"]
    dsl = _BUILDERS[str(sketch["builder"])](normalized)
    validation = validate_protocol_dsl(dsl)
    if not validation["passed"]:
        codes = ", ".join(
            str(row.get("code", "unknown")) for row in validation["violations"]
        )
        raise ProtocolSketchError(f"host sketch produced invalid Protocol DSL: {codes}")
    public = _public_sketch(sketch)
    return {
        "schema_version": COMPLETION_SCHEMA_VERSION,
        "sketch_id": sketch_id,
        "sketch_sha256": public["sketch_sha256"],
        "completion": normalized,
        "completion_sha256": completion_report["completion_sha256"],
        "frozen_skeleton": public["frozen_skeleton"],
        "certificate": public["certificate"],
        "protocol_dsl": validation["protocol_dsl"],
        "dsl_validation": validation,
        "instance_sha256": canonical_sha256(
            {
                "sketch_sha256": public["sketch_sha256"],
                "completion": normalized,
                "protocol_dsl": validation["protocol_dsl"],
            }
        ),
    }


def compile_protocol_sketch(
    sketch_id: str, completion: Mapping[str, Any] | None = None
) -> dict[str, Any]:
    if sketch_id not in _SKETCHES:
        try:
            return compile_certified_protocol_sketch(sketch_id, completion)
        except CertifiedSketchError as exc:
            raise ProtocolSketchError(str(exc)) from exc
    instance = instantiate_protocol_sketch(sketch_id, completion)
    compiled = compile_protocol_dsl(instance["protocol_dsl"])
    return {
        **instance,
        "model_spthy": compiled["model_spthy"],
        "model_sha256": compiled["model_sha256"],
        "property_ast": compiled["property_ast"],
        "compiler_report": compiled.get("compiler_report", {}),
        "rule_ast": compiled.get("rule_ast"),
        "scoped_ir": compiled.get("scoped_ir"),
        "local_derivability": compiled.get("local_derivability"),
        "tamarin_plan": compiled.get("tamarin_plan"),
        "codegen_units": compiled.get("codegen_units"),
    }
