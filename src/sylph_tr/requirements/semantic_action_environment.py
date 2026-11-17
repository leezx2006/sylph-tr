"""Trusted requirement environment and its closed admission checks.

Implementation extracted from semantic_action_plan; the legacy module reexports
these definitions. No additional protocol semantics or proof authority.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any, Mapping

from sylph_tr.generation.planning.semantic_action_types import EVENT_KINDS
from sylph_tr.generation.planning.semantic_action_types import GOAL_KINDS
from sylph_tr.generation.planning.semantic_action_types import KEY_KINDS
from sylph_tr.generation.planning.semantic_action_types import REQUIREMENT_ENVIRONMENT_VERSION
from sylph_tr.generation.planning.semantic_action_types import SemanticActionError
from sylph_tr.generation.planning.semantic_action_types import SemanticType
from sylph_tr.generation.planning.semantic_action_types import TRUST_SOURCES
from sylph_tr.generation.planning.semantic_action_types import _dsl_type
from sylph_tr.generation.planning.semantic_action_types import _exact_keys
from sylph_tr.generation.planning.semantic_action_types import _identifier
from sylph_tr.generation.planning.semantic_action_types import _list
from sylph_tr.generation.planning.semantic_action_types import _object
from sylph_tr.generation.planning.semantic_action_types import _verification_private_pair
from sylph_tr.generation.planning.semantic_action_types import parse_semantic_type


@dataclass(frozen=True, slots=True)
class RequirementEnvironment:
    protocol_id: str
    roles: tuple[str, ...]
    initial_values: Mapping[str, tuple[str, ...]]
    values: Mapping[str, SemanticType]
    value_creators: Mapping[str, str | None]
    public_values: frozenset[str]
    keys: Mapping[str, Mapping[str, Any]]
    messages: Mapping[str, Mapping[str, Any]]
    states: Mapping[str, Mapping[str, Any]]
    events: Mapping[str, Mapping[str, Any]]
    security_goals: tuple[Mapping[str, Any], ...]
    semantic_relations: Mapping[str, Any] | None
    provenance: Mapping[str, Any] | None
    normalized: Mapping[str, Any]


def validate_requirement_environment(raw: Any) -> RequirementEnvironment:
    value = _object(raw, path="requirement_environment")
    _exact_keys(
        value,
        {
            "schema_version",
            "protocol_id",
            "roles",
            "values",
            "keys",
            "messages",
            "states",
            "events",
            "security_goals",
        },
        {"provenance", "semantic_relations", "translation_profile"},
        path="requirement_environment",
    )
    if value["schema_version"] != REQUIREMENT_ENVIRONMENT_VERSION:
        raise SemanticActionError("requirement.version", "schema_version", "unsupported requirement environment version")
    protocol_id = _identifier(value["protocol_id"], path="protocol_id")
    role_rows = _list(value["roles"], path="roles")
    roles: list[str] = []
    initial_values: dict[str, tuple[str, ...]] = {}
    for index, row_raw in enumerate(role_rows):
        row = _object(row_raw, path=f"roles[{index}]")
        _exact_keys(row, {"id", "initial_values"}, set(), path=f"roles[{index}]")
        role_id = _identifier(row["id"], path=f"roles[{index}].id")
        if role_id in roles:
            raise SemanticActionError("requirement.duplicate_role", f"roles[{index}].id", role_id)
        roles.append(role_id)
        initial_values[role_id] = tuple(
            _identifier(item, path=f"roles[{index}].initial_values")
            for item in _list(row["initial_values"], path=f"roles[{index}].initial_values")
        )
    if len(roles) < 2:
        raise SemanticActionError("requirement.roles", "roles", "at least two roles are required")
    role_set = set(roles)

    types: dict[str, SemanticType] = {}
    creators: dict[str, str | None] = {}
    public_values: set[str] = set()
    normalized_values: list[dict[str, Any]] = []
    for index, row_raw in enumerate(_list(value["values"], path="values")):
        row = _object(row_raw, path=f"values[{index}]")
        _exact_keys(row, {"id", "type", "creator", "public"}, set(), path=f"values[{index}]")
        value_id = _identifier(row["id"], path=f"values[{index}].id")
        if value_id in types:
            raise SemanticActionError("requirement.duplicate_value", f"values[{index}].id", value_id)
        semantic_type = parse_semantic_type(row["type"], path=f"values[{index}].type")
        creator = row["creator"]
        if creator is not None:
            creator = _identifier(creator, path=f"values[{index}].creator")
            if creator not in role_set:
                raise SemanticActionError("requirement.unknown_role", f"values[{index}].creator", creator)
        if not isinstance(row["public"], bool):
            raise SemanticActionError("requirement.boolean", f"values[{index}].public", "expected boolean")
        types[value_id] = semantic_type
        creators[value_id] = creator
        if row["public"]:
            public_values.add(value_id)
        normalized_values.append({"id": value_id, "type": semantic_type.to_data(), "creator": creator, "public": row["public"]})

    for role, refs in initial_values.items():
        for ref in refs:
            if ref not in types:
                raise SemanticActionError("requirement.unknown_value", f"roles.{role}.initial_values", ref)

    keys: dict[str, dict[str, Any]] = {}
    normalized_keys: list[dict[str, Any]] = []
    for index, row_raw in enumerate(_list(value["keys"], path="keys")):
        row = _object(row_raw, path=f"keys[{index}]")
        optional_key_fields = ({"paired_with"} if row.get("kind") in {"encryption_public", "verification_public"}
                               else {"initialization"} if row.get("kind") in {"signing_private", "decryption_private"} else set())
        _exact_keys(row, {"id", "kind", "owner", "owners", "trust_source"}, optional_key_fields, path=f"keys[{index}]")
        key_id = _identifier(row["id"], path=f"keys[{index}].id")
        kind = str(row["kind"])
        if key_id in keys or kind not in KEY_KINDS:
            raise SemanticActionError("requirement.key", f"keys[{index}]", "duplicate or unsupported key")
        owner = row["owner"]
        if owner is not None:
            owner = _identifier(owner, path=f"keys[{index}].owner")
        owners = tuple(sorted(_identifier(item, path=f"keys[{index}].owners") for item in _list(row["owners"], path=f"keys[{index}].owners")))
        if (owner is not None and owner not in role_set) or any(item not in role_set for item in owners):
            raise SemanticActionError("requirement.unknown_role", f"keys[{index}]", "key owner is undeclared")
        if kind in {"signing_private", "verification_public", "encryption_public", "decryption_private"} and owner is None:
            raise SemanticActionError("requirement.key_owner", f"keys[{index}].owner", "single owner required")
        if kind == "shared" and (len(owners) != 2 or len(set(owners)) != 2):
            raise SemanticActionError("requirement.key_owners", f"keys[{index}].owners", "two owners required")
        trust_source = str(row["trust_source"])
        if trust_source not in TRUST_SOURCES:
            raise SemanticActionError("requirement.trust_source", f"keys[{index}].trust_source", trust_source)
        normalized = {"id": key_id, "kind": kind, "owner": owner, "owners": list(owners), "trust_source": trust_source}
        if "initialization" in row:
            if row["initialization"] not in ("repeatable", "at_most_once"):
                raise SemanticActionError("requirement.key_initialization", f"keys[{index}].initialization", "expected repeatable or at_most_once; no implicit rotation or existence guarantee")
            normalized["initialization"] = row["initialization"]
        if kind == "encryption_public" or "paired_with" in row:
            if not isinstance(row.get("paired_with"), str):
                raise SemanticActionError("requirement.key_pair", f"keys[{index}]", "encryption public key needs an explicit private pair")
            normalized["paired_with"] = _identifier(row["paired_with"], path=f"keys[{index}].paired_with")
        keys[key_id] = normalized
        normalized_keys.append(normalized)

    for key_id, key in keys.items():
        if key["kind"] == "verification_public":
            _verification_private_pair(keys, key_id)
        if key["kind"] == "encryption_public":
            private = keys.get(key["paired_with"], {})
            if private.get("kind") != "decryption_private" or private.get("owner") != key["owner"]:
                raise SemanticActionError("requirement.key_pair", f"keys.{key_id}", "pair must be a declared decryption key of the same owner")

    def has_local_evidence(semantic_type: SemanticType) -> bool:
        return (semantic_type.kind in {"Verified", "SignatureValid"}
                or any(has_local_evidence(item) for item in semantic_type.items)
                or (semantic_type.message_type is not None and has_local_evidence(semantic_type.message_type)))

    def check_crypto_type(semantic_type: SemanticType, path: str) -> None:
        if semantic_type.kind == "Pair" and any(has_local_evidence(item) for item in semantic_type.items):
            raise SemanticActionError("requirement.local_evidence_in_pair", path, "local verification capabilities are not wire fields")
        if semantic_type.kind in {"Signature", "VerificationKey"}:
            owner = semantic_type.signer if semantic_type.kind == "Signature" else semantic_type.owner
            if semantic_type.key_ref is not None:
                key = keys.get(semantic_type.key_ref, {})
                if key.get("kind") != "signing_private" or key.get("owner") != owner:
                    raise SemanticActionError("requirement.crypto_type_key", path, "signature/public-key type requires the exact same-owner signing private key ID")
            elif sum(key["kind"] == "signing_private" and key["owner"] == owner for key in keys.values()) > 1:
                raise SemanticActionError("requirement.signature_key_ambiguous", path, "multiple signing keys require an explicit type key_ref")
        if semantic_type.kind == "Ciphertext":
            key = keys.get(str(semantic_type.key_ref), {})
            if key.get("kind") != "encryption_public" or key.get("owner") != semantic_type.owner:
                raise SemanticActionError("requirement.crypto_type_key", path, "ciphertext key identity and owner must match a declared encryption key")
            if semantic_type.message_type is not None and has_local_evidence(semantic_type.message_type):
                raise SemanticActionError("requirement.local_evidence_in_ciphertext", path, "local verification capabilities cannot be encoded as ciphertext payloads")
        if semantic_type.message_type is not None:
            check_crypto_type(semantic_type.message_type, path + ".message_type")
        for i, item in enumerate(semantic_type.items):
            check_crypto_type(item, f"{path}.items[{i}]")

    for ref, semantic_type in types.items():
        check_crypto_type(semantic_type, f"values.{ref}.type")

    def refs(raw_refs: Any, *, path: str, unique: bool = True) -> tuple[str, ...]:
        result = tuple(_identifier(item, path=path) for item in _list(raw_refs, path=path))
        unknown = [item for item in result if item not in types]
        if unknown:
            raise SemanticActionError("requirement.unknown_value", path, str(unknown))
        if unique and len(set(result)) != len(result):
            raise SemanticActionError("requirement.duplicate_reference", path, "references must be unique")
        return result

    messages: dict[str, dict[str, Any]] = {}
    normalized_messages: list[dict[str, Any]] = []
    for index, row_raw in enumerate(_list(value["messages"], path="messages")):
        row = _object(row_raw, path=f"messages[{index}]")
        _exact_keys(row, {"id", "sender", "receiver", "fields"}, set(), path=f"messages[{index}]")
        message_id = _identifier(row["id"], path=f"messages[{index}].id")
        sender = _identifier(row["sender"], path=f"messages[{index}].sender")
        receiver = _identifier(row["receiver"], path=f"messages[{index}].receiver")
        if message_id in messages or sender not in role_set or receiver not in role_set:
            raise SemanticActionError("requirement.message", f"messages[{index}]", "duplicate message or unknown role")
        normalized = {"id": message_id, "sender": sender, "receiver": receiver, "fields": list(refs(row["fields"], path=f"messages[{index}].fields"))}
        if any(types[ref].kind == "SignatureValid" for ref in normalized["fields"]):
            raise SemanticActionError("requirement.local_evidence_on_wire", f"messages[{index}].fields",
                                      "received-key signature validity is local evidence")
        messages[message_id] = normalized
        normalized_messages.append(normalized)

    states: dict[str, dict[str, Any]] = {}
    normalized_states: list[dict[str, Any]] = []
    for index, row_raw in enumerate(_list(value["states"], path="states")):
        row = _object(row_raw, path=f"states[{index}]")
        _exact_keys(row, {"id", "owner", "access_roles", "persistent", "initial", "fields"}, set(), path=f"states[{index}]")
        state_id = _identifier(row["id"], path=f"states[{index}].id")
        owner = _identifier(row["owner"], path=f"states[{index}].owner")
        access = tuple(_identifier(item, path=f"states[{index}].access_roles") for item in _list(row["access_roles"], path=f"states[{index}].access_roles"))
        if state_id in states or owner not in role_set or any(item not in role_set for item in access):
            raise SemanticActionError("requirement.state", f"states[{index}]", "duplicate state or unknown role")
        if not isinstance(row["persistent"], bool) or not isinstance(row["initial"], bool):
            raise SemanticActionError("requirement.boolean", f"states[{index}]", "state flags must be boolean")
        normalized = {"id": state_id, "owner": owner, "access_roles": sorted(set(access) | {owner}), "persistent": row["persistent"], "initial": row["initial"], "fields": list(refs(row["fields"], path=f"states[{index}].fields"))}
        if normalized["initial"] and any(types[ref].kind in {"Verified", "SignatureValid"} for ref in normalized["fields"]):
            raise SemanticActionError(
                "requirement.initial_verified_state", f"states[{index}].fields",
                "initial state cannot manufacture Verified evidence; explicit validated verification must precede storage",
            )
        states[state_id] = normalized
        normalized_states.append(normalized)

    events: dict[str, dict[str, Any]] = {}
    normalized_events: list[dict[str, Any]] = []
    for index, row_raw in enumerate(_list(value["events"], path="events")):
        row = _object(row_raw, path=f"events[{index}]")
        _exact_keys(
            row,
            {"id", "kind", "arguments", "guard_verified"},
            {"emitter_roles"},
            path=f"events[{index}]",
        )
        event_id = _identifier(row["id"], path=f"events[{index}].id")
        kind = str(row["kind"])
        if event_id in events or kind not in EVENT_KINDS:
            raise SemanticActionError("requirement.event", f"events[{index}]", "duplicate or unsupported event")
        arguments = refs(row["arguments"], path=f"events[{index}].arguments")
        guards = refs(row["guard_verified"], path=f"events[{index}].guard_verified")
        emitter_roles = tuple(
            _identifier(item, path=f"events[{index}].emitter_roles")
            for item in _list(
                row.get("emitter_roles", sorted(role_set)),
                path=f"events[{index}].emitter_roles",
            )
        )
        if not emitter_roles or len(set(emitter_roles)) != len(emitter_roles):
            raise SemanticActionError(
                "requirement.event_emitters",
                f"events[{index}].emitter_roles",
                "event emitter roles must be non-empty and unique",
            )
        if any(item not in role_set for item in emitter_roles):
            raise SemanticActionError(
                "requirement.event_emitters",
                f"events[{index}].emitter_roles",
                "event emitter role is not declared",
            )
        for guard in guards:
            if types[guard].kind != "Verified":
                raise SemanticActionError("requirement.event_guard", f"events[{index}].guard_verified", f"{guard} is not Verified")
        if kind == "commit" and not guards:
            raise SemanticActionError("requirement.commit_guard", f"events[{index}]", "commit requires explicit verified evidence")
        normalized = {
            "id": event_id,
            "kind": kind,
            "arguments": list(arguments),
            "guard_verified": list(guards),
            "emitter_roles": sorted(emitter_roles),
        }
        events[event_id] = normalized
        normalized_events.append(normalized)

    goals: list[dict[str, Any]] = []
    for index, row_raw in enumerate(_list(value["security_goals"], path="security_goals")):
        row = _object(row_raw, path=f"security_goals[{index}]")
        if row.get("kind") == "authentication_evidence":
            from sylph_tr.compiler.authentication_evidence import validate_evidence
            _exact_keys(row, {"id", "kind", "evidence"}, set(), path=f"security_goals[{index}]")
            goal_id = _identifier(row["id"], path=f"security_goals[{index}].id")
            signatures = {key: [_dsl_type(types[ref]) for ref in event["arguments"]] for key, event in events.items()}
            try:
                # Main-protocol identities are value refs (e.g. 'alice_id'),
                # while fixed evidence agents compile as role constants
                # (e.g. 'Alice'). This environment declares no binding between
                # those namespaces, so accepting fixed agents can make the
                # trigger vacuous. Bound agent variables preserve observations.
                evidence = validate_evidence(row["evidence"], signatures, allow_fixed_agents=False)
            except (ValueError, TypeError, KeyError) as exc:
                raise SemanticActionError("requirement.authentication_evidence", f"security_goals[{index}]", str(exc)) from exc
            goals.append({"id": goal_id, "kind": "authentication_evidence", "evidence": evidence})
            continue
        _exact_keys(row, {"id", "kind", "running_event", "commit_event", "secret_ref"}, {"argument_correspondence", "execution_witness"}, path=f"security_goals[{index}]")
        goal_id = _identifier(row["id"], path=f"security_goals[{index}].id")
        kind = str(row["kind"])
        if kind not in GOAL_KINDS:
            raise SemanticActionError("requirement.goal_kind", f"security_goals[{index}].kind", kind)
        running = row["running_event"]
        commit = row["commit_event"]
        secret = row["secret_ref"]
        for key, ref in (("running_event", running), ("commit_event", commit)):
            if ref is not None and ref not in events:
                raise SemanticActionError("requirement.unknown_event", f"security_goals[{index}].{key}", str(ref))
        if secret is not None and secret not in types:
            raise SemanticActionError("requirement.unknown_value", f"security_goals[{index}].secret_ref", str(secret))
        if kind in {"injective_agreement", "noninjective_agreement", "session_key_consistency"} and (
            running is None
            or commit is None
            or events[running]["kind"] != "running"
            or events[commit]["kind"] != "commit"
        ):
            raise SemanticActionError("requirement.injective_events", f"security_goals[{index}]", "running and commit events are required")
        if kind == "session_key_consistency" and any(
            not any(types[ref].kind == "SessionKey" for ref in events[event_id]["arguments"])
            for event_id in (running, commit)
        ):
            raise SemanticActionError(
                "requirement.session_key_consistency_key", f"security_goals[{index}]",
                "both key-consistency events must carry a SessionKey observation",
            )
        if kind == "secrecy" and secret is None:
            raise SemanticActionError("requirement.secret", f"security_goals[{index}]", "secret_ref is required")
        if kind == "secrecy":
            matching_secret_events = [
                event_id
                for event_id, event in events.items()
                if event["kind"] == "secret" and secret in event["arguments"]
            ]
            if len(matching_secret_events) != 1:
                raise SemanticActionError(
                    "requirement.secrecy_event",
                    f"security_goals[{index}]",
                    (
                        f"secrecy goal {goal_id} requires exactly one Secret event "
                        f"carrying {secret}; found {sorted(matching_secret_events)}"
                    ),
                )
        normalized_goal = {"id": goal_id, "kind": kind, "running_event": running, "commit_event": commit, "secret_ref": secret}
        if "execution_witness" in row:
            from sylph_tr.compiler.execution_witness import validate_execution_witness
            try:
                witness = validate_execution_witness(row["execution_witness"])
                ref = witness["session_ref"]
                if kind != "exists_trace" or any(v is not None for v in (running, commit, secret)):
                    raise ValueError("overlap witness must be a standalone exists_trace goal")
                if (ref not in types or types[ref].kind not in {"Nonce", "Challenge", "SessionId"}
                        or creators[ref] is None or ref in public_values):
                    raise ValueError("session_ref must identify a non-public, generated session value")
                if any(k not in keys or keys[k]["kind"] not in {"signing_private", "decryption_private"}
                       for k in witness["single_setup_keys"]):
                    raise ValueError("single_setup_keys must identify long-term private keys")
                normalized_goal["execution_witness"] = witness
            except (ValueError, TypeError, KeyError) as exc:
                raise SemanticActionError("requirement.execution_witness", f"security_goals[{index}]", str(exc)) from exc
        if "argument_correspondence" in row:
            path = f"security_goals[{index}].argument_correspondence"
            if kind not in {"injective_agreement", "noninjective_agreement", "session_key_consistency"}:
                raise SemanticActionError("requirement.agreement_correspondence", path, "only authentication or key agreement supports explicit local-field correspondence")
            pairs = []
            for pair_raw in _list(row["argument_correspondence"], path=path):
                pair = _object(pair_raw, path=path)
                _exact_keys(pair, {"running_ref", "commit_ref"}, set(), path=path)
                left, right = pair["running_ref"], pair["commit_ref"]
                if not isinstance(left, str) or not isinstance(right, str) or left not in events[running]["arguments"] or right not in events[commit]["arguments"]:
                    raise SemanticActionError("requirement.agreement_correspondence", path, "references must be actual arguments of their respective events")
                if types[left] != types[right]:
                    raise SemanticActionError("requirement.agreement_correspondence_type", path, "corresponding observations must have identical semantic types")
                pairs.append({"running_ref": left, "commit_ref": right})
            lefts = [pair["running_ref"] for pair in pairs]
            rights = [pair["commit_ref"] for pair in pairs]
            if (not pairs or len(set(lefts)) != len(lefts) or len(set(rights)) != len(rights)
                or set(lefts) != set(events[running]["arguments"]) or set(rights) != set(events[commit]["arguments"])):
                raise SemanticActionError("requirement.agreement_correspondence_coverage", path, "explicit correspondence must cover every event argument exactly once")
            normalized_goal["argument_correspondence"] = pairs
        elif kind in {"injective_agreement", "noninjective_agreement", "session_key_consistency"} and events[running]["arguments"] != events[commit]["arguments"]:
            raise SemanticActionError("requirement.agreement_correspondence_required", f"security_goals[{index}]", "different local observations require explicit correspondence; names alone must not silently weaken agreement")
        goals.append(normalized_goal)

    normalized_relations: dict[str, Any] | None = None
    if "semantic_relations" in value:
        relations = _object(value["semantic_relations"], path="semantic_relations")
        _exact_keys(
            relations,
            {"transcripts", "hash_bindings", "authentications", "dh_exchanges"},
            {"encryptions", "pairs", "pair_projections", "signature_checks"},
            path="semantic_relations",
        )

        pair_relations: dict[str, list[str]] = {}
        for output, raw_refs in _object(relations.get("pairs", {}), path="semantic_relations.pairs").items():
            components = refs(raw_refs, path=f"semantic_relations.pairs.{output}", unique=False)
            if output not in types or len(components) != 2 or types[output] != SemanticType("Pair", items=tuple(types[ref] for ref in components)):
                raise SemanticActionError("requirement.pair_relation", f"semantic_relations.pairs.{output}", "expected an ordered Pair and its exact component types")
            pair_relations[output] = list(components)
        pair_projections: dict[str, dict[str, Any]] = {}
        for output, raw in _object(relations.get("pair_projections", {}), path="semantic_relations.pair_projections").items():
            path = f"semantic_relations.pair_projections.{output}"
            row = _object(raw, path=path)
            _exact_keys(row, {"pair_ref", "index"}, set(), path=path)
            source = _identifier(row["pair_ref"], path=path)
            index = row["index"]
            if source not in types or types[source].kind != "Pair" or type(index) is not int or index not in (0, 1) or output not in types or types[output] != types[source].items[index]:
                raise SemanticActionError("requirement.pair_projection", path, "projection requires a known Pair, exact index and matching output type")
            pair_projections[output] = {"pair_ref": source, "index": index}

        transcript_relations: dict[str, list[str]] = {}
        for output_ref, raw_components in _object(
            relations["transcripts"], path="semantic_relations.transcripts"
        ).items():
            output = _identifier(output_ref, path="semantic_relations.transcripts")
            components = [
                _identifier(item, path=f"semantic_relations.transcripts.{output}")
                for item in _list(
                    raw_components,
                    path=f"semantic_relations.transcripts.{output}",
                )
            ]
            if (
                output not in types
                or types[output].kind != "Transcript"
                or len(components) < 2
                or len(set(components)) != len(components)
                or any(ref not in types for ref in components)
            ):
                raise SemanticActionError(
                    "requirement.semantic_transcript_relation",
                    f"semantic_relations.transcripts.{output}",
                    "expected a Transcript output and at least two unique known components",
                )
            transcript_relations[output] = components

        hash_relations: dict[str, str] = {}
        for output_ref, input_raw in _object(
            relations["hash_bindings"],
            path="semantic_relations.hash_bindings",
        ).items():
            output = _identifier(output_ref, path="semantic_relations.hash_bindings")
            input_ref = _identifier(
                input_raw, path=f"semantic_relations.hash_bindings.{output}"
            )
            if (
                output not in types
                or input_ref not in types
                or types[output]
                != SemanticType("Hash", message_type=types[input_ref])
            ):
                raise SemanticActionError(
                    "requirement.semantic_hash_relation",
                    f"semantic_relations.hash_bindings.{output}",
                    "hash output/input types do not match",
                )
            hash_relations[output] = input_ref

        authentication_relations: dict[str, dict[str, str]] = {}
        for verified_ref, raw_relation in _object(
            relations["authentications"],
            path="semantic_relations.authentications",
        ).items():
            verified = _identifier(
                verified_ref, path="semantic_relations.authentications"
            )
            relation = _object(
                raw_relation,
                path=f"semantic_relations.authentications.{verified}",
            )
            _exact_keys(
                relation,
                {
                    "kind",
                    "producer_role",
                    "verifier_role",
                    "message_ref",
                    "evidence_ref",
                },
                set(),
                path=f"semantic_relations.authentications.{verified}",
            )
            kind = str(relation["kind"])
            producer = _identifier(
                relation["producer_role"],
                path=f"semantic_relations.authentications.{verified}.producer_role",
            )
            verifier = _identifier(
                relation["verifier_role"],
                path=f"semantic_relations.authentications.{verified}.verifier_role",
            )
            message_ref = _identifier(
                relation["message_ref"],
                path=f"semantic_relations.authentications.{verified}.message_ref",
            )
            evidence_ref = _identifier(
                relation["evidence_ref"],
                path=f"semantic_relations.authentications.{verified}.evidence_ref",
            )
            if (
                kind not in {"signature", "mac"}
                or producer not in role_set
                or verifier not in role_set
                or producer == verifier
                or message_ref not in types
                or evidence_ref not in types
                or verified not in types
                or types[verified]
                != SemanticType("Verified", message_type=types[message_ref])
            ):
                raise SemanticActionError(
                    "requirement.semantic_authentication_relation",
                    f"semantic_relations.authentications.{verified}",
                    "authentication relation is inconsistent with declared roles or types",
                )
            authentication_relations[verified] = {
                "kind": kind,
                "producer_role": producer,
                "verifier_role": verifier,
                "message_ref": message_ref,
                "evidence_ref": evidence_ref,
            }

        signature_check_relations: dict[str, dict[str, str]] = {}
        for validity_ref, raw_relation in _object(
            relations.get("signature_checks", {}), path="semantic_relations.signature_checks"
        ).items():
            path = f"semantic_relations.signature_checks.{validity_ref}"
            valid = _identifier(validity_ref, path=path)
            row = _object(raw_relation, path=path)
            fields = {"signer_role", "verifier_role", "message_ref", "signature_ref",
                      "public_key_ref", "verification_key_id"}
            _exact_keys(row, fields, set(), path=path)
            relation = {field: _identifier(row[field], path=f"{path}.{field}") for field in fields}
            signer, verifier = relation["signer_role"], relation["verifier_role"]
            message = relation["message_ref"]
            key = keys.get(relation["verification_key_id"], {})
            private_id = key.get("paired_with")
            if (signer not in role_set or verifier not in role_set or signer == verifier
                or message not in types or key.get("kind") != "verification_public"
                or key.get("owner") != signer or key.get("trust_source") != "network"
                or not isinstance(private_id, str)
                or types.get(relation["signature_ref"]) != SemanticType(
                    "Signature", signer=signer, message_type=types[message], key_ref=private_id)
                or types.get(relation["public_key_ref"]) != SemanticType(
                    "VerificationKey", owner=signer, key_ref=private_id)
                or types.get(valid) != SemanticType("SignatureValid", message_type=types[message])):
                raise SemanticActionError("requirement.signature_check_relation", path,
                                          "received-key integrity relation must bind one network key, signature, message and local validity witness")
            signature_check_relations[valid] = relation

        dh_relations: dict[str, dict[str, str]] = {}
        for key_ref, raw_relation in _object(
            relations["dh_exchanges"], path="semantic_relations.dh_exchanges"
        ).items():
            session_key = _identifier(
                key_ref, path="semantic_relations.dh_exchanges"
            )
            relation = _object(
                raw_relation,
                path=f"semantic_relations.dh_exchanges.{session_key}",
            )
            _exact_keys(
                relation,
                {
                    "role_a",
                    "role_b",
                    "exponent_a_ref",
                    "exponent_b_ref",
                    "share_a_ref",
                    "share_b_ref",
                },
                set(),
                path=f"semantic_relations.dh_exchanges.{session_key}",
            )
            normalized_relation = {
                field: _identifier(
                    relation[field],
                    path=f"semantic_relations.dh_exchanges.{session_key}.{field}",
                )
                for field in (
                    "role_a",
                    "role_b",
                    "exponent_a_ref",
                    "exponent_b_ref",
                    "share_a_ref",
                    "share_b_ref",
                )
            }
            role_a = normalized_relation["role_a"]
            role_b = normalized_relation["role_b"]
            if (
                session_key not in types
                or types[session_key]
                != SemanticType("SessionKey", owners=tuple(sorted((role_a, role_b))))
                or types.get(normalized_relation["exponent_a_ref"])
                != SemanticType("DhExponent", owner=role_a)
                or types.get(normalized_relation["exponent_b_ref"])
                != SemanticType("DhExponent", owner=role_b)
                or types.get(normalized_relation["share_a_ref"])
                != SemanticType("DhShare", owner=role_a)
                or types.get(normalized_relation["share_b_ref"])
                != SemanticType("DhShare", owner=role_b)
            ):
                raise SemanticActionError(
                    "requirement.semantic_dh_relation",
                    f"semantic_relations.dh_exchanges.{session_key}",
                    "DH relation is inconsistent with declared value types",
                )
            dh_relations[session_key] = normalized_relation

        normalized_relations = {
            **({"pairs": pair_relations} if "pairs" in relations else {}),
            **({"pair_projections": pair_projections} if "pair_projections" in relations else {}),
            "transcripts": transcript_relations,
            "hash_bindings": hash_relations,
            "authentications": authentication_relations,
            **({"signature_checks": signature_check_relations} if "signature_checks" in relations else {}),
            "dh_exchanges": dh_relations,
        }
        if "encryptions" in relations:
            encryption_relations: dict[str, dict[str, str]] = {}
            for cipher, raw_relation in _object(relations["encryptions"], path="semantic_relations.encryptions").items():
                path = f"semantic_relations.encryptions.{cipher}"
                _identifier(cipher, path=path)
                row = _object(raw_relation, path=path)
                fields = {"producer_role", "recipient_role", "message_ref", "decrypted_ref", "public_key_ref"}
                _exact_keys(row, fields, set(), path=path)
                relation = {field: _identifier(row[field], path=f"{path}.{field}") for field in fields}
                message, recovered = relation["message_ref"], relation["decrypted_ref"]
                public = keys.get(relation["public_key_ref"], {})
                if (relation["producer_role"] not in role_set or relation["recipient_role"] not in role_set
                    or public.get("kind") != "encryption_public" or public.get("owner") != relation["recipient_role"]
                    or message not in types or types.get(recovered) != types.get(message)
                    or types.get(cipher) != SemanticType("Ciphertext", owner=relation["recipient_role"], key_ref=relation["public_key_ref"], message_type=types.get(message))):
                    raise SemanticActionError("requirement.semantic_encryption_relation", path, "encryption relation must preserve participants, key pair and exact message types")
                encryption_relations[cipher] = relation
            normalized_relations["encryptions"] = encryption_relations

    normalized_provenance: dict[str, Any] | None = None
    if "provenance" in value:
        provenance = _object(value["provenance"], path="provenance")
        _exact_keys(
            provenance,
            {
                "schema_version",
                "source_kind",
                "natural_language_sha256",
                "requirement_semantic_plan_sha256",
                "threat_assumptions",
                "modeling_abstractions",
            },
            set(),
            path="provenance",
        )
        if provenance["schema_version"] != "sylph-tr.requirement-provenance/1.0":
            raise SemanticActionError("requirement.provenance_version", "provenance.schema_version", "unsupported provenance version")
        if provenance["source_kind"] not in {"model_candidate", "trusted_import"}:
            raise SemanticActionError("requirement.provenance_source", "provenance.source_kind", str(provenance["source_kind"]))
        for field in ("natural_language_sha256", "requirement_semantic_plan_sha256"):
            digest = provenance[field]
            if not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None:
                raise SemanticActionError("requirement.provenance_hash", f"provenance.{field}", "expected SHA-256")
        for field in ("threat_assumptions", "modeling_abstractions"):
            rows = _list(provenance[field], path=f"provenance.{field}")
            if any(not isinstance(item, str) or not item.strip() for item in rows):
                raise SemanticActionError("requirement.provenance_text", f"provenance.{field}", "expected non-empty strings")
        normalized_provenance = {
            "schema_version": provenance["schema_version"],
            "source_kind": provenance["source_kind"],
            "natural_language_sha256": provenance["natural_language_sha256"],
            "requirement_semantic_plan_sha256": provenance["requirement_semantic_plan_sha256"],
            "threat_assumptions": list(provenance["threat_assumptions"]),
            "modeling_abstractions": list(provenance["modeling_abstractions"]),
        }

    normalized = {
        "schema_version": REQUIREMENT_ENVIRONMENT_VERSION,
        "protocol_id": protocol_id,
        "roles": [{"id": role, "initial_values": list(initial_values[role])} for role in roles],
        "values": normalized_values,
        "keys": normalized_keys,
        "messages": normalized_messages,
        "states": normalized_states,
        "events": normalized_events,
        "security_goals": goals,
    }
    if normalized_provenance is not None:
        normalized["provenance"] = normalized_provenance
    if normalized_relations is not None:
        normalized["semantic_relations"] = normalized_relations
    environment = RequirementEnvironment(
        protocol_id=protocol_id,
        roles=tuple(roles),
        initial_values=initial_values,
        values=types,
        value_creators=creators,
        public_values=frozenset(public_values),
        keys=keys,
        messages=messages,
        states=states,
        events=events,
        security_goals=tuple(goals),
        semantic_relations=normalized_relations,
        provenance=normalized_provenance,
        normalized=normalized,
    )
    if "translation_profile" in value:
        from sylph_tr.generation.bounded_signature import validate_translation_profile
        normalized["translation_profile"] = validate_translation_profile(value["translation_profile"], environment)
    return environment
