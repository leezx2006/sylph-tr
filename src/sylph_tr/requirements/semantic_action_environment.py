"""Trusted requirement environment and its closed admission checks.

Implementation extracted from semantic_action_plan; the legacy module reexports
these definitions. No additional protocol semantics or proof authority.
"""
from __future__ import annotations

from dataclasses import dataclass
from copy import deepcopy
import re
from typing import Any, Mapping

from sylph_tr.domain.semantic_types import EVENT_KINDS
from sylph_tr.domain.semantic_types import GOAL_KINDS
from sylph_tr.domain.semantic_types import KEY_KINDS
from sylph_tr.domain.semantic_types import REQUIREMENT_ENVIRONMENT_VERSION
from sylph_tr.domain.semantic_types import SemanticActionError
from sylph_tr.domain.semantic_types import SemanticType
from sylph_tr.domain.semantic_types import TRUST_SOURCES
from sylph_tr.domain.semantic_types import _dsl_type
from sylph_tr.domain.semantic_types import _exact_keys
from sylph_tr.domain.semantic_types import _identifier
from sylph_tr.domain.semantic_types import _list
from sylph_tr.domain.semantic_types import _object
from sylph_tr.domain.semantic_types import _verification_private_pair
from sylph_tr.domain.semantic_types import parse_semantic_type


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
    legacy_semantic_defaults: tuple[str, ...] = ()

    @property
    def semantic_contract(self) -> Mapping[str, Any]:
        """Expose legacy structural compatibility without granting authority."""
        contract = requirement_environment_semantic_contract(self.normalized)
        if self.legacy_semantic_defaults:
            contract.update(mode='legacy_structural_only', missing_explicit_fields=list(self.legacy_semantic_defaults))
        return contract


def requirement_environment_semantic_contract(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Identify explicit semantics; completeness is not confirmation or fidelity."""
    missing = [field for field in ('threat_model', 'provenance') if field not in raw]
    if 'source_semantics' not in raw:
        missing.append('source_semantics')
    elif raw['source_semantics'].get('schema_version') != 'sylph-tr.source-semantics/3.0':
        missing.append('source_semantics.current_occurrence_and_guard_contract')
    def inspect_type(value, path):
        if not isinstance(value, Mapping): return
        if value.get('kind') == 'Mac' and 'key_ref' not in value:
            missing.append(path + '.key_ref')
        if 'message_type' in value: inspect_type(value['message_type'], path + '.message_type')
        for i, item in enumerate(value.get('items', [])): inspect_type(item, path + f'.items[{i}]')
    for i, value in enumerate(raw.get('values', [])):
        if isinstance(value, Mapping):
            inspect_type(value.get('type'), f'values[{i}].type')
            if 'source' not in value: missing.append(f'values[{i}].source')
            if value.get('source') == 'initial' and 'initialization' not in value:
                missing.append(f'values[{i}].initialization')
    for ref, relation in raw.get('semantic_relations', {}).get('authentications', {}).items():
        if relation.get('kind') == 'mac':
            for field in ('key_ref', 'verification_key_ref'):
                if field not in relation: missing.append(f'semantic_relations.authentications.{ref}.{field}')
    for i, key in enumerate(raw.get('keys', [])):
        if isinstance(key, Mapping) and key.get('kind') in {'signing_private', 'decryption_private'} and 'initialization' not in key:
            missing.append(f'keys[{i}].initialization')
        if isinstance(key, Mapping) and key.get('kind') == 'shared':
            for field in ('initialization', 'instance_scope'):
                if field not in key: missing.append(f'keys[{i}].{field}')
    for i, state in enumerate(raw.get('states', [])):
        if isinstance(state, Mapping) and state.get('initial'):
            for field in ('initialization', 'initialization_scope', 'session_ref'):
                if field not in state: missing.append(f'states[{i}].{field}')
    return {'schema_version': 'sylph-tr.requirement-environment-semantic-contract/1.0',
        'environment_version': raw.get('schema_version'),
        'mode': 'legacy_structural_only' if missing else 'explicit_semantics',
        'missing_explicit_fields': missing,
        'user_confirmation_proved': False, 'semantic_fidelity_proved': False}


def validate_canonical_requirement_environment(raw: Any, *, source_text: str) -> RequirementEnvironment:
    """Current admission never upgrades a v1 legacy default into a reviewed fact.

    Pure v1 structural compilation remains available for historical artifacts.
    New workflows must supply the executable attacker, key initialization and
    source provenance before normalization can perform a legacy text bridge.
    Caller must independently enforce host confirmation and final fidelity.
    """
    from sylph_tr.hashing import canonical_sha256
    value = _object(raw, path='requirement_environment')
    # Run structural validation first to reject malformed nested input safely.
    environment = validate_requirement_environment(value)
    contract = requirement_environment_semantic_contract(value)
    if contract['missing_explicit_fields']:
        raise SemanticActionError('requirement.explicit_semantics_required', 'requirement_environment',
            'legacy v1 structural environment is not canonical admission; explicitly supply '
            + ', '.join(contract['missing_explicit_fields']))
    if not isinstance(source_text, str) or not source_text.strip():
        raise SemanticActionError('requirement.source_required', 'provenance', 'current source text is required')
    # Provenance v1 explicitly hashes the canonical JSON string after strip;
    # document-review source_sha256 is a distinct raw UTF-8 hash contract.
    if environment.provenance['natural_language_sha256'] != canonical_sha256(source_text.strip()):
        raise SemanticActionError('requirement.source_binding', 'provenance.natural_language_sha256',
            'environment provenance does not bind the current source bytes')
    from sylph_tr.requirements.threat_model import check_source_adversary_declarations
    check_source_adversary_declarations(source_text, environment.normalized['threat_model'],
        role_names=[r['id'] for r in environment.normalized['roles']])
    return environment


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
        {"provenance", "semantic_relations", "translation_profile", "threat_model", "source_semantics", "shared_associations"},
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
        _exact_keys(row, {"id", "type", "creator", "public"}, {'source','initialization','association_id'}, path=f"values[{index}]")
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
        normalized_row = {"id": value_id, "type": semantic_type.to_data(), "creator": creator, "public": row["public"]}
        if 'source' in row:
            source = row['source']
            if (source not in {'public', 'fresh', 'initial', 'received', 'derived', 'association'} or row['public'] != (source == 'public')
                    or source in {'fresh', 'initial', 'received'} and creator is None
                    or source in {'public', 'association'} and creator is not None
                    or (source == 'initial') != (value_id in initial_values.get(creator, ()))):
                raise SemanticActionError('requirement.value_source', f'values[{index}]', 'source must agree with publicness, role and explicit initial knowledge')
            normalized_row['source'] = source
        if 'association_id' in row:
            normalized_row['association_id'] = _identifier(row['association_id'], path=f'values[{index}].association_id')
        if 'initialization' in row:
            normalized_row['initialization'] = deepcopy(row['initialization'])
        normalized_values.append(normalized_row)

    for role, refs in initial_values.items():
        for ref in refs:
            if ref not in types:
                raise SemanticActionError("requirement.unknown_value", f"roles.{role}.initial_values", ref)
    from sylph_tr.requirements.value_initialization import validate_initial_values
    validate_initial_values(normalized_values, [{'id':role,'initial_values':list(initial_values[role])} for role in roles])

    keys: dict[str, dict[str, Any]] = {}
    normalized_keys: list[dict[str, Any]] = []
    for index, row_raw in enumerate(_list(value["keys"], path="keys")):
        row = _object(row_raw, path=f"keys[{index}]")
        optional_key_fields = ({"paired_with"} if row.get("kind") in {"encryption_public", "verification_public"}
                               else {"initialization", "instance_scope", "association_id", "key_instance_ref", "derivation_ref"} if row.get('kind') == 'shared'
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
        if trust_source=='derived' or 'derivation_ref' in row:
            if (kind!='shared' or trust_source!='derived' or 'derivation_ref' not in row
                    or set(row)&{'initialization','instance_scope','association_id','key_instance_ref'}):
                raise SemanticActionError('requirement.derived_key_origin',f'keys[{index}]','derived shared keys cannot acquire initial registration or association metadata')
            normalized['derivation_ref']=_identifier(row['derivation_ref'],path=f'keys[{index}].derivation_ref')
        if "initialization" in row:
            if row["initialization"] not in ("repeatable", "at_most_once"):
                raise SemanticActionError("requirement.key_initialization", f"keys[{index}].initialization", "expected repeatable or at_most_once; no implicit rotation or existence guarantee")
            normalized["initialization"] = row["initialization"]
        if 'instance_scope' in row:
            if (row.get('initialization'), row['instance_scope']) not in {('at_most_once', 'global'), ('repeatable', 'transition'), ('repeatable', 'association')}:
                raise SemanticActionError('requirement.key_instance_scope', f'keys[{index}]', 'unsupported or inconsistent key instance policy')
            normalized['instance_scope'] = row['instance_scope']
        for field in ('association_id', 'key_instance_ref'):
            if field in row:
                normalized[field] = _identifier(row[field], path=f'keys[{index}].{field}')
        if kind == "encryption_public" or "paired_with" in row:
            if not isinstance(row.get("paired_with"), str):
                raise SemanticActionError("requirement.key_pair", f"keys[{index}]", "encryption public key needs an explicit private pair")
            normalized["paired_with"] = _identifier(row["paired_with"], path=f"keys[{index}].paired_with")
        keys[key_id] = normalized
        normalized_keys.append(normalized)

    if any(k.get('derivation_ref') for k in keys.values()) and 'semantic_relations' not in value:
        raise SemanticActionError('requirement.derived_key_binding','keys','derived keys require explicit hash semantic relations')
    for key_id, key in keys.items():
        if key["kind"] == "verification_public":
            _verification_private_pair(keys, key_id)
        if key["kind"] == "encryption_public":
            private = keys.get(key["paired_with"], {})
            if private.get("kind") != "decryption_private" or private.get("owner") != key["owner"]:
                raise SemanticActionError("requirement.key_pair", f"keys.{key_id}", "pair must be a declared decryption key of the same owner")

    def has_local_evidence(semantic_type: SemanticType) -> bool:
        return (semantic_type.kind == "Verified"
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
        if semantic_type.kind in {'Mac', 'AeadCiphertext', 'SharedKey'}:
            candidates = [key_id for key_id, key in keys.items() if key['kind'] == 'shared' and tuple(key['owners']) == semantic_type.owners]
            if semantic_type.key_ref is not None and semantic_type.key_ref not in candidates:
                raise SemanticActionError('requirement.mac_key_identity', path, 'MAC key identity must name the declared same-owner shared key')
            if semantic_type.key_ref is None and len(candidates) != 1:
                raise SemanticActionError('requirement.mac_key_ambiguous', path, 'shared owners do not determine a MAC key; provide explicit key_ref')
            if semantic_type.kind == 'AeadCiphertext' and semantic_type.message_type is not None and has_local_evidence(semantic_type.message_type):
                raise SemanticActionError('requirement.local_evidence_in_ciphertext', path, 'local verification capabilities cannot be encrypted')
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
        _exact_keys(row, {"id", "sender", "receiver", "fields"}, {'receive_fields'}, path=f"messages[{index}]")
        message_id = _identifier(row["id"], path=f"messages[{index}].id")
        sender = _identifier(row["sender"], path=f"messages[{index}].sender")
        receiver = _identifier(row["receiver"], path=f"messages[{index}].receiver")
        if message_id in messages or sender not in role_set or receiver not in role_set:
            raise SemanticActionError("requirement.message", f"messages[{index}]", "duplicate message or unknown role")
        normalized = {"id": message_id, "sender": sender, "receiver": receiver, "fields": list(refs(row["fields"], path=f"messages[{index}].fields"))}
        if 'receive_fields' in row:
            receive = list(refs(row['receive_fields'], path=f'messages[{index}].receive_fields'))
            if receive and (len(receive) != len(normalized['fields']) or any(types[a] != types[b] for a, b in zip(normalized['fields'], receive))):
                raise SemanticActionError('requirement.receive_pattern', f'messages[{index}]', 'wire/receiver positions must have the same types and arity')
            normalized['receive_fields'] = receive
        messages[message_id] = normalized
        normalized_messages.append(normalized)

    states: dict[str, dict[str, Any]] = {}
    normalized_states: list[dict[str, Any]] = []
    for index, row_raw in enumerate(_list(value["states"], path="states")):
        row = _object(row_raw, path=f"states[{index}]")
        _exact_keys(row, {"id", "owner", "access_roles", "persistent", "initial", "fields"}, {'initialization', 'initialization_scope', 'session_ref'}, path=f"states[{index}]")
        state_id = _identifier(row["id"], path=f"states[{index}].id")
        owner = _identifier(row["owner"], path=f"states[{index}].owner")
        access = tuple(_identifier(item, path=f"states[{index}].access_roles") for item in _list(row["access_roles"], path=f"states[{index}].access_roles"))
        if state_id in states or owner not in role_set or any(item not in role_set for item in access):
            raise SemanticActionError("requirement.state", f"states[{index}]", "duplicate state or unknown role")
        if not isinstance(row["persistent"], bool) or not isinstance(row["initial"], bool):
            raise SemanticActionError("requirement.boolean", f"states[{index}]", "state flags must be boolean")
        normalized = {"id": state_id, "owner": owner, "access_roles": sorted(set(access)), "persistent": row["persistent"], "initial": row["initial"], "fields": list(refs(row["fields"], path=f"states[{index}].fields"))}
        if 'initialization' in row:
            if not row['initial'] or row['initialization'] not in {'repeatable', 'at_most_once'}:
                raise SemanticActionError('requirement.state_initialization', f'states[{index}]', 'initialization policy applies only to initial states')
            normalized['initialization'] = row['initialization']
        if 'initialization_scope' in row:
            if not row['initial'] or row['initialization_scope'] not in {'global', 'session', 'association'}:
                raise SemanticActionError('requirement.state_initialization', f'states[{index}]', 'explicit supported initialization scope required')
            normalized['initialization_scope'] = row['initialization_scope']
            if row['initialization_scope'] == 'session':
                raise SemanticActionError('requirement.semantics_unsupported', f'states[{index}]', 'per-session initializers cannot be compiled as global reset rules')
        if 'session_ref' in row:
            normalized['session_ref'] = None if row['session_ref'] is None else _identifier(row['session_ref'], path=f'states[{index}].session_ref')
        if normalized["initial"] and any(types[ref].kind == "Verified" for ref in normalized["fields"]):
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
        _exact_keys(row, {"id", "kind", "running_event", "commit_event", "secret_ref"}, {"argument_correspondence","secret_event","authentication_exceptions"}, path=f"security_goals[{index}]")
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
                and ('secret_event' not in row or event_id == row['secret_event'])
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
        if 'authentication_exceptions' in row:
            normalized_goal['authentication_exceptions'] = deepcopy(row['authentication_exceptions'])
        if 'secret_event' in row:
            if kind != 'secrecy':
                raise SemanticActionError('requirement.secrecy_event',f'security_goals[{index}]','event binding applies only to secrecy')
            normalized_goal['secret_event'] = row['secret_event']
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
            {"encryptions", "pairs", "pair_projections"},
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
        from sylph_tr.requirements.derived_shared_keys import key_type_for_output,check_derived_key_environment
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
                != (key_type_for_output(keys.values(),output) or SemanticType("Hash", message_type=types[input_ref]))
            ):
                raise SemanticActionError(
                    "requirement.semantic_hash_relation",
                    f"semantic_relations.hash_bindings.{output}",
                    "hash output/input types do not match",
                )
            hash_relations[output] = input_ref

        check_derived_key_environment(keys.values(),types,hash_relations)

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
                ({'key_ref', 'verification_key_ref', 'decrypted_ref'} if relation.get('kind') == 'aead'
                 else {'key_ref', 'verification_key_ref'} if relation.get('kind') == 'mac' else set()),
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
                kind not in {"signature", "mac", "aead"}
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
            if kind == 'aead' or kind == 'mac' and ('key_ref' in relation or 'verification_key_ref' in relation):
                evidence_key = types[evidence_ref].key_ref
                for field in ('key_ref', 'verification_key_ref'):
                    key = keys.get(relation.get(field), {})
                    if key.get('kind') != 'shared' or key.get('owners') != sorted([producer, verifier]):
                        raise SemanticActionError('requirement.mac_key_identity', f'semantic_relations.authentications.{verified}.{field}', 'complete explicit shared-key authentication bindings required')
                if evidence_key != relation['key_ref']:
                    raise SemanticActionError('requirement.mac_key_identity', f'semantic_relations.authentications.{verified}', 'authentication evidence type differs from source key identity')
                authentication_relations[verified].update({k: relation[k] for k in ('key_ref', 'verification_key_ref')})
                if kind == 'aead':
                    recovered = _identifier(relation.get('decrypted_ref'), path=f'semantic_relations.authentications.{verified}.decrypted_ref')
                    if (relation['key_ref'] != relation['verification_key_ref']
                            or types.get(recovered) != types[message_ref]
                            or types[evidence_ref] != SemanticType('AeadCiphertext', owners=tuple(sorted([producer, verifier])),
                                message_type=types[message_ref], key_ref=relation['key_ref'])):
                        raise SemanticActionError('requirement.aead_relation', f'semantic_relations.authentications.{verified}',
                            'AEAD must preserve exact shared key, owners, ciphertext and local plaintext types')
                    authentication_relations[verified]['decrypted_ref'] = recovered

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
    if 'shared_associations' in value:
        normalized['shared_associations'] = deepcopy(value['shared_associations'])
    if "threat_model" in value:
        from sylph_tr.requirements.threat_model import validate_environment_threat_model
        audit_texts = [*normalized_provenance['threat_assumptions'], *normalized_provenance['modeling_abstractions']] if normalized_provenance else []
        normalized["threat_model"] = validate_environment_threat_model(value["threat_model"], keys, events, audit_texts=audit_texts)
    elif normalized_provenance and (normalized_provenance['threat_assumptions'] or normalized_provenance['modeling_abstractions']):
        # Old imported candidate environments must not silently discard a
        # textual reveal capability merely because they predate this field.
        from sylph_tr.requirements.threat_model import elaborate_threat_model
        normalized["threat_model"] = elaborate_threat_model(normalized_provenance, normalized_keys, goals)
    from sylph_tr.requirements.association_instances import validate_association_environment
    validate_association_environment(normalized)
    from sylph_tr.requirements.authentication_exceptions import validate_authentication_exceptions
    validate_authentication_exceptions(normalized)
    if 'source_semantics' in value:
        from sylph_tr.requirements.source_semantics import validate_source_semantics
        normalized['source_semantics'] = validate_source_semantics(value['source_semantics'], normalized)
    if any(v.get('source') for v in normalized_values):
        from sylph_tr.requirements.value_initialization import initial_state_terms
        initial_state_terms(normalized)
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
        legacy_semantic_defaults=tuple(requirement_environment_semantic_contract(value)['missing_explicit_fields']),
    )
    if "translation_profile" in value:
        from sylph_tr.domain.signature_profile import validate_translation_profile
        normalized["translation_profile"] = validate_translation_profile(value["translation_profile"], environment)
    return environment
