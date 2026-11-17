"""Conservative checks of explicitly represented relations, not source entailment."""
import hashlib
from itertools import islice, product
from pathlib import Path

from sylph_tr.requirements.layer1_schema import ARRAY_FIELDS, FIELDS, REFERENCE_KINDS, iter_facts
from sylph_tr.requirements import layer1_operation_contracts as operation_contracts
from sylph_tr.hashing import canonical_sha256

CANONICAL_KEY_USES = frozenset({"sign", "verify_signature", "mac", "verify_mac", "encrypt", "decrypt", "dh", "derive_key"})
OWNER_SENSITIVE_USES = frozenset({"sign", "mac", "decrypt"})
KEYLESS_OPERATIONS = frozenset({"fresh", "build_transcript", "hash"})
MAX_AVAILABILITY_PATHS = 64
MAX_AVAILABILITY_COMBINATIONS = 256
RELATION_CONTRACT_VERSION = 'sylph-tr.layer1-relations/1.0'
# None means any declared object or fact is a valid reference. These relations
# remain source-level assertions; their names provide no extra type inference.
RELATION_ENDPOINT_KINDS = {
    'before': (frozenset({'fact'}), frozenset({'fact'})),
    'verifies': (frozenset({'role', 'fact'}), frozenset({'data', 'message', 'key', 'fact'})),
    'depends_on': (None, None),
    'same_as': (None, None),
    'conflicts_with': (None, None),
}


CHECKER_RULE_FILES = ('layer1_checks.py', 'layer1_operation_contracts.py',
    'layer1_source_repair.py', 'layer1_language_alignment.py', 'layer1_language_relations.py',
    'layer1_dependencies.py', 'layer1_schema.py', 'layer1_language_revision.py',
    'layer1_patch_preservation.py', 'layer1_multidocument_repair.py')


def structure_checker_manifest():
    return {'schema_version': 'sylph-tr.layer1-checker-code-manifest/2.0',
            'files': {name: hashlib.sha256(Path(__file__).with_name(name).read_bytes()).hexdigest()
                      for name in CHECKER_RULE_FILES}}


def structure_checker_sha256():
    """Bind authority to all declared local rule dependencies, not semantic truth."""
    return canonical_sha256(structure_checker_manifest())


def _value(fact, name):
    cell = fact["fields"].get(name)
    return cell["value"] if cell and cell["status"] == "specified" else None


def check_structure(structure, *, _legacy_key_semantics=False):
    entries = list(iter_facts(structure))
    facts = {f["id"]: f for _, _, f in entries}
    objects = {o["id"]: o for o in structure["objects"]}
    fact_paths = {f["id"]: path for _, path, f in entries}
    object_paths = {row["id"]: f"/objects/{index}"
                    for index, row in enumerate(structure["objects"])}
    statement_paths = {row["id"]: f"/statements/{index}"
                       for index, row in enumerate(structure["statements"])}
    paths = {**object_paths, **statement_paths, **fact_paths}
    nodes = {**{key: row["kind"] for key, row in objects.items()}, **{key: "fact" for key in facts}}
    diagnostics = []

    # Callers also use this checker before or apart from the source compiler.
    # A dictionary of IDs alone silently overwrites collisions and can make
    # an invalid candidate appear consistent at that earlier boundary.
    identities = {}
    identity_rows = [*((row, f'/objects/{index}')
                       for index, row in enumerate(structure['objects'])),
                     *((fact, path) for _, path, fact in entries),
                     *((row, f'/relations/{index}')
                       for index, row in enumerate(structure['relations'])),
                     *((row, f'/statements/{index}')
                       for index, row in enumerate(structure['statements'])),
                     *((row, f'/logic_groups/{index}')
                       for index, row in enumerate(structure.get('logic_groups', ())))]
    identity_rows.extend((alternative, f'/logic_groups/{group_index}/alternatives/{index}')
                         for group_index, group in enumerate(structure.get('logic_groups', ()))
                         for index, alternative in enumerate(group['alternatives']))
    for row, path in identity_rows:
        identity = row['id']
        if identity in identities:
            diagnostics.append({'code': 'identity.duplicate', 'fact_ids': [identity],
                'status': 'conflict', 'path': path + '/id',
                'first_path': identities[identity] + '/id', 'actual': identity,
                'detail': 'entity identity must be unique across the structure'})
        else:
            identities[identity] = path

    def emit(code, ids, status="conflict", field="", detail=""):
        field_path = (f"/fields/{field}" if ids[0] in fact_paths else
                      f"/{field}") if field else ""
        diagnostics.append({"code": code, "fact_ids": ids, "status": status,
                            "path": paths.get(ids[0], f"/objects/{ids[0]}") + field_path,
                            "detail": detail})

    def reference(ref, descriptor, identity, field):
        if descriptor == "scope" and ref == "protocol":
            return
        if ref not in nodes:
            emit("reference.missing", [identity], field=field, detail=ref)
        elif nodes[ref] not in REFERENCE_KINDS[descriptor]:
            emit("reference.kind", [identity], field=field, detail=ref)

    for obj in objects.values():
        if obj["scope"]["status"] == "specified":
            reference(obj["scope"]["value"], "scope", obj["id"], "scope")
    for _, _, fact in entries:
        for name, descriptor in FIELDS[fact["kind"]].items():
            cell = fact["fields"][name]
            if cell["status"] not in ("specified", "not_applicable"):
                emit("field." + cell["status"], [fact["id"]], "conflict" if cell["status"] == "conflict" else "unknown", name, cell["question"])
            if descriptor in REFERENCE_KINDS and cell["status"] == "specified":
                for ref in cell["value"] if descriptor in ARRAY_FIELDS else [cell["value"]]:
                    reference(ref, descriptor, fact["id"], name)

    for fact in structure['modules'].get('initial_trust', {}).get('facts', []):
        if fact['kind'] == 'key' and _value(fact, 'acquisition') == 'network':
            emit('module.network_key', [fact['id']], detail='network-observed key belongs in interaction')

    before = {identity: set() for identity in facts}
    for index, relation in enumerate(structure["relations"]):
        left, right = relation["from_id"], relation["to_id"]
        relation_path = f'/relations/{index}'
        relation_id = relation['id']
        contract = RELATION_ENDPOINT_KINDS.get(relation['kind'])
        if contract is None:
            diagnostics.append({'code': 'relation.contract_unsupported', 'fact_ids': [relation_id],
                'relation_id': relation_id, 'status': 'conflict', 'path': relation_path,
                'detail': f"no endpoint contract for {relation['kind']}"})
            continue
        missing = False
        for field, ref in (('from_id', left), ('to_id', right)):
            if ref not in nodes:
                diagnostics.append({'code': 'reference.missing', 'fact_ids': [relation_id],
                    'relation_id': relation_id, 'status': 'conflict',
                    'path': f'{relation_path}/{field}', 'detail': ref})
                missing = True
        invalid_endpoints = [(field, ref, kinds) for field, ref, kinds in
                             (('from_id', left, contract[0]), ('to_id', right, contract[1]))
                             if ref in nodes and kinds is not None and nodes[ref] not in kinds]
        if invalid_endpoints:
            for field, ref, kinds in invalid_endpoints:
                diagnostics.append({'code': 'relation.endpoint_kind', 'fact_ids': [relation_id],
                    'relation_id': relation_id, 'status': 'conflict',
                    'path': f'{relation_path}/{field}', 'actual': ref,
                    'actual_kind': nodes[ref], 'expected_kinds': sorted(kinds),
                    'detail': f"{relation['kind']} {field} has an incompatible endpoint type"})
        if missing or invalid_endpoints:
            continue
        if relation["kind"] == "before" and left in facts and right in facts:
            before[left].add(right)
        elif relation["kind"] == "verifies" and left in facts and right in facts:
            first, second = _value(facts[left], "binds"), _value(facts[right], "binds")
            if first is not None and second is not None and first != second:
                emit("binding.mismatch", [left, right], field="binds")
            elif first is None or second is None:
                emit("binding.unknown", [left, right], "unknown", "binds")
        elif relation["kind"] == "conflicts_with":
            diagnostics.append({'code': 'relation.declared_conflict', 'fact_ids': [left, right],
                'relation_id': relation_id, 'status': 'conflict', 'path': relation_path,
                'detail': 'candidate declares conflict; source entailment is unverified'})
        elif relation["kind"] in ("same_as", "depends_on"):
            diagnostics.append({'code': 'relation.requires_review', 'fact_ids': [relation_id],
                'relation_id': relation_id, 'status': 'unknown', 'path': relation_path,
                'detail': f"{relation['kind']} is a source-level assertion without inferred semantics"})
        elif relation['kind'] == 'verifies':
            diagnostics.append({'code': 'relation.requires_review', 'fact_ids': [relation_id],
                'relation_id': relation_id, 'status': 'unknown', 'path': relation_path,
                'detail': 'source-level verification relation'})
    for index, group in enumerate(structure.get("logic_groups", ())):
        diagnostics.append({"code": "logic.alternatives_unselected", "fact_ids": [group["id"]],
                            "status": "unknown", "path": f"/logic_groups/{index}",
                            "detail": group["operator"]})
    # Transitive closure of explicit order; array position is deliberately absent.
    for _ in range(len(before)):
        changed = False
        for origin in before:
            expanded = set(before[origin])
            for successor in list(expanded):
                expanded.update(before.get(successor, ()))
            if expanded != before[origin]:
                before[origin] = expanded; changed = True
        if not changed:
            break
    ambiguous_occurrences = set()
    for identity, successors in before.items():
        if identity in successors:
            component = {other for other in successors if identity in before.get(other, ())}
            # A back edge between explicit retry templates can relate different
            # iterations. The current schema has no occurrence-indexed edges.
            # Keep the order unresolved rather than inventing an unfolding or
            # diagnosing contradictory timestamps for a single occurrence.
            repeats = any(isinstance(_value(facts[other], 'repeat_condition'), str)
                          and _value(facts[other], 'repeat_condition').strip().lower()
                          not in {'', 'once', 'at_most_once', 'exactly_once'}
                          for other in component)
            if repeats and not _legacy_key_semantics:
                ambiguous_occurrences.update(component)
                emit('order.template_cycle_requires_review', [identity], 'unknown',
                     detail='explicit repeated templates need occurrence-indexed order; no unfolding is inferred')
            else:
                emit("order.cycle", [identity])

    keys = {}
    for fact in facts.values():
        if fact["kind"] == "key" and _value(fact, "key") is not None:
            keys.setdefault(_value(fact, "key"), []).append(fact)
    conflicting_initial_keys = set()
    if not _legacy_key_semantics:
        for key, declarations in keys.items():
            initial_declarations = [row for row in declarations
                                    if _value(row, "acquisition") == "initial"]
            for index, first in enumerate(initial_declarations):
                left = _value(first, "knowers")
                if left is None:
                    continue
                for second in initial_declarations[index + 1:]:
                    right = _value(second, "knowers")
                    if right is None:
                        continue
                    if ((_value(first, "knowers_complete") is True and not set(right) <= set(left))
                            or (_value(second, "knowers_complete") is True and not set(left) <= set(right))):
                        conflicting_initial_keys.add(key)
                        emit("key.initial_knower_conflict", [first["id"], second["id"]], field="knowers")
    for knowledge in facts.values():
        if knowledge["kind"] != "knowledge" or _value(knowledge, "when") != "initial":
            continue
        holder = _value(knowledge, "holder")
        if holder is None:
            continue
        for key in dict.fromkeys(_value(knowledge, "values") or []):
            for declaration in keys.get(key, ()):
                knowers = _value(declaration, "knowers")
                if (_value(declaration, "acquisition") == "initial"
                        and _value(declaration, "knowers_complete") is True
                        and knowers is not None and holder not in knowers):
                    emit("key.initial_knower_conflict", [knowledge["id"], declaration["id"]], field="holder")
                    if not _legacy_key_semantics:
                        conflicting_initial_keys.add(key)
    initial = {}
    for fact in facts.values():
        if fact["kind"] == "knowledge" and _value(fact, "when") == "initial":
            initial.setdefault(_value(fact, "holder"), set()).update(
                value for value in (_value(fact, "values") or []) if value not in conflicting_initial_keys)
        if fact["kind"] == "key" and _value(fact, "acquisition") == "initial":
            for actor in _value(fact, "knowers") or []:
                if _value(fact, "key") not in conflicting_initial_keys:
                    initial.setdefault(actor, set()).add(_value(fact, "key"))
    operations = [f for f in facts.values() if f["kind"] == "operation"]
    for operation in operations:
        key = _value(operation, "key")
        if not _legacy_key_semantics and key is None:
            primitive = _value(operation, "primitive")
            if primitive in CANONICAL_KEY_USES and operation["fields"]["key"]["status"] == "not_applicable":
                emit("key.required", [operation["id"]], field="key",
                     detail="this operation requires a key; not_applicable contradicts its contract")
            elif primitive not in CANONICAL_KEY_USES | KEYLESS_OPERATIONS:
                emit("key.requirement_unknown", [operation["id"]], "unknown", "key",
                     "no known keyless contract for this primitive")
        if key is None:
            continue
        for declaration in keys.get(key, []):
            primitive, actor = _value(operation, "primitive"), _value(operation, "actor")
            uses, knowers = _value(declaration, "uses"), _value(declaration, "knowers")
            owners = _value(declaration, "owners")
            if primitive in OWNER_SENSITIVE_USES and actor is not None and owners is not None and actor not in owners:
                emit("key.owner_requires_review", [operation["id"], declaration["id"]], "unknown", "actor",
                     "knowledge of a secret key does not by itself establish authority to act for its declared owner")
            if uses is not None and primitive is not None and primitive not in uses:
                if primitive in CANONICAL_KEY_USES and set(uses) <= CANONICAL_KEY_USES:
                    emit("key.use_mismatch", [operation["id"], declaration["id"]], field="primitive")
                else:
                    emit("key.use_requires_review", [operation["id"], declaration["id"]], "unknown", "primitive")
            if actor is not None and key in initial.get(actor, ()):
                continue
            if knowers is None or actor is None:
                emit("key.availability_unknown", [operation["id"], declaration["id"]], "unknown", "actor")
            elif actor not in knowers:
                if _value(declaration, "acquisition") == "initial":
                    # Later transfers are not inferred from possession or ownership.
                    transfers = [f for f in facts.values() if (
                        (f["kind"] == "knowledge" and _value(f, "holder") == actor and key in (_value(f, "values") or []))
                        or (f["kind"] == "message" and _value(f, "receiver") == actor and key in (_value(f, "contents") or []))
                        or (f["kind"] == "operation" and _value(f, "actor") == actor and key in (_value(f, "outputs") or [])))]
                    if not transfers and _value(declaration, "knowers_complete") is True:
                        emit("key.actor_unavailable", [operation["id"], declaration["id"]], field="actor")
                    else:
                        emit("key.availability_unknown", [operation["id"], declaration["id"]], "unknown", "actor")
                else:
                    emit("key.availability_unknown", [operation["id"], declaration["id"]], "unknown", "actor")

    availability = {}
    def is_keyless(operation):
        primitive = _value(operation, 'primitive')
        return primitive in KEYLESS_OPERATIONS or (not _legacy_key_semantics
            and operation_contracts.operation_kind(primitive) in {'hash', 'xor'})
    # Search tie-breaking is an implementation choice, not protocol meaning.
    # Opaque ID spelling must not decide which bounded provenance survives.
    # Retain the old rule only for explicitly requested legacy replay.
    event_position = {identity: index for index, identity in enumerate(facts)}

    def provenance_order(path):
        order = tuple(sorted(path)) if _legacy_key_semantics else tuple(
            sorted(event_position[identity] for identity in path))
        return len(path), order

    for consumer in operations:
        actor = _value(consumer, "actor")
        inputs = _value(consumer, "inputs")
        if actor is None or inputs is None:
            availability[consumer["id"]] = "unknown"
            continue
        # Ground each actor/value from initial knowledge, then close over local
        # operations and explicit messages. Each path retains *all* events that
        # produced it, so a transitively future source cannot feed a message.
        # Bounded path search may leave a value unknown, never invent a source.
        scope = _value(consumer, "scope")
        origins = {role: {value: {frozenset()} for value in values} for role, values in initial.items()}
        pending_operations = [p for p in operations if p["id"] not in before.get(consumer["id"], ())
                              and scope is not None and _value(p, "scope") == scope]
        pending_messages = [m for m in facts.values() if m["kind"] == "message"
                            and m["id"] not in before.get(consumer["id"], ())
                            and scope is not None and _value(m, "scope") == scope]

        def usable_paths(role, value, event_id):
            forbidden = before.get(event_id, set()) | {event_id}
            return sorted((path for path in origins.get(role, {}).get(value, ()) if not path & forbidden),
                          key=provenance_order)

        def add_value(role, value, path):
            paths = origins.setdefault(role, {}).setdefault(value, set())
            if any(existing <= path for existing in paths):
                return False
            revised = {existing for existing in paths if not path < existing} | {path}
            if len(revised) > MAX_AVAILABILITY_PATHS:
                revised = set(sorted(revised, key=provenance_order)[
                    :MAX_AVAILABILITY_PATHS])
            if revised == paths:
                return False
            origins[role][value] = revised
            return True

        for _ in range(len(pending_operations) + len(pending_messages) + 1):
            changed = False
            for producer in pending_operations:
                producer_actor = _value(producer, "actor")
                required = _value(producer, "inputs")
                key = _value(producer, "key")
                if producer_actor is None or required is None:
                    continue
                required_paths = [usable_paths(producer_actor, value, producer["id"]) for value in required]
                key_status = producer["fields"]["key"]["status"]
                if key_status == "specified" or (
                    (not _legacy_key_semantics or key_status != "not_applicable")
                    and not is_keyless(producer)
                ):
                    required_paths.append(usable_paths(producer_actor, key, producer["id"]))
                if any(not paths for paths in required_paths):
                    continue
                for combination in islice(product(*required_paths), MAX_AVAILABILITY_COMBINATIONS):
                    path = frozenset({producer["id"]}).union(*combination)
                    for value in _value(producer, "outputs") or []:
                        changed = add_value(producer_actor, value, path) or changed
            for message in pending_messages:
                sender, receiver, contents = (_value(message, "sender"), _value(message, "receiver"),
                                              _value(message, "contents"))
                if sender is None or receiver is None or contents is None:
                    continue
                required_paths = [usable_paths(sender, value, message["id"]) for value in contents]
                if any(not paths for paths in required_paths):
                    continue
                for combination in islice(product(*required_paths), MAX_AVAILABILITY_COMBINATIONS):
                    path = frozenset({message["id"]}).union(*combination)
                    for value in contents:
                        changed = add_value(receiver, value, path) or changed
            if not changed:
                break
        missing = sorted(value for value in set(inputs) if not usable_paths(actor, value, consumer["id"]))
        key_required = (consumer["fields"]["key"]["status"] == "specified"
                        or not is_keyless(consumer))
        missing_key = (not _legacy_key_semantics and key_required
                       and not usable_paths(actor, _value(consumer, "key"), consumer["id"]))
        ready = not missing and not missing_key
        availability[consumer["id"]] = "available" if ready else "unknown"
        if missing:
            emit("input.no_grounded_producer", [consumer["id"]], "unknown", "inputs", ", ".join(missing))
        if missing_key:
            emit("key.availability_unknown", [consumer["id"]], "unknown", "key",
                 "no grounded key prerequisite before this operation")

    declarations = [f for f in facts.values() if f["kind"] == "state"]
    accesses = [f for f in facts.values() if f["kind"] == "state_access"]
    for declaration in declarations:
        state_id = _value(declaration, "state")
        uses = [f for f in accesses if state_id is not None and _value(f, "state") == state_id]
        for use in uses:
            actor, owner = _value(use, "actor"), _value(declaration, "owner")
            if actor is not None and owner is not None and actor != owner:
                emit("state.access_policy_unknown", [use["id"], declaration["id"]], "unknown", "actor",
                     "state ownership does not establish exclusive access")
            if _value(declaration, "lifecycle") == "persistent" and _value(use, "access") == "consume":
                emit("state.persistent_consumption", [use["id"], declaration["id"]], field="access")
        if _value(declaration, "lifecycle") != "linear":
            continue
        consumers = [f for f in uses if _value(f, "access") == "consume"]
        for first in consumers:
            for second in consumers:
                if second["id"] not in before.get(first["id"], ()) or first is second:
                    continue
                if {first['id'], second['id']} & ambiguous_occurrences:
                    emit('state.occurrence_scope_unknown', [first['id'], second['id']], 'unknown',
                         detail='template order does not establish two consumes in one occurrence scope')
                    continue
                if (_value(first, "branch") is None or _value(first, "branch") != _value(second, "branch")
                        or _value(first, "execution_scope") is None
                        or _value(first, "execution_scope") != _value(second, "execution_scope")):
                    emit("state.branch_relation_unknown", [first["id"], second["id"]], "unknown")
                    continue
                replenished = any(_value(f, "access") == "create" and f["id"] in before[first["id"]]
                                  and second["id"] in before.get(f["id"], ())
                                  and _value(f, "branch") == _value(first, "branch")
                                  and _value(f, "execution_scope") == _value(first, "execution_scope") for f in uses)
                if not replenished and _value(declaration, "initialization") == "at_most_once":
                    emit("state.double_consume", [first["id"], second["id"], declaration["id"]])
                elif not replenished:
                    emit("state.replenishment_unknown", [first["id"], second["id"], declaration["id"]], "unknown")

    for index, statement in enumerate(structure["statements"]):
        for identity in statement["fact_ids"]:
            if identity not in facts:
                emit("coverage.fact_missing", [statement["id"]], field="fact_ids", detail=identity)
            elif statement["status"] == "mapped":
                statement_source, fact_source = statement["source"], facts[identity]["source"]
                if "spans" not in statement_source or "spans" not in fact_source:
                    # Raw extraction proposals still carry citation IDs. This
                    # check runs after host citation resolution, not on the wire form.
                    continue
                aligned = (statement_source["document_id"] == fact_source["document_id"]
                           and any(max(left["start"], right["start"]) < min(left["end"], right["end"])
                                   for left in statement_source["spans"] for right in fact_source["spans"]))
                if not aligned:
                    diagnostics.append({"code": "coverage.fact_source_unaligned",
                                        "fact_ids": [statement["id"], identity], "status": "unknown",
                                        "path": f"/statements/{index}", "detail": "disjoint cited source spans"})
        if (statement["status"] == "mapped" and not statement["fact_ids"]
                and not statement.get("logic_group_ids")):
            emit("coverage.mapped_without_fact", [statement["id"]], field="fact_ids")
        if statement["status"] != "mapped":
            emit("coverage." + statement["status"], [statement["id"]], "unknown", "status")
    if not _legacy_key_semantics:
        diagnostics.extend(operation_contracts.check_operation_contracts(structure))
    conflicts = any(d["status"] == "conflict" for d in diagnostics)
    return {"schema_version": "sylph-tr.layer1-consistency/1.1", "consistent": not conflicts,
            **({} if _legacy_key_semantics else {"key_contract_version": "sylph-tr.layer1-key-contract/1.0"}),
            "relation_contract_version": RELATION_CONTRACT_VERSION,
            "status": "conflict" if conflicts else "needs_review" if diagnostics else "no_structural_conflict_found",
            "diagnostics": diagnostics, "input_availability": availability,
            "semantic_fidelity_passed": False, "security_verified": False,
            "authority": "explicit_structural_relations_only_not_source_entailment"}
