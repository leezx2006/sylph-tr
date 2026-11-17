"""Closed, versioned source interpretation contract, separate from executable IR.

Object IDs are opaque document-local identities, retained on review. Names and
aliases never unify identities. Missing values are explicit cells, not defaults.
"""
from copy import deepcopy

STRUCTURE_VERSION = "sylph-tr.layer1-structure/1.0"
STRUCTURE_VERSION_11 = "sylph-tr.layer1-structure/1.1"
STRUCTURE_VERSION_12 = "sylph-tr.layer1-structure/1.2"
STRUCTURE_VERSION_13 = "sylph-tr.layer1-structure/1.3"
STRUCTURE_VERSION_14 = "sylph-tr.layer1-structure/1.4"
BUNDLE_VERSION = "sylph-tr.layer1-requirement-bundle/1.0"
STATUSES = ("specified", "not_stated", "ambiguous", "conflict", "not_applicable", "unsupported")
GAP_CAUSES = ('source_context_missing', 'source_unspecified', 'representation_unsupported',
              'extraction_error', 'source_ambiguous', 'source_conflict', 'unassessed_missing_information')
MODULE_BUCKETS = {
    "participants": {"facts": ("participant",)},
    "cryptography": {"facts": ("operation",)},
    "initial_trust": {"facts": ("key", "knowledge")},
    "interaction": {"facts": ("message", "local_check")},
    "state_and_threat": {"state_facts": ("state", "state_access"), "threat_facts": ("threat",)},
    "goals": {"functional_facts": ("function",), "security_facts": ("security",)},
}
MODULE_BUCKETS_11 = {**MODULE_BUCKETS, "interaction": {"facts": ("message", "local_check", "key")}}
MODULE_BUCKETS_14 = {**MODULE_BUCKETS_11, "participants": {"facts": ("participant", "session")}}
# Field descriptors are also the source of reference-kind checks. Lists preserve
# order (e.g. signature tuple binding); they are not sorted or treated as sets.
FIELDS = {
    "participant": {"role": "role", "duties": "text", "identity": "text", "instance_scope": "scope"},
    "session": {"session": "session", "identity_values": "values", "creation_facts": "facts", "participants": "roles"},
    "operation": {"primitive": "text", "actor": "role", "inputs": "values", "key": "key",
                  "outputs": "values", "binds": "values", "composition": "text", "scope": "scope"},
    "key": {"key": "key", "owners": "roles", "knowers": "roles", "knowers_complete": "boolean", "uses": "texts", "key_kind": "text",
            "acquisition": "text", "trust_basis": "text", "paired_with": "key"},
    "knowledge": {"holder": "role", "values": "values", "when": "text", "acquisition": "text"},
    "message": {"message": "message", "sender": "role", "receiver": "role", "contents": "values",
                "checks": "facts", "on_success": "text", "on_failure": "text", "repeat_condition": "text", "scope": "scope"},
    "local_check": {"actor": "role", "inputs": "values", "predicate": "text", "on_success": "text",
                    "on_failure": "text", "scope": "scope"},
    "state": {"state": "state", "owner": "role", "lifecycle": "text", "initial": "boolean",
              "contents": "values", "initialization": "text", "scope": "scope"},
    "state_access": {"state": "state", "actor": "role", "access": "text", "execution_scope": "scope",
                     "branch": "text", "repeat_condition": "text"},
    "threat": {"capabilities": "texts", "compromise_targets": "objects", "conditions": "text", "scope": "scope"},
    "function": {"subject": "role", "peer": "role", "data": "values", "behavior": "text",
                 "when": "text", "exceptions": "text"},
    "security": {"property": "text", "subject": "role", "peer": "role", "data": "values", "when": "text",
                 "exceptions": "text", "threats": "facts"},
}
REFERENCE_KINDS = {
    "role": {"role"}, "roles": {"role"}, "key": {"key"}, "message": {"message"}, "state": {"state"},
    "session": {"session"},
    "scope": {"session"}, "values": {"data", "key", "role", "message", "session"},
    "objects": {"role", "key", "data", "message", "session", "state"}, "facts": {"fact"},
}
ARRAY_FIELDS = {"roles", "values", "texts", "objects", "facts"}


def structure_fields(version):
    """Keep historical schema/draft projections stable when adding fact kinds."""
    return deepcopy({kind: fields for kind, fields in FIELDS.items()
                     if kind != "session" or version == STRUCTURE_VERSION_14})


def closed(properties):
    return {"type": "object", "additionalProperties": False, "required": list(properties), "properties": properties}


def text_schema():
    return {"type": "string", "maxLength": 3000}


def id_schema():
    return {"type": "string", "pattern": r"^[A-Za-z][A-Za-z0-9_:-]{0,127}$"}


def array_schema(items, maximum=256):
    return {"type": "array", "items": items, "maxItems": maximum}


def value_schema(descriptor):
    if descriptor in ARRAY_FIELDS:
        return array_schema(text_schema() if descriptor == "texts" else id_schema(), 64)
    if descriptor == "boolean":
        return {"type": "boolean"}
    return text_schema() if descriptor == "text" else id_schema()


def cell_schema(descriptor):
    missing = closed({"status": {"enum": list(STATUSES[1:])}, "value": {"type": "null"}, "question": text_schema()})
    # Optional for historical inputs. A cause is an interpretation to review,
    # not a new source fact or permission to fill the missing value.
    classified = closed({**missing['properties'], 'cause': {'enum': list(GAP_CAUSES)}})
    return {"anyOf": [closed({"status": {"const": "specified"}, "value": value_schema(descriptor), "question": text_schema()}),
                      missing, classified]}


def source_schema(*, version=None):
    kinds = ["original_explicit", "user_supplement", "model_interpretation"]
    if version in {STRUCTURE_VERSION_13, STRUCTURE_VERSION_14}:
        kinds.append("modeling_choice")
    return closed({"document_id": id_schema(),
                   "kind": {"enum": kinds},
                   "spans": {**array_schema(closed({"start": {"type": "integer", "minimum": 0},
                       "end": {"type": "integer", "minimum": 1}, "quote": text_schema()}), 24), "minItems": 1}})


def fact_schema(kind, *, version=None):
    return closed({"id": id_schema(), "kind": {"const": kind},
                   "fields": closed({name: cell_schema(descriptor) for name, descriptor in FIELDS[kind].items()}),
                   "source": source_schema(version=version)})


def structure_schema(*, version=STRUCTURE_VERSION):
    if version not in {STRUCTURE_VERSION, STRUCTURE_VERSION_11, STRUCTURE_VERSION_12, STRUCTURE_VERSION_13, STRUCTURE_VERSION_14}:
        raise ValueError("layer1.schema: unsupported structure version")
    buckets_by_module = MODULE_BUCKETS_11 if version in {STRUCTURE_VERSION_11, STRUCTURE_VERSION_12,
                                                          STRUCTURE_VERSION_13} else MODULE_BUCKETS
    if version == STRUCTURE_VERSION_14:
        buckets_by_module = MODULE_BUCKETS_14
    modules = {}
    for module, buckets in buckets_by_module.items():
        modules[module] = closed({bucket: array_schema({"anyOf": [fact_schema(kind, version=version) for kind in kinds]})
                                  for bucket, kinds in buckets.items()})
    properties = {"schema_version": {"const": version},
        "objects": array_schema(closed({"id": id_schema(), "kind": {"enum": ["role", "key", "data", "message", "session", "state"]},
            "name": text_schema(), "aliases": array_schema(text_schema(), 24), "scope": cell_schema("scope"), "source": source_schema(version=version)})),
        "modules": closed(modules),
        "relations": array_schema(closed({"id": id_schema(), "kind": {"enum": ["before", "verifies", "depends_on", "same_as", "conflicts_with"]},
            "from_id": id_schema(), "to_id": id_schema(), "source": source_schema(version=version)})),
        "statements": array_schema(closed({"id": id_schema(), "source": source_schema(version=version), "fact_ids": array_schema(id_schema()),
            "status": {"enum": ["mapped", "unmapped", "omitted", "unresolved", "unsupported"]}, "note": text_schema()}))}
    if version in {STRUCTURE_VERSION_12, STRUCTURE_VERSION_13, STRUCTURE_VERSION_14}:
        alternative = closed({"id": id_schema(), "text": {**text_schema(), "minLength": 1},
                              "object_ids": {**array_schema(id_schema(), 24), "minItems": 1}})
        properties["logic_groups"] = array_schema(closed({
            "id": id_schema(), "operator": {"enum": ["at_least_one", "exactly_one"]},
            "alternatives": {**array_schema(alternative, 8), "minItems": 2},
            "statement_ids": {**array_schema(id_schema(), 24), "minItems": 1},
            "source": source_schema(version=version),
        }), 64)
    return closed(properties)


def iter_facts(structure):
    for module, buckets in MODULE_BUCKETS.items():
        for bucket in buckets:
            for index, fact in enumerate(structure["modules"][module][bucket]):
                yield module, f"/modules/{module}/{bucket}/{index}", fact


def proposal_structure(structure):
    """Remove only the host-added document version map, never arbitrary fields."""
    result = deepcopy(structure)
    result.pop("source_versions", None)
    return result
