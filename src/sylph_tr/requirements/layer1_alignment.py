"""Locate explicit reviewed facts in actual output, without certifying fidelity.

Only exact shared identities and a documented finite set of operation/field
semantics are compared. Unknown scopes, aliases and free prose remain pending.
Canonical scalar contradictions on a unique session-scoped object are still
rejected; scalar agreement never establishes that object's session identity.
The checks are additional constraints, not a replacement for elaboration, source
review, frozen properties, or a proof of all protocol traces.
"""
from copy import deepcopy
import re

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_bundle import validate_handoff
from sylph_tr.requirements.layer1_schema import FIELDS, REFERENCE_KINDS, ARRAY_FIELDS, iter_facts
from sylph_tr.generation.planning.semantic_action_types import KEY_KINDS

ALIGNMENT_VERSION = "sylph-tr.layer1-output-alignment/1.1"
SOURCE_SESSION_ALIGNMENT_VERSION = "sylph-tr.layer1-output-alignment/1.2"
ENVIRONMENT_IDENTITY_VERSION = "sylph-tr.layer1-environment-identity/1.0"
ENVIRONMENT_FACTS_VERSION = "sylph-tr.layer1-environment-facts/1.0"
SOURCE_SESSION_ENVIRONMENT_VERSION = "sylph-tr.layer1-environment-facts/1.1"
_COLLECTIONS = {"role": "roles", "key": "keys", "data": "values", "message": "messages", "state": "states"}
# Canonical source operation spellings only; algorithm names are not normalized
# into stronger claims such as message recovery, authenticity or freshness.
_OPERATIONS = {
    "fresh": ("fresh_value", (), "value_ref"),
    "build_transcript": ("build_transcript", ("components",), "output_ref"),
    "sign": ("sign_registered", ("message_ref",), "output_ref"),
    "mac": ("compute_mac", ("message_ref",), "output_ref"),
    "verify_mac": ("verify_mac", ("message_ref", "mac_ref"), "output_ref"),
    "encrypt": ("encrypt_registered", ("message_ref",), "output_ref"),
    "decrypt": ("decrypt_owned", ("ciphertext_ref",), "output_ref"),
    "hash": ("hash_value", ("input_ref",), "output_ref"),
}


def _value(fact, field):
    cell = fact["fields"].get(field)
    return cell["value"] if cell and cell["status"] == "specified" else None


def _location(artifact, pointer):
    return {"artifact": artifact, "pointer": pointer}


def _unique_locations(rows):
    unique = {(r["artifact"], r["pointer"]): r for r in rows}
    return [unique[k] for k in sorted(unique)]


def _conditional_facts(bundle):
    statements = {sid for group in bundle["structure"].get("logic_groups", ()) for sid in group["statement_ids"]}
    return {fid for row in bundle["structure"].get("statements", ())
            if row["id"] in statements for fid in row["fact_ids"]}


def _environment_identity(bundle, environment):
    facts = {f["id"]: f for _, _, f in iter_facts(bundle["structure"])}
    conditional = _conditional_facts(bundle)
    required_objects: dict[str, list[tuple[str, str]]] = {}
    for fact in facts.values():
        if fact["id"] in conditional:
            continue
        for name, descriptor in FIELDS[fact["kind"]].items():
            if descriptor not in REFERENCE_KINDS or descriptor in {"facts", "scope"}:
                continue
            source_value = _value(fact, name)
            if source_value is None:
                continue
            refs = source_value if descriptor in ARRAY_FIELDS else [source_value]
            for ref in refs:
                required_objects.setdefault(ref, []).append((fact["id"], name))
    object_rows, targets, diagnostics = [], {}, []
    for obj in bundle["structure"]["objects"]:
        collection = _COLLECTIONS.get(obj["kind"])
        found = [(i, row) for i, row in enumerate(environment.get(collection, [])) if row.get("id") == obj["id"]] if collection else []
        scoped = obj["scope"]["status"] == "specified" and obj["scope"]["value"] == "protocol"
        status = "exact_id" if len(found) == 1 and scoped else "scope_unresolved" if len(found) == 1 else "unmapped"
        locations = [_location("requirement_environment", f"/{collection}/{found[0][0]}")] if len(found) == 1 else []
        object_rows.append({"id": obj["id"], "status": status, "source": deepcopy(obj["source"]), "output_locations": locations})
        if status == "exact_id":
            targets[obj["id"]] = (found[0][1], locations[0]["pointer"])
        elif status == "unmapped" and scoped and collection is not None and obj["id"] in required_objects:
            uses = required_objects[obj["id"]]
            first_fact, first_field = uses[0]
            diagnostics.append({"code": "layer1.output_object_unmapped",
                "fact_ids": sorted({fact_id for fact_id, _ in uses}),
                "source": deepcopy(bundle["field_sources"].get(f"{first_fact}/{first_field}", facts[first_fact]["source"])),
                "output_locations": [], "reason": "explicit_referenced_object_id_missing",
                "object_kind": obj["kind"], "output_collection": collection,
                "expected": obj["id"], "actual": None})
    return object_rows, targets, diagnostics


def check_layer1_environment_identity(bundle, *, requirement_environment):
    """Gate explicit protocol-scoped IDs without assuming an action plan exists."""
    bundle = validate_handoff(bundle)
    environment = getattr(requirement_environment, "normalized", requirement_environment)
    if not isinstance(environment, dict) or environment.get("protocol_id") != bundle["binding"]["protocol_id"]:
        raise ValueError("layer1.environment_identity: output protocol differs from reviewed source")
    objects, _, diagnostics = _environment_identity(bundle, environment)
    body = {"schema_version": ENVIRONMENT_IDENTITY_VERSION,
            "binding": {"layer1_output_sha256": bundle["content_sha256"],
                        "requirement_environment_sha256": canonical_sha256(environment)},
            "objects": objects, "diagnostics": diagnostics,
            "has_definite_conflicts": bool(diagnostics),
            "status": "conflict" if diagnostics else "needs_review" if any(row["status"] != "exact_id" for row in objects) else "explicit_ids_match",
            "semantic_fidelity_passed": False,
            "authority": "exact_protocol_object_ids_only_not_source_entailment"}
    return {**body, "identity_sha256": canonical_sha256(body)}


class _Alignment:
    def __init__(self, bundle, environment, plan):
        self.bundle, self.env, self.plan = bundle, environment, plan
        self.objects = {o["id"]: o for o in bundle["structure"]["objects"]}
        self.facts = {f["id"]: f for _, _, f in iter_facts(bundle["structure"])}
        self.has_source_sessions = any(f["kind"] == "session" for f in self.facts.values()) or any(
            isinstance(g.get("execution_witness"), dict) and "source_session_ref" in g["execution_witness"]
            for g in environment.get("security_goals", []))
        self.session_execution_status = "source_binding_missing"
        self.conditional_fact_ids = _conditional_facts(bundle)
        self.result = {}
        self.object_rows, self.targets, self.diagnostics = _environment_identity(bundle, environment)
        self.actions, self.anchors = [], {}
        for i, step in enumerate((plan or {}).get("steps", [])):
            for j, op in enumerate(step.get("operations", [])):
                self.actions.append({"step_id": step.get("step_id"), "role": step.get("role"), "op": op,
                                     "pointer": f"/steps/{i}/operations/{j}", "index": j})
        for module, _, fact in iter_facts(bundle["structure"]):
            self.result[fact["id"]] = {"id": fact["id"], "module": module, "source": deepcopy(fact["source"]),
                "fields": {name: {"status": "not_applicable" if cell["status"] == "not_applicable" else "pending",
                                  "reason": "not_applicable" if cell["status"] == "not_applicable" else
                                            "source_" + cell["status"] if cell["status"] != "specified" else "no_deterministic_comparison",
                                  "output_locations": []} for name, cell in fact["fields"].items()}}
        self.ir = None
        self.elaboration_status = "unavailable"
        if plan is not None:
            try:
                from sylph_tr.compiler.semantic_action_elaboration import elaborate_semantic_action_plan
                self.ir = elaborate_semantic_action_plan(plan, environment)
                self.elaboration_status = "elaborated"
            except (ValueError, KeyError, TypeError):
                # The existing compiler gate owns invalid candidates. Field drift can
                # still be located; no ordering conclusion is drawn from bad output.
                self.elaboration_status = "not_wellformed_order_unchecked"

    def refs_known(self, fact, name):
        value, descriptor = _value(fact, name), FIELDS[fact["kind"]][name]
        if descriptor not in REFERENCE_KINDS or descriptor == "facts":
            return True
        if descriptor == "scope":
            return value == "protocol"
        refs = value if descriptor in ARRAY_FIELDS else [value]
        return all(ref in self.targets for ref in refs or [])

    def set_field(self, fact, name, status, reason, locations=(), *, expected=None, actual=None):
        if _value(fact, name) is None:
            return
        row = {"status": status, "reason": reason, "output_locations": _unique_locations(locations)}
        self.result[fact["id"]]["fields"][name] = row
        if status == "mismatch":
            self.diagnostics.append({"code": "layer1.output_mismatch", "fact_ids": [fact["id"]], "field": name,
                "source": deepcopy(self.bundle["field_sources"].get(f"{fact['id']}/{name}", fact["source"])),
                "output_locations": row["output_locations"], "reason": reason, "expected": deepcopy(expected), "actual": deepcopy(actual)})

    def compare(self, fact, name, actual, locations, *, expected=None, unordered=False):
        wanted = _value(fact, name) if expected is None else expected
        if _value(fact, name) is None or not self.refs_known(fact, name):
            return
        same = set(wanted) == set(actual) if unordered and isinstance(wanted, list) and isinstance(actual, list) else wanted == actual
        self.set_field(fact, name, "matched" if same else "mismatch", "explicit_field_comparison", locations, expected=wanted, actual=actual)

    def entity(self, fact, identity_field):
        found = self.targets.get(_value(fact, identity_field))
        if found:
            self.compare(fact, identity_field, found[0]["id"], [_location("requirement_environment", found[1] + "/id")])
        return found

    def action_locations(self, actions, suffix=""):
        return [_location("semantic_action_plan", a["pointer"] + suffix) for a in actions]

    def session_entity(self, ref, kind, session_id):
        """Locate one same-ID entity without certifying its complete scope."""
        source = self.objects.get(ref)
        if source is None or source["kind"] != kind:
            return None
        scope = source["scope"]
        allowed_scopes = {session_id, "protocol"} if kind == "role" else {session_id}
        if scope["status"] != "specified" or scope["value"] not in allowed_scopes:
            return None
        collection = _COLLECTIONS[kind]
        found = [(i, row) for i, row in enumerate(self.env.get(collection, [])) if row.get("id") == ref]
        return (found[0][1], f"/{collection}/{found[0][0]}") if len(found) == 1 else None

    def source_sessions(self):
        """Compare explicit source links; never infer one from a matching nonce."""
        if not self.has_source_sessions:
            return
        from sylph_tr.compiler.execution_witness import SOURCE_BOUND_VERSION, validate_execution_witness
        from sylph_tr.generation.planning.semantic_action_plan import (
            project_semantic_action_plan_to_protocol_dsl, validate_requirement_environment,
        )

        bindings = {}
        for i, goal in enumerate(self.env.get("security_goals", [])):
            raw = goal.get("execution_witness")
            if not isinstance(raw, dict) or raw.get("schema_version") != SOURCE_BOUND_VERSION:
                continue
            try:
                spec = validate_execution_witness(raw)
            except (ValueError, TypeError, KeyError):
                self.session_execution_status = "not_wellformed_session_unchecked"
                return
            bindings.setdefault(spec["source_session_ref"], []).append((spec, f"/security_goals/{i}/execution_witness"))
        if not bindings:
            return
        try:
            environment = validate_requirement_environment(self.env)
        except (ValueError, TypeError, KeyError):
            self.session_execution_status = "not_wellformed_session_unchecked"
            return
        projection = None
        self.session_execution_status = "environment_only"
        if self.plan is not None:
            try:
                projection = project_semantic_action_plan_to_protocol_dsl(self.plan, environment)
                self.session_execution_status = "projection_validated"
            except (ValueError, TypeError, KeyError):
                # The compiler owns rejection of invalid execution. In particular,
                # elaboration alone cannot establish every step's session binding.
                self.session_execution_status = "not_wellformed_session_unchecked"
        declared_sessions = sorted(o["id"] for o in self.objects.values() if o["kind"] == "session")
        for ref, candidates in bindings.items():
            if ref not in declared_sessions:
                self.diagnostics.append({"code": "layer1.output_source_session_unmapped", "fact_ids": [],
                    "source": None, "reason": "candidate_reference_is_not_a_declared_source_session",
                    "output_locations": [_location("requirement_environment", path + "/source_session_ref")
                                         for _, path in candidates],
                    "expected": declared_sessions, "actual": ref})
        for fact in self.facts.values():
            if fact["kind"] != "session" or fact["id"] in self.conditional_fact_ids:
                continue
            session_id = _value(fact, "session")
            candidates = bindings.get(session_id, [])
            if not candidates or session_id not in declared_sessions:
                continue
            self.set_field(fact, "session", "matched", "explicit_source_session_reference",
                [_location("requirement_environment", path + "/source_session_ref") for _, path in candidates])
            identities = _value(fact, "identity_values")
            if identities is None or len(identities) != 1:
                self.set_field(fact, "identity_values", "pending", "scalar_witness_cannot_resolve_source_identity")
                continue
            located = self.session_entity(identities[0], "data", session_id)
            if located is None:
                self.set_field(fact, "identity_values", "pending", "source_identity_alias_or_scope_unresolved")
                continue
            actual = sorted({spec["session_ref"] for spec, _ in candidates})
            same = actual == identities
            self.set_field(fact, "identity_values", "matched" if same else "mismatch",
                "explicit_bound_identity_values", [_location("requirement_environment", path + "/session_ref")
                                                   for _, path in candidates], expected=identities, actual=actual)
            if not same:
                continue
            self.session_creation(fact, session_id, identities[0], located, projection)
            participants = _value(fact, "participants")
            if projection is None or participants is None or any(
                self.session_entity(ref, "role", session_id) is None for ref in participants):
                continue
            dsl = projection["protocol_dsl"]
            actual_roles = sorted({t["role"] for t in dsl["transitions"] if t["id"] in dsl["honest_trace"]})
            same = sorted(participants) == actual_roles
            self.set_field(fact, "participants", "matched" if same else "mismatch",
                "roles_in_complete_session_bound_honest_trace",
                [_location("semantic_action_plan", f"/steps/{i}/role") for i, _ in enumerate(self.plan["steps"])],
                expected=participants, actual=actual_roles)
        self.session_states(projection)

    def session_states(self, projection):
        """Constrain native state edges using an explicit, unambiguous session.

        Environment differences can be rejected before actions exist. Positive
        scope correspondence additionally needs the validated creation and the
        actual DSL state arguments; a nonce received from the network or present
        only in an execution marker is insufficient. This is local correspondence,
        not a proof of all traces or an interpretation of initialization prose.
        """
        declarations = {}
        for fact in self.facts.values():
            if fact["kind"] == "session" and fact["id"] not in self.conditional_fact_ids:
                declarations.setdefault(_value(fact, "session"), []).append(fact)
        for session_id, sessions in declarations.items():
            if session_id is None or any(self.result[f["id"]]["fields"]["identity_values"]["status"] != "matched"
                                         for f in sessions):
                continue
            identities = {_value(f, "identity_values")[0] for f in sessions}
            if len(identities) != 1:
                continue
            identity = next(iter(identities))
            creation_verified = all(self.result[f["id"]]["fields"]["creation_facts"]["status"] == "matched"
                                    for f in sessions)
            definitions = {}
            for fact in self.facts.values():
                if (fact["kind"] == "state" and fact["id"] not in self.conditional_fact_ids
                        and _value(fact, "scope") == session_id):
                    definitions.setdefault(_value(fact, "state"), []).append(fact)
            for state_id, facts in definitions.items():
                located = self.session_entity(state_id, "state", session_id)
                if located is None:
                    source = self.objects.get(state_id)
                    if (source is not None and source["kind"] == "state"
                            and source["scope"]["status"] == "specified" and source["scope"]["value"] == session_id
                            and not any(row["id"] == state_id for row in self.env["states"])):
                        for fact in facts:
                            self.set_field(fact, "state", "mismatch", "explicit_bound_session_state_missing",
                                           [_location("requirement_environment", "/states")], expected=state_id, actual=None)
                    continue
                state, path = located
                fields = state["fields"]
                scoped_definitions = []
                actions = [a for a in self.actions if a["op"].get("state_id") == state_id
                           and a["op"].get("kind") in {"create_state", "consume_state", "read_persistent_state"}]
                for fact in facts:
                    comparisons = [("state", "id", state_id)]
                    if self.session_entity(_value(fact, "owner"), "role", session_id) is not None:
                        comparisons.append(("owner", "owner", state["owner"]))
                    contents = _value(fact, "contents")
                    if contents is not None and all(ref in self.targets or self.session_entity(ref, "data", session_id)
                                                    is not None for ref in contents):
                        comparisons.append(("contents", "fields", fields))
                    if _value(fact, "lifecycle") in {"linear", "persistent"}:
                        comparisons.append(("lifecycle", "persistent", "persistent" if state["persistent"] else "linear"))
                    if type(_value(fact, "initial")) is bool:
                        comparisons.append(("initial", "initial", state["initial"]))
                    for name, key, actual in comparisons:
                        wanted = _value(fact, name)
                        same = wanted == actual
                        self.set_field(fact, name, ("matched" if projection is not None else "pending") if same else "mismatch",
                            "explicit_session_state_field", [_location("requirement_environment", path + "/" + key)],
                            expected=wanted, actual=actual)
                    compatible = all(self.result[fact["id"]]["fields"][name]["status"] == "matched"
                                     for name in ("state", "owner", "contents", "lifecycle", "initial"))
                    bound = False
                    if (projection is not None and compatible and creation_verified
                            and not state["initial"] and identity in fields):
                        position = fields.index(identity)
                        edges = [(side, t[side]) for t in projection["protocol_dsl"]["transitions"]
                                 for side in ("pre_state", "post_state")
                                 if t.get(side) is not None and t[side]["state"] == state_id]
                        bound = ({side for side, _ in edges} == {"pre_state", "post_state"}
                                 and all(edge["arguments"][position].get("kind") == "variable"
                                         and edge["arguments"][position].get("name") == identity for _, edge in edges))
                    scoped_definitions.append(bound)
                    if bound:
                        self.set_field(fact, "scope", "matched", "native_state_edges_carry_bound_session_identity",
                                       self.action_locations(actions))
                # Every declaration of this state must agree before its session
                # scope can support an access claim. Individual field conflicts
                # above remain visible even if another declaration agrees.
                bound = all(scoped_definitions)
                if projection is None:
                    continue
                for fact in self.facts.values():
                    if (fact["kind"] != "state_access" or fact["id"] in self.conditional_fact_ids
                            or _value(fact, "state") != state_id or _value(fact, "execution_scope") != session_id):
                        continue
                    self.session_state_access(fact, session_id, actions, bound, path)

    def session_state_access(self, fact, session_id, actions, state_bound, path):
        # The host has not established these source branch/repetition guards.
        # An absent conditional action is not an unconditional contradiction.
        if any(_value(fact, name) is not None for name in ("branch", "repeat_condition")):
            return
        access = {"consume": "consume_state", "create": "create_state", "read": "read_persistent_state"}.get(_value(fact, "access"))
        actor = _value(fact, "actor")
        if access is None or self.session_entity(actor, "role", session_id) is None:
            return
        candidates = [a for a in actions if a["op"]["kind"] == access]
        # Locate the actual actor steps searched, not a fabricated operation.
        # This also lets the existing repair boundary classify a missing action
        # as an action-plan conflict rather than a changed source requirement.
        locations = self.action_locations(candidates, "/kind") if candidates else [
            _location("semantic_action_plan", f"/steps/{i}") for i, step in enumerate(self.plan["steps"])
            if step["role"] == actor]
        if not locations:
            locations = [_location("semantic_action_plan", "/steps")]
        self.set_field(fact, "access", "matched" if candidates else "mismatch", "explicit_session_state_operation",
                       locations, expected=access, actual=bool(candidates))
        if not candidates:
            return
        matching_actor = [a for a in candidates if a["role"] == actor]
        self.anchors[fact["id"]] = matching_actor
        self.set_field(fact, "actor", "matched" if matching_actor else "mismatch", "actual_session_state_actor",
            [_location("semantic_action_plan", a["pointer"].split("/operations/")[0] + "/role") for a in candidates],
            expected=actor, actual=sorted({a["role"] for a in candidates}))
        self.set_field(fact, "state", "matched", "explicit_session_state_reference",
                       [_location("requirement_environment", path + "/id"), *self.action_locations(candidates, "/state_id")])
        if matching_actor and state_bound:
            self.set_field(fact, "execution_scope", "matched", "access_to_identity_carrying_session_state",
                           self.action_locations(matching_actor))

    def session_creation(self, session_fact, session_id, identity, located_value, projection):
        refs = _value(session_fact, "creation_facts")
        if refs is None or len(refs) != 1 or refs[0] in self.conditional_fact_ids:
            return
        fact = self.facts[refs[0]]
        actor = _value(fact, "actor")
        if (fact["kind"] != "operation" or _value(fact, "primitive") != "fresh"
                or _value(fact, "outputs") != [identity] or _value(fact, "scope") != session_id
                or self.session_entity(actor, "role", session_id) is None):
            return
        value, path = located_value
        creator = value.get("creator")
        if creator != actor:
            self.set_field(fact, "actor", "mismatch", "bound_source_creation_actor_differs_from_value_creator",
                [_location("requirement_environment", path + "/creator")], expected=actor, actual=creator)
            return
        if projection is None:
            return
        actions = [a for a in self.actions if a["op"].get("kind") == "fresh_value"
                   and a["op"].get("value_ref") == identity]
        if len(actions) != 1:
            return
        action = actions[0]
        self.anchors[fact["id"]] = actions
        self.set_field(fact, "primitive", "matched", "bound_session_canonical_fresh_operation",
                       self.action_locations(actions, "/kind"))
        same_actor = actor == action["role"]
        self.set_field(fact, "actor", "matched" if same_actor else "mismatch", "bound_session_actual_creator",
            [_location("semantic_action_plan", action["pointer"].split("/operations/")[0] + "/role")],
            expected=actor, actual=action["role"])
        self.set_field(fact, "outputs", "matched", "bound_session_actual_fresh_value", self.action_locations(actions, "/value_ref"))
        inputs = _value(fact, "inputs")
        self.set_field(fact, "inputs", "matched" if inputs == [] else "mismatch", "native_fresh_has_no_inputs",
                       self.action_locations(actions), expected=inputs, actual=[])
        # Scope and other object lifecycles remain unresolved. This local match
        # locates only the stated creation operation, not all session semantics.
        extra_claims = any(fact["fields"][name]["status"] != "not_applicable" for name in ("key", "binds", "composition"))
        if same_actor and inputs == [] and not extra_claims:
            self.set_field(session_fact, "creation_facts", "matched", "explicit_creation_fact_to_validated_fresh_operation",
                           self.action_locations(actions))

    def scoped_scalar_conflicts(self, fact, identity_field):
        """Reject incompatible object contracts without promoting scope binding."""
        if fact["id"] in self.conditional_fact_ids:
            # The host has not selected or established any alternative branch.
            return
        source = self.objects.get(_value(fact, identity_field))
        if source is None or source["kind"] not in {"key", "state"}:
            return
        scope = source["scope"]
        if scope["status"] != "specified" or self.objects.get(scope["value"], {}).get("kind") != "session":
            return
        collection = _COLLECTIONS[source["kind"]]
        found = [(i, row) for i, row in enumerate(self.env.get(collection, [])) if row.get("id") == source["id"]]
        if len(found) != 1:
            return
        index, target = found[0]
        comparisons = []
        if source["kind"] == "state":
            if type(target.get("persistent")) is bool and _value(fact, "lifecycle") in {"linear", "persistent"}:
                comparisons.append(("lifecycle", "persistent", "persistent" if target["persistent"] else "linear"))
            if type(target.get("initial")) is bool and type(_value(fact, "initial")) is bool:
                comparisons.append(("initial", "initial", target["initial"]))
        else:
            acquisitions = {"initial", "registered", "certificate", "network", "derived"}
            for name, key, allowed in (("key_kind", "kind", KEY_KINDS), ("acquisition", "trust_source", acquisitions)):
                wanted, actual = _value(fact, name), target.get(key)
                if isinstance(wanted, str) and wanted in allowed and isinstance(actual, str) and actual in allowed:
                    comparisons.append((name, key, actual))
        for name, key, actual in comparisons:
            wanted = _value(fact, name)
            same = wanted == actual
            self.set_field(fact, name, "pending" if same else "mismatch",
                           "session_scope_unresolved_scalar_agreement" if same else "scope_independent_scalar_conflict",
                           [_location("requirement_environment", f"/{collection}/{index}/{key}")],
                           expected=wanted, actual=actual)

    def simple_entities(self, fact):
        kind = fact["kind"]
        identity = {"participant": "role", "key": "key", "message": "message", "state": "state"}.get(kind)
        found = self.entity(fact, identity) if identity else None
        if found is None:
            if identity:
                self.scoped_scalar_conflicts(fact, identity)
            return
        target, path = found
        mappings = {"message": {"sender": "sender", "receiver": "receiver", "contents": "fields"},
                    "state": {"owner": "owner", "initial": "initial", "contents": "fields"},
                    "key": {"key_kind": "kind"}}.get(kind, {})
        for name, key in mappings.items():
            if name == "key_kind" and _value(fact, name) not in KEY_KINDS:
                continue
            self.compare(fact, name, target.get(key), [_location("requirement_environment", path + "/" + key)])
        if kind == "key":
            owners = target.get("owners") or ([target["owner"]] if target.get("owner") is not None else [])
            self.compare(fact, "owners", owners, [_location("requirement_environment", path)], unordered=True)
            acquisition = _value(fact, "acquisition")
            if acquisition in {"initial", "registered", "certificate", "network", "derived"}:
                self.compare(fact, "acquisition", target.get("trust_source"), [_location("requirement_environment", path + "/trust_source")])
            pair = target.get("paired_with")
            if pair is not None:
                self.compare(fact, "paired_with", pair, [_location("requirement_environment", path + "/paired_with")])
        if kind == "state" and _value(fact, "lifecycle") in {"linear", "persistent"}:
            actual = "persistent" if target.get("persistent") is True else "linear" if target.get("persistent") is False else None
            self.compare(fact, "lifecycle", actual, [_location("requirement_environment", path + "/persistent")])
        if kind == "message":
            actions = [a for a in self.actions if a["op"].get("message_id") == target["id"] and a["op"].get("kind") == "send_message"]
            self.anchors[fact["id"]] = actions

    def operation(self, fact):
        primitive = _value(fact, "primitive")
        descriptor = _OPERATIONS.get(primitive)
        if primitive == "verify_signature":
            key_id = _value(fact, "key")
            source_keys = [row for row in self.facts.values()
                           if row["kind"] == "key" and _value(row, "key") == key_id]
            acquisition = _value(source_keys[0], "acquisition") if len(source_keys) == 1 else None
            if acquisition == "network":
                descriptor = ("verify_received_signature", ("message_ref", "signature_ref"), "output_ref")
            elif acquisition in {"initial", "registered", "certificate"}:
                descriptor = ("verify_registered_signature", ("message_ref", "signature_ref"), "output_ref")
            else:
                # A signature check against an unspecified key provenance is
                # not evidence of either trusted identity or received-key
                # integrity. Keep candidate locations for review only.
                outputs, actor = _value(fact, "outputs"), _value(fact, "actor")
                self.anchors[fact["id"]] = [a for a in self.actions
                    if outputs and len(outputs) == 1 and a["role"] == actor
                    and a["op"].get("output_ref") == outputs[0]
                    and a["op"].get("kind") in {"verify_registered_signature", "verify_received_signature"}]
                self.set_field(fact, "primitive", "pending", "verification_key_acquisition_unresolved",
                               self.action_locations(self.anchors[fact["id"]], "/kind"))
                return
        if descriptor is None or not all(self.refs_known(fact, n) for n in ("actor", "outputs")):
            return
        scope = _value(fact, "scope")
        if scope != "protocol":
            return
        kind, input_keys, output_key = descriptor
        outputs, actor = _value(fact, "outputs"), _value(fact, "actor")
        if outputs is None or len(outputs) != 1 or actor is None:
            return
        matched = [a for a in self.actions if a["role"] == actor and a["op"].get(output_key) == outputs[0] and a["op"].get("kind") == kind]
        self.anchors[fact["id"]] = matched
        if len(matched) != 1:
            self.set_field(fact, "primitive", "mismatch" if not matched else "pending", "required_operation_missing" if not matched else "multiple_possible_operations",
                           expected=_value(fact, "primitive"), actual=None)
            return
        action, op = matched[0], matched[0]["op"]
        self.set_field(fact, "primitive", "matched", "canonical_operation", self.action_locations(matched, "/kind"))
        self.compare(fact, "actor", action["role"], [_location("semantic_action_plan", action["pointer"].split("/operations/")[0] + "/role")])
        self.compare(fact, "outputs", [op.get(output_key)], self.action_locations(matched, "/" + output_key))
        values = [value for key in input_keys for value in (op.get(key, []) if isinstance(op.get(key), list) else [op.get(key)])]
        self.compare(fact, "inputs", values, [_location("semantic_action_plan", action["pointer"] + "/" + k) for k in input_keys])
        if "key_ref" in op:
            self.compare(fact, "key", op["key_ref"], self.action_locations(matched, "/key_ref"))
        if "message_ref" in op:
            if _value(fact, "binds") == [op["message_ref"]]:
                self.compare(fact, "binds", [op["message_ref"]], self.action_locations(matched, "/message_ref"))
            elif _value(fact, "composition") == "ordered tuple":
                constructors = [a for a in self.actions if a["role"] == actor and a["op"].get("output_ref") == op["message_ref"]
                                and a["op"].get("kind") == "build_transcript"]
                if len(constructors) == 1:
                    # One tuple layer only. Flattening nested tuples would erase
                    # a meaningful term-shape distinction from the source.
                    self.compare(fact, "binds", constructors[0]["op"]["components"], self.action_locations(constructors, "/components"))
        if kind == "build_transcript" and _value(fact, "composition") == "ordered tuple":
            self.set_field(fact, "composition", "matched", "canonical_transcript_construction", self.action_locations(matched))

    def local_check(self, fact):
        """Align one explicit equality form; leave free prose for semantic review.

        Two referenced inputs plus the exact predicate ``equal inputs`` map to
        compare_bound_field. A same-transition event can then be located, but
        this does not establish source entailment, reachability or every failure
        branch. Other check predicates deliberately remain pending.
        """
        if (_value(fact, "predicate") != "equal inputs" or _value(fact, "scope") != "protocol"
                or not all(self.refs_known(fact, name) for name in ("actor", "inputs"))):
            return
        inputs, actor = _value(fact, "inputs"), _value(fact, "actor")
        if not isinstance(inputs, list) or len(inputs) != 2 or actor is None:
            return
        actions = [a for a in self.actions if a["role"] == actor
                   and a["op"].get("kind") == "compare_bound_field"
                   and isinstance(a["op"].get("left_ref"), str)
                   and isinstance(a["op"].get("right_ref"), str)
                   and sorted((a["op"].get("left_ref"), a["op"].get("right_ref"))) == sorted(inputs)]
        self.anchors[fact["id"]] = actions
        if len(actions) != 1:
            self.set_field(fact, "predicate", "mismatch" if not actions else "pending",
                           "canonical_equality_operation_missing" if not actions else "multiple_equality_operations",
                           self.action_locations(actions), expected="equal inputs", actual=len(actions))
            return
        check = actions[0]
        self.set_field(fact, "predicate", "matched", "canonical_equality_operation",
                       self.action_locations(actions, "/kind"))
        self.compare(fact, "actor", check["role"],
                     [_location("semantic_action_plan", check["pointer"].split("/operations/")[0] + "/role")])
        self.compare(fact, "inputs", [check["op"]["left_ref"], check["op"]["right_ref"]],
                     self.action_locations(actions), unordered=True)
        success = re.fullmatch(r"emit ([A-Za-z][A-Za-z0-9_]*)", _value(fact, "on_success") or "")
        if success is None:
            return
        event_id = success[1]
        emissions = [a for a in self.actions if a["op"].get("event_id") == event_id
                     and a["op"].get("kind") in {"emit_running", "emit_commit", "emit_secret"}]
        locations = self.action_locations([check, *emissions])
        if not emissions:
            status, reason = "mismatch", "declared_acceptance_event_missing"
        elif len(emissions) != 1:
            status, reason = "pending", "multiple_acceptance_event_sites"
        elif emissions[0]["role"] != actor:
            status, reason = "mismatch", "acceptance_event_wrong_actor"
        elif emissions[0]["step_id"] != check["step_id"]:
            status, reason = "pending", "cross_transition_guard_not_proven"
        elif self.ir is None:
            status, reason = "pending", "candidate_not_elaborated"
        else:
            ordering = self.order(check, emissions[0])
            status, reason = ({"matched": ("matched", "same_transition_equality_before_event_not_trace_proof"),
                               "mismatch": ("mismatch", "acceptance_event_before_check"),
                               "pending": ("pending", "expanded_operation_order_unresolved")})[ordering]
        self.set_field(fact, "on_success", status, reason, locations,
                       expected=_value(fact, "on_success"), actual={"event_sites": len(emissions)})

    def function_guard(self, fact, event, index):
        when = re.fullmatch(r"after ([A-Za-z][A-Za-z0-9_]*)", _value(fact, "when") or "")
        if not when or when[1] not in self.targets:
            return None
        value = self.targets[when[1]][0]
        if value.get("type", {}).get("kind") != "Verified":
            return None
        guarded = when[1] in event.get("guard_verified", [])
        self.set_field(fact, "when", "matched" if guarded else "mismatch",
                       "explicit_verified_acceptance_guard",
                       [_location("requirement_environment", f"/events/{index}/guard_verified")],
                       expected=when[1], actual={"guarded": guarded})
        return guarded

    def function_environment(self, fact):
        behavior = _value(fact, "behavior")
        match = re.fullmatch(r"emit ([A-Za-z][A-Za-z0-9_]*)", behavior or "")
        if not match or not self.refs_known(fact, "subject"):
            return
        events = [(i, e) for i, e in enumerate(self.env.get("events", [])) if e.get("id") == match[1]]
        if len(events) != 1:
            return
        index, event = events[0]
        emitters = event.get("emitter_roles", [])
        if len(emitters) == 1:
            self.compare(fact, "subject", emitters[0],
                         [_location("requirement_environment", f"/events/{index}/emitter_roles")])
        self.compare(fact, "data", event.get("arguments"),
                     [_location("requirement_environment", f"/events/{index}/arguments")])
        return self.function_guard(fact, event, index)

    def function(self, fact):
        behavior = _value(fact, "behavior")
        match = re.fullmatch(r"emit ([A-Za-z][A-Za-z0-9_]*)", behavior or "")
        if not match or not self.refs_known(fact, "subject"):
            return
        event_id, subject = match[1], _value(fact, "subject")
        events = [(i, e) for i, e in enumerate(self.env.get("events", [])) if e.get("id") == event_id]
        actions = [a for a in self.actions if a["role"] == subject and a["op"].get("event_id") == event_id and a["op"].get("kind") in {"emit_commit", "emit_running", "emit_secret"}]
        self.anchors[fact["id"]] = actions
        if len(events) != 1:
            return
        i, event = events[0]
        self.set_field(fact, "behavior", "matched" if actions else "mismatch", "explicit_event_emission", self.action_locations(actions), expected=behavior, actual=bool(actions))
        guarded = self.function_environment(fact)
        if guarded is True:
            when = re.fullmatch(r"after ([A-Za-z][A-Za-z0-9_]*)", _value(fact, "when") or "")
            producers = [a for a in self.actions if a["role"] == subject and a["op"].get("output_ref") == when[1]
                         and a["op"].get("kind") in {"verify_registered_signature", "verify_mac", "confirm_session_key", "compare_bound_field"}]
            self.set_field(fact, "when", "matched" if self.ir is not None else "pending",
                           "explicit_verified_acceptance_condition", [
                _location("requirement_environment", f"/events/{i}/guard_verified"),
                *self.action_locations(producers), *self.action_locations(actions)],
                expected=when[1], actual={"guarded": True, "producer_present": bool(producers)})

    def security(self, fact):
        property_kind = _value(fact, "property")
        if property_kind not in {"secrecy", "noninjective_agreement", "injective_agreement"}:
            return
        found = [(i, row) for i, row in enumerate(self.env.get("security_goals", [])) if row.get("kind") == property_kind]
        if not found:
            self.set_field(fact, "property", "mismatch", "declared_goal_kind_missing", [_location("requirement_environment", "/security_goals")], expected=property_kind, actual=None)
            return
        if len(found) > 1 and property_kind != "secrecy":
            # An explicit source commit-event ID can identify one goal of the
            # same kind. Shared/missing event IDs remain ambiguous.
            when = _value(fact, "when")
            found = [(i, goal) for i, goal in found if goal.get("commit_event") == when] if when else found
        if len(found) != 1:
            return
        index, goal = found[0]
        self.compare(fact, "property", goal["kind"], [_location("requirement_environment", f"/security_goals/{index}/kind")])
        if property_kind == "secrecy":
            self.compare(fact, "data", [goal.get("secret_ref")], [_location("requirement_environment", f"/security_goals/{index}/secret_ref")])
            return
        when = _value(fact, "when")
        if when is not None and sum(event.get("id") == when for event in self.env.get("events", [])) == 1:
            self.compare(fact, "when", goal.get("commit_event"),
                         [_location("requirement_environment", f"/security_goals/{index}/commit_event")])
        goal_events = {}
        for event_key, role_field in (("commit_event", "subject"), ("running_event", "peer")):
            events = [(i, e) for i, e in enumerate(self.env.get("events", [])) if e.get("id") == goal.get(event_key)]
            if len(events) != 1:
                continue
            i, event = events[0]
            goal_events[event_key] = (i, event)
            declared_emitters = event.get("emitter_roles", [])
            declared_role = declared_emitters[0] if len(declared_emitters) == 1 else None
            if declared_role is not None:
                self.compare(fact, role_field, declared_role,
                             [_location("requirement_environment", f"/events/{i}/emitter_roles")])
            emitters = {a["role"] for a in self.actions if a["op"].get("event_id") == event["id"]}
            if len(emitters) == 1 and (declared_role is None or declared_role == _value(fact, role_field)):
                self.compare(fact, role_field, next(iter(emitters)), [_location("requirement_environment", f"/events/{i}")])
        data = _value(fact, "data")
        if data is None or not self.refs_known(fact, "data") or len(goal_events) != 2:
            return
        locations = [_location("requirement_environment", f"/events/{i}/arguments") for i, _ in goal_events.values()]
        commit_args = goal_events["commit_event"][1].get("arguments", [])
        running_args = goal_events["running_event"][1].get("arguments", [])
        if not set(data) <= set(commit_args):
            status, reason = "mismatch", "requested_data_missing_from_commit_event"
        elif not set(data) <= set(running_args):
            # Different local names can denote corresponding observations, but
            # identity mapping alone does not establish that source meaning.
            status, reason = "pending", "local_observation_correspondence_unresolved"
        elif "argument_correspondence" in goal:
            pairs = goal["argument_correspondence"]
            locations.append(_location("requirement_environment", f"/security_goals/{index}/argument_correspondence"))
            same = all({"running_ref": ref, "commit_ref": ref} in pairs for ref in data)
            status, reason = ("matched" if same else "mismatch"), "explicit_shared_data_correspondence"
        else:
            status, reason = ("matched" if running_args == commit_args else "pending"), "implicit_identical_event_arguments"
        self.set_field(fact, "data", status, reason, locations, expected=data,
                       actual={"running": running_args, "commit": commit_args, "correspondence": goal.get("argument_correspondence")})

    def state_access(self, fact):
        access = {"consume": "consume_state", "create": "create_state", "read": "read_persistent_state"}.get(_value(fact, "access"))
        if access is None or _value(fact, "execution_scope") != "protocol" or not all(self.refs_known(fact, k) for k in ("state", "actor")):
            return
        actions = [a for a in self.actions if a["op"].get("kind") == access and a["op"].get("state_id") == _value(fact, "state") and a["role"] == _value(fact, "actor")]
        self.anchors[fact["id"]] = actions
        self.set_field(fact, "access", "matched" if actions else "mismatch", "explicit_state_operation", self.action_locations(actions), expected=access, actual=bool(actions))

    def threat(self, fact):
        profile = self.env.get("translation_profile", {}).get("threat_model", {})
        if _value(fact, "conditions") == "signing keys uncompromised" and "signing_keys" in profile:
            self.compare(fact, "conditions", profile["signing_keys"], [_location("requirement_environment", "/translation_profile/threat_model/signing_keys")], expected="uncompromised")

    def order(self, left, right):
        if self.ir is None:
            return "pending"
        # Match the actual post-expansion/reordering operation. A flat sorted
        # list is never treated as evidence of a dependency between steps.
        def positions(action):
            return [(step["step_id"], i) for step in self.ir["transitions"] if step["role"] == action["role"]
                    for i, op in enumerate(step["operations"]) if op == action["op"]]
        first, second = positions(left), positions(right)
        if len(first) != 1 or len(second) != 1:
            return "pending"
        (a, ai), (b, bi) = first[0], second[0]
        if a == b:
            return "matched" if ai < bi else "mismatch"
        graph = {}
        for edge in self.ir["deterministic_schedule"]["edges"]:
            graph.setdefault(edge["from"], set()).add(edge["to"])
        def reachable(origin, target):
            pending, visited = [origin], set()
            while pending:
                current = pending.pop()
                if current == target:
                    return True
                if current not in visited:
                    visited.add(current); pending.extend(graph.get(current, ()))
            return False
        return "matched" if reachable(a, b) else "mismatch" if reachable(b, a) else "pending"

    def checks_and_relations(self):
        for fact in self.facts.values():
            if fact["id"] in self.conditional_fact_ids or fact["kind"] != "message" or _value(fact, "checks") is None:
                continue
            statuses, locations = [], []
            expected_role = _value(fact, "receiver")
            message_id = _value(fact, "message")
            receiver_known = (expected_role is not None and self.refs_known(fact, "receiver")
                              and message_id is not None and self.refs_known(fact, "message"))
            receives = [action for action in self.actions
                        if receiver_known and action["role"] == expected_role
                        and action["op"].get("kind") == "receive_message"
                        and action["op"].get("message_id") == message_id]
            locations.extend(self.action_locations(receives))
            for fid in _value(fact, "checks"):
                check = self.facts.get(fid)
                actions = self.anchors.get(fid)
                if not receiver_known:
                    statuses.append("pending")
                elif not receives:
                    statuses.append("mismatch")
                elif check is None or actions is None:
                    statuses.append("pending")
                elif not actions:
                    statuses.append("mismatch")
                elif check["kind"] == "operation" and self.result[fid]["fields"]["primitive"]["status"] == "pending":
                    statuses.append("pending")
                elif check["kind"] == "local_check" and self.result[fid]["fields"]["predicate"]["status"] != "matched":
                    statuses.append("pending")
                else:
                    if any(action["role"] != expected_role for action in actions):
                        statuses.append("mismatch")
                    else:
                        order = [self.order(receive, action) for receive in receives for action in actions]
                        statuses.append("matched" if "matched" in order else
                                        "mismatch" if order and all(item == "mismatch" for item in order)
                                        else "pending")
                    locations.extend(self.action_locations(actions))
            status = "mismatch" if "mismatch" in statuses else "pending" if "pending" in statuses else "matched"
            self.set_field(fact, "checks", status, "declared_receiver_check_after_receive", locations,
                           expected=_value(fact, "checks"), actual=statuses)
        result = []
        for relation in self.bundle["structure"]["relations"]:
            left, right = self.anchors.get(relation["from_id"]), self.anchors.get(relation["to_id"])
            status, reason, locations = "pending", "relation_not_mechanically_aligned", []
            if relation["kind"] == "before" and left and right:
                statuses = [self.order(a, b) for a in left for b in right]
                status = "mismatch" if "mismatch" in statuses else "matched" if all(s == "matched" for s in statuses) else "pending"
                reason = "host_operation_or_dependency_order_not_trace_proof"
                locations = self.action_locations([*left, *right])
            if relation["kind"] == "verifies" and left and right:
                verify, producer = left[0]["op"], right[0]["op"]
                unresolved = self.result[relation["from_id"]]["fields"].get("primitive", {}).get("status") == "pending"
                if not unresolved and len(left) == len(right) == 1 and verify.get("kind") in {"verify_registered_signature", "verify_received_signature", "verify_mac"} and producer.get("kind") in {"sign_registered", "compute_mac"}:
                    compatible = (verify["kind"], producer["kind"]) in {("verify_registered_signature", "sign_registered"),
                        ("verify_received_signature", "sign_registered"), ("verify_mac", "compute_mac")}
                    same = compatible and verify.get("message_ref") == producer.get("message_ref") and verify.get("signature_ref", verify.get("mac_ref")) == producer.get("output_ref")
                    reason = "explicit_received_key_signature_integrity_only" if verify["kind"] == "verify_received_signature" else "explicit_verification_message_and_evidence"
                    status = "matched" if same else "mismatch"
                    locations = self.action_locations([*left, *right])
            row = {"id": relation["id"], "status": status, "reason": reason, "source": deepcopy(relation["source"]), "output_locations": locations}
            result.append(row)
            if status == "mismatch":
                self.diagnostics.append({"code": "layer1.output_relation_mismatch", "fact_ids": [relation["from_id"], relation["to_id"]],
                    "relation_id": relation["id"], "source": deepcopy(relation["source"]), "reason": reason, "output_locations": locations})
        return result

    def run(self):
        for fact in self.facts.values():
            if fact["id"] in self.conditional_fact_ids:
                continue
            self.simple_entities(fact)
            method = {"operation": self.operation, "local_check": self.local_check,
                      "function": self.function, "security": self.security,
                      "state_access": self.state_access, "threat": self.threat}.get(fact["kind"])
            if method:
                method(fact)
        self.source_sessions()
        relations = self.checks_and_relations()
        for fact in self.result.values():
            fields = list(fact["fields"].values())
            fact["output_locations"] = _unique_locations([loc for f in fields for loc in f["output_locations"]])
            fact["output_status"] = "mismatch" if any(f["status"] == "mismatch" for f in fields) else "pending" if any(f["status"] == "pending" for f in fields) else "matched"
        coverage = deepcopy(self.bundle["coverage"])
        logic_rows = [{"id": group["id"], "source": deepcopy(group["source"]),
                       "output_status": "pending", "reason": "source_alternatives_not_compiled",
                       "output_locations": []}
                      for group in self.bundle["structure"].get("logic_groups", ())]
        for statement in coverage["statements"]:
            rows = [self.result[fid] for fid in statement["fact_ids"] if fid in self.result]
            linked_relations = [r for r in relations if r["id"] in statement["relation_ids"]]
            statement["output_locations"] = _unique_locations([loc for r in [*rows, *linked_relations] for loc in r["output_locations"]])
            statement["output_status"] = "unmapped" if not rows and not statement.get("logic_group_ids") else "mismatch" if any(r["output_status"] == "mismatch" for r in rows) or any(r["status"] == "mismatch" for r in linked_relations) else "pending" if statement.get("logic_group_ids") or statement["source_status"] != "mapped" or any(r["output_status"] == "pending" for r in rows) or any(r["status"] == "pending" for r in linked_relations) else "matched"
        pending = bool(logic_rows) or any(f["output_status"] == "pending" for f in self.result.values()) or any(r["status"] == "pending" for r in relations) or any(o["status"] != "exact_id" for o in self.object_rows) or bool(coverage["unclassified_spans"]) or any(s["output_status"] in {"unmapped", "pending"} for s in coverage["statements"])
        body = {"schema_version": SOURCE_SESSION_ALIGNMENT_VERSION if self.has_source_sessions else ALIGNMENT_VERSION,
                "binding": {"layer1_output_sha256": self.bundle["content_sha256"], "requirement_environment_sha256": canonical_sha256(self.env),
                            "semantic_action_plan_sha256": canonical_sha256(self.plan)},
                "objects": self.object_rows, "facts": list(self.result.values()), "relations": relations, "coverage": coverage,
                "diagnostics": self.diagnostics, "has_definite_conflicts": bool(self.diagnostics),
                "status": "conflict" if self.diagnostics else "needs_review" if pending else "explicit_fields_match",
                "elaboration_status": self.elaboration_status, "semantic_fidelity_passed": False, "security_verified": False,
                "authority": "explicit_identity_and_field_alignment_not_source_entailment_or_trace_proof"}
        if self.has_source_sessions:
            body["session_execution_status"] = self.session_execution_status
        if logic_rows:
            body["logic_groups"] = logic_rows
        return {**body, "alignment_sha256": canonical_sha256(body)}

    def run_environment(self):
        """Compare only fields represented by the environment, before actions exist."""
        for fact in self.facts.values():
            if fact["id"] in self.conditional_fact_ids:
                continue
            self.simple_entities(fact)
            if fact["kind"] == "security":
                self.security(fact)
            elif fact["kind"] == "function":
                self.function_environment(fact)
            elif fact["kind"] == "threat":
                self.threat(fact)
        self.source_sessions()
        for fact in self.result.values():
            fields = list(fact["fields"].values())
            fact["output_locations"] = _unique_locations([loc for f in fields for loc in f["output_locations"]])
            fact["output_status"] = ("mismatch" if any(f["status"] == "mismatch" for f in fields)
                                     else "pending" if any(f["status"] == "pending" for f in fields)
                                     else "matched")
        logic_rows = [{"id": group["id"], "source": deepcopy(group["source"]),
                       "output_status": "pending", "reason": "source_alternatives_not_compiled",
                       "output_locations": []}
                      for group in self.bundle["structure"].get("logic_groups", ())]
        pending = bool(logic_rows) or any(f["output_status"] == "pending" for f in self.result.values()) or any(
            o["status"] != "exact_id" for o in self.object_rows)
        body = {"schema_version": SOURCE_SESSION_ENVIRONMENT_VERSION if self.has_source_sessions else ENVIRONMENT_FACTS_VERSION,
                "binding": {"layer1_output_sha256": self.bundle["content_sha256"],
                            "requirement_environment_sha256": canonical_sha256(self.env)},
                "objects": self.object_rows, "facts": list(self.result.values()),
                "diagnostics": self.diagnostics, "has_definite_conflicts": bool(self.diagnostics),
                "status": "conflict" if self.diagnostics else "needs_review" if pending else "explicit_environment_fields_match",
                "semantic_fidelity_passed": False, "security_verified": False,
                "authority": "explicit_environment_field_alignment_not_source_entailment_or_action_check"}
        if self.has_source_sessions:
            body["session_execution_status"] = self.session_execution_status
        if logic_rows:
            body["logic_groups"] = logic_rows
        return {**body, "alignment_sha256": canonical_sha256(body)}


def check_layer1_environment_facts(bundle, *, requirement_environment):
    """Locate explicit source facts in a candidate environment before action generation."""
    bundle = validate_handoff(bundle)
    environment = getattr(requirement_environment, "normalized", requirement_environment)
    if not isinstance(environment, dict) or environment.get("protocol_id") != bundle["binding"]["protocol_id"]:
        raise ValueError("layer1.environment_facts: output protocol differs from reviewed source")
    return _Alignment(bundle, environment, None).run_environment()


def check_layer2_alignment(bundle, *, requirement_environment, semantic_action_plan):
    bundle = validate_handoff(bundle)
    environment = getattr(requirement_environment, "normalized", requirement_environment)
    if not isinstance(environment, dict) or not isinstance(semantic_action_plan, dict):
        raise ValueError("layer1.alignment: actual environment and candidate plan required")
    if environment.get("protocol_id") != bundle["binding"]["protocol_id"] or semantic_action_plan.get("protocol_id") != bundle["binding"]["protocol_id"]:
        raise ValueError("layer1.alignment: output protocol differs from reviewed source")
    return _Alignment(bundle, environment, semantic_action_plan).run()
