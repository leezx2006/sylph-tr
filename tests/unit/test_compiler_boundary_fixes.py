"""Independent, public fixtures for the E01-E03 compiler boundaries."""
from copy import deepcopy

import pytest
from sylph_tr.generation.json_schema import validate_json_schema

from sylph_tr.compiler.protocol_dsl import (
    compile_protocol_dsl, validate_protocol_dsl, protocol_dsl_contract,
    _compile_protocol_properties,
)
from sylph_tr.compiler.scoped_protocol_ir import elaborate_scoped_protocol_ir
from sylph_tr.compiler.tamarin_ast import render_formula


def var(name, typ="nonce"):
    return {"kind": "variable", "name": name, "type": typ}


def event(name, *args):
    return {"action": name, "arguments": list(args)}


def step(name, **kw):
    return {"id": name, "role": "Alice", "pre_state": None,
        "receive": None, "fresh": [], "requires_knowledge": [],
        "let_bindings": [], "send": None, "post_state": None,
        "knowledge_effects": [], "emitted_actions": [], **kw}


def fixture(steps, terms=()):
    return {"schema_version": "1.0", "protocol_id": "BoundaryTest",
        "roles": [{"id": r, "initial_knowledge": []} for r in ("Alice", "Bob")],
        "terms": list(terms), "long_term_keys": [], "shared_keys": [], "states": [],
        "transitions": steps, "honest_trace": [s["id"] for s in steps],
        "compromise_capabilities": [], "ambiguities": [], "security_properties": [
            {"id": "executable", "kind": "exists_trace", "events": [
                event(a["name"], *a["arguments"]) for s in steps for a in s["emitted_actions"]],
                "compromise_exceptions": []}]}


def auth_fixture(kind="aliveness", count=2):
    dsl = fixture([step(n.lower(), emitted_actions=[{"name": n, "arguments": []}])
        for n in ("Start", "Middle", "Finish")])
    names = ["Start", "Finish"] if count == 2 else ["Start", "Middle", "Finish"][:count]
    dsl["security_properties"].append({"id": "target", "kind": kind,
        "events": [event(n) for n in names], "compromise_exceptions": []})
    return dsl


@pytest.mark.parametrize("kind", ["aliveness", "weak_agreement"])
@pytest.mark.parametrize("count", [0, 1, 3])
def test_binary_legacy_auth_rejects_raw_event_count_every_boundary(kind, count):
    dsl = auth_fixture(kind, count)
    result = validate_protocol_dsl(dsl)
    errors = [e for e in result["violations"] if e["code"] == "dsl.property.binary_auth_event_count"]
    assert errors and errors[0]["path"] == "security_properties[1].events"
    assert errors[0]["facts"]["observed"] == count
    assert not validate_json_schema(dsl, protocol_dsl_contract())["passed"]
    with pytest.raises(ValueError):
        compile_protocol_dsl(dsl)
    with pytest.raises(ValueError, match="binary_auth_event_count"):
        _compile_protocol_properties(dsl, {"Start": [], "Middle": [], "Finish": []})


@pytest.mark.parametrize("kind", ["aliveness", "weak_agreement"])
def test_binary_auth_preserves_formula_and_duplicate_entries(kind):
    dsl = auth_fixture(kind)
    compiled = compile_protocol_dsl(dsl)
    formula = render_formula(compiled["property_ast"]["properties"][1]["formula_ast"])
    assert "Event_Finish() @ #j" in formula and "Event_Start() @ #i" in formula
    assert "#i < #j" in formula
    assert validate_json_schema(dsl, protocol_dsl_contract())["passed"]
    dsl["security_properties"][1]["events"] = [event("Start"), event("Start")]
    assert validate_protocol_dsl(dsl)["passed"]
    # Existing identical-event time binding is not reinterpreted in E01.
    _compile_protocol_properties(dsl, {"Start": [], "Middle": [], "Finish": []})
    dsl["security_properties"][1]["events"].append(event("Start"))
    assert not validate_protocol_dsl(dsl)["passed"]


def dh_fixture(carry=False, same_rule=False):
    x, y = var("X", "exponent"), var("Y", "dh_share")
    fresh = [{"name": "X", "type": "exponent", "owner": "Alice"}]
    use = step("use", receive=y, send={"kind": "dh_shared", "share": y, "exponent": x},
        emitted_actions=[{"name": "Finish", "arguments": []}])
    produce = step("produce", fresh=fresh, send={"kind": "dh_share", "term": x},
        emitted_actions=[{"name": "Start", "arguments": []}])
    dsl = fixture([use] if same_rule else [produce, use], [
        {"id": "X", "type": "exponent", "owner": "Alice"},
        {"id": "Y", "type": "dh_share", "owner": None}])
    if same_rule:
        use["fresh"] = fresh
    if carry:
        dsl["states"] = [{"id": "Saved", "owner": "Alice", "persistent": False,
            "initial": False, "fields": [{"name": "X", "type": "exponent"}]}]
        produce["post_state"] = {"state": "Saved", "arguments": [x]}
        use["pre_state"] = {"state": "Saved", "arguments": [x]}
    return dsl


@pytest.mark.parametrize("placement", ["send", "let", "event", "post_state"])
def test_missing_dh_exponent_rejected_in_every_rule_consumer(placement):
    dsl = dh_fixture()
    use = dsl["transitions"][-1]
    term = use.pop("send")
    use["send"] = None
    if placement == "send":
        use["send"] = {"kind": "hash", "term": term}
    elif placement == "let":
        use["let_bindings"] = [{"name": "K", "term": term, "result_type": "shared_secret"}]
    elif placement == "event":
        use["emitted_actions"][0]["arguments"] = [term]
    else:
        use["post_state"] = {"state": "Saved", "arguments": [term]}
    # Isolate local binding analysis from unrelated public DSL shape checks.
    ir = elaborate_scoped_protocol_ir(dsl, rule_ast={"units": []}, tamarin_plan={"rules": []},
        protocol_dsl_sha256="test", model_sha256="test")
    assert not ir["derivability"]["passed"]
    assert "X" in str(ir["derivability"]["violations"])


def test_missing_dh_exponent_rejected_before_normal_proof():
    with pytest.raises(ValueError, match="derivability"):
        compile_protocol_dsl(dh_fixture())


@pytest.mark.parametrize("carry,same_rule", [(True, False), (False, True)])
def test_explicit_dh_bindings_compile(carry, same_rule):
    result = compile_protocol_dsl(dh_fixture(carry, same_rule))
    assert result["local_derivability"]["passed"]
    assert result["tamarin_plan"]["builtins"] == ["diffie-hellman"]


def secrecy_fixture(leak=False, secret=None):
    m = var("M")
    dsl = fixture([step("secret", fresh=[{"name": "M", "type": "nonce", "owner": "Alice"}],
        send=m if leak else None, emitted_actions=[{"name": "Secret", "arguments": [m]}])],
        [{"id": "M", "type": "nonce", "owner": "Alice"}])
    dsl["security_properties"].append({"id": "target", "kind": "secrecy",
        "events": [event("Secret", m)], "secret": secret or {"kind": "hash", "term": m},
        "compromise_exceptions": []})
    return dsl


@pytest.mark.parametrize("nested", [False, True])
def test_property_only_hash_declares_builtin(nested):
    secret = {"kind": "hash", "term": var("M")}
    if nested:
        secret = {"kind": "hash", "term": secret}
    result = compile_protocol_dsl(secrecy_fixture(secret=secret))
    assert result["tamarin_plan"]["builtins"] == ["hashing"]
    assert result["model_spthy"].count("builtins: hashing") == 1


def test_action_only_hash_declares_builtin():
    dsl = secrecy_fixture(secret=var("M"))
    dsl["transitions"][0]["emitted_actions"].append({"name": "Digest", "arguments": [{"kind": "hash", "term": var("M")}]})
    dsl["security_properties"][0]["events"].append(event("Digest", {"kind": "hash", "term": var("M")}))
    assert compile_protocol_dsl(dsl)["tamarin_plan"]["builtins"] == ["hashing"]


def test_plain_model_does_not_enable_extra_theories():
    assert compile_protocol_dsl(secrecy_fixture(secret=var("M")))["tamarin_plan"]["builtins"] == []


@pytest.mark.parametrize("kind", ["aliveness", "weak_agreement"])
@pytest.mark.parametrize("count", [0, 1, 3])
def test_online_property_schema_rejects_legacy_multiple_events(kind, count):
    from sylph_tr.generation.online_actions import OPERATION_REGISTRY, _validate_schema, OnlineOperationError
    prop = auth_fixture(kind, count)["security_properties"][1]
    prop["property_id"] = prop.pop("id")
    prop["goal"] = "peer participated"
    schema = OPERATION_REGISTRY["AddSecurityProperty"].parameter_schema
    assert not validate_json_schema(prop, schema)["passed"]
    with pytest.raises(OnlineOperationError):
        _validate_schema(prop, schema, path="parameters")


def local_analysis(dsl):
    return elaborate_scoped_protocol_ir(dsl, rule_ast={"units": []}, tamarin_plan={"rules": []},
        protocol_dsl_sha256="test", model_sha256="test")["derivability"]


def test_missing_dh_share_is_not_borrowed_from_previous_rule():
    dsl = dh_fixture(same_rule=True)
    dsl["transitions"][0]["receive"] = None
    report = local_analysis(dsl)
    assert any(v["code"] == "derivability.unbound_use" and v["facts"]["variable"] == "Y" for v in report["violations"])


def test_nested_dh_type_mismatch_in_let_is_rejected():
    dsl = dh_fixture(same_rule=True)
    use = dsl["transitions"][0]
    term = use["send"]
    term["exponent"]["type"] = "nonce"
    use["send"] = None
    use["let_bindings"] = [{"name": "Z", "term": {"kind": "hash", "term": term}, "result_type": "hash"}]
    assert any(v["code"] == "derivability.type_mismatch" for v in local_analysis(dsl)["violations"])


def test_received_dh_constructor_cannot_reveal_exponent():
    dsl = dh_fixture(same_rule=True)
    use = dsl["transitions"][0]
    use["fresh"] = []
    use["receive"] = {"kind": "dh_share", "term": var("X", "exponent")}
    assert any(v["code"] == "derivability.noninvertible_receive_binding" for v in local_analysis(dsl)["violations"])


def test_public_generator_is_not_a_free_variable():
    dsl = dh_fixture(same_rule=True)
    dsl["transitions"][0]["send"] = {"kind": "tuple", "items": [
        {"kind": "public_constant", "value": "g"}, {"kind": "dh_share", "term": var("X", "exponent")}]}
    result = compile_protocol_dsl(dsl)
    assert "'g' ^ ~X" in result["model_spthy"]
    assert all(row["symbol"] != "g" for row in result["scoped_ir"]["rules"][0]["context"])


@pytest.mark.parametrize("kind,builtin,key_type", [
    ("signature", "signing", "private_key"),
    ("asymmetric_encrypt", "asymmetric-encryption", "public_key"),
    ("symmetric_encrypt", "symmetric-encryption", "symmetric_key"),
    ("mac", None, "symmetric_key"),
])
def test_property_only_crypto_dependencies(kind, builtin, key_type):
    dsl = secrecy_fixture(secret={"kind": kind, "message": var("M"), "key": var("K", key_type)})
    dsl["terms"].append({"id": "K", "type": key_type, "owner": "Alice"})
    dsl["roles"][0]["initial_knowledge"] = ["K"]
    dsl["transitions"][0]["emitted_actions"][0]["arguments"].append(var("K", key_type))
    for prop in dsl["security_properties"]:
        prop["events"][0]["arguments"].append(var("K", key_type))
    plan = compile_protocol_dsl(dsl)["tamarin_plan"]
    assert plan["builtins"] == ([builtin] if builtin else [])
    assert plan["functions"] == ([{"name": "mac", "arity": 2}] if kind == "mac" else [])


def test_signature_mode_conflict_cannot_hide_in_action_arguments():
    from unit.test_protocol_dsl import encrypted_protocol
    dsl = encrypted_protocol("signature")
    term = {"kind": "revealing_signature", "message": {"kind": "public_constant", "value": "m"},
        "key": {"kind": "long_term_private_key", "key_id": "alice_key"}}
    dsl["transitions"][0]["emitted_actions"].append({"name": "RevealSig", "arguments": [term]})
    result = validate_protocol_dsl(dsl)
    assert any(v["code"] == "dsl.signature.mode_conflict" for v in result["violations"])


def test_term_walk_covers_each_schema_constructor_and_rejects_unknown():
    from sylph_tr.compiler.typed_term_walk import TERM_CHILDREN, walk_terms
    from sylph_tr.compiler.protocol_dsl import TERM_KINDS
    assert set(TERM_CHILDREN) == set(TERM_KINDS)
    # Literal independent contracts, not expectations derived from traversal.
    shapes = {
        "hash": {"term": var("X")}, "dh_exponent": {"term": var("X")},
        "dh_share": {"term": var("X")}, "attacker_knowledge": {"term": var("X")},
        "projection": {"term": var("X")}, "checked_pair_projection": {"term": var("X")},
        "dh_shared": {"share": var("X"), "exponent": var("Y")},
        "tuple": {"items": [var("X"), var("Y")]},
        "signature_verify": {"message": var("X"), "signature": var("Y"), "key": var("Z")},
    }
    for kind in ("signature", "revealing_signature", "mac", "symmetric_encrypt", "symmetric_decrypt", "asymmetric_encrypt", "asymmetric_decrypt"):
        shapes[kind] = {"message": var("X"), "key": var("Y")}
    for kind, children in shapes.items():
        expected = ["X", "Y", "Z"] if kind == "signature_verify" else ["X", "Y"] if kind in {"dh_shared", "tuple", "signature", "revealing_signature", "mac", "symmetric_encrypt", "symmetric_decrypt", "asymmetric_encrypt", "asymmetric_decrypt"} else ["X"]
        assert [n["name"] for _, n in walk_terms({"kind": kind, **children}, strict=True) if n["kind"] == "variable"] == expected
    with pytest.raises(ValueError, match="dsl.term.kind"):
        list(walk_terms({"kind": "future_constructor", "term": var("X")}, strict=True))


def test_builtin_collection_is_deterministic_across_rule_order():
    from sylph_tr.compiler.typed_term_walk import crypto_dependencies
    dsl = dh_fixture(carry=True)
    dsl["security_properties"].append({"secret": {"kind": "hash", "term": var("X")}})
    before = crypto_dependencies(dsl)
    dsl["transitions"].reverse()
    assert crypto_dependencies(dsl) == before == ({"hashing", "diffie-hellman"}, set())


def test_null_event_list_returns_diagnostic_not_collector_crash():
    dsl = auth_fixture()
    dsl["security_properties"][1]["events"] = None
    result = validate_protocol_dsl(dsl)
    assert any(v["code"] == "dsl.property.binary_auth_event_count" for v in result["violations"])


def test_key_setup_declares_pk_without_enabling_signing_semantics():
    dsl = secrecy_fixture(secret=var("M"))
    dsl["long_term_keys"] = [{"id": "a", "owner": "Alice", "public": "pa", "initialization": "repeatable"}]
    plan = compile_protocol_dsl(dsl)["tamarin_plan"]
    assert plan["builtins"] == []
    assert plan["functions"] == [{"name": "pk", "arity": 1}]


def test_builtin_pk_is_not_redeclared_as_custom_function():
    from unit.test_protocol_dsl import encrypted_protocol
    for kind in ("signature", "asymmetric_encrypt"):
        plan = compile_protocol_dsl(encrypted_protocol(kind))["tamarin_plan"]
        assert all(f["name"] != "pk" for f in plan["functions"])


@pytest.mark.parametrize("field", ["pre_state", "post_state"])
def test_state_only_construction_is_in_dependency_scan(field):
    from sylph_tr.compiler.typed_term_walk import crypto_dependencies
    dsl = {"transitions": [{field: {"state": "S", "arguments": [{"kind": "hash", "term": var("M")}]}}]}
    assert crypto_dependencies(dsl) == ({"hashing"}, set())


def test_arbitrary_function_or_equation_declarations_are_not_a_backdoor():
    for field in ("functions", "equations", "restrictions"):
        dsl = secrecy_fixture()
        dsl[field] = ["h/2"]
        assert not validate_protocol_dsl(dsl)["passed"]
        with pytest.raises(ValueError):
            compile_protocol_dsl(dsl)
