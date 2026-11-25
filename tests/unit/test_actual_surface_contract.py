"""Actual text consumption and the officially specified Boolean precedence."""
from copy import deepcopy
import hashlib
from unittest.mock import patch

import pytest

from sylph_tr.verification.actual_surface_contract import (
    ActualSurfaceContractError, prepare_surface,
)
from sylph_tr.verification.canonical_formula_surface import actual_units, parse_formula


def model(formula="T"):
    return ('theory Demo\nbegin\nbuiltins: signing\n'
            'rule R:\n  [ ] --[ ]-> [ ]\n'
            f'lemma L:\n  "{formula}"\nend\n')


def truth(ast):
    """Independent truth-table oracle for the closed Boolean regression inputs."""
    kind = ast["kind"]
    if kind == "boolean":
        return ast["value"]
    if kind == "not":
        return not truth(ast["operand"])
    if kind == "implies":
        return not truth(ast["left"]) or truth(ast["right"])
    if kind == "iff":
        return truth(ast["left"]) == truth(ast["right"])
    if kind == "and":
        return all(truth(x) for x in ast["operands"])
    if kind == "or":
        return any(truth(x) for x in ast["operands"])
    raise AssertionError(f"unexpected truth-table node: {kind}")


@pytest.mark.parametrize("text,expected", [
    ("F ==> T ==> F", True),
    ("F ==> (T ==> F)", True),
    ("(F ==> T) ==> F", False),
    ("F <=> T ==> F", True),
    ("F <=> (T ==> F)", True),
    ("(F <=> T) ==> F", True),
    ("T ==> F <=> F", True),
    ("T ==> (F <=> F)", True),
    ("F ==> F <=> F", False),
    ("F ==> (F <=> F)", True),
    ("T | F & F ==> F", False),
    ("not F & T ==> F | T", True),
    ("T <=> (F <=> F)", True),
    ("(T <=> F) <=> F", True),
])
def test_actual_model_formula_obeys_official_precedence(text, expected):
    units, _ = actual_units({"model_spthy": model(text)}, "Demo")
    parsed = units[-1]["formula"]
    assert truth(parsed) is expected
    assert prepare_surface(model(text), units)["discharged_blockers"] == []


def test_implication_ast_is_right_associative_and_iff_is_lower():
    chained = parse_formula("F ==> T ==> F")
    assert chained["left"] == {"kind": "boolean", "value": False}
    assert chained["right"]["kind"] == "implies"
    mixed = parse_formula("T ==> F <=> F ==> T")
    assert mixed["kind"] == "iff"
    assert mixed["left"]["kind"] == mixed["right"]["kind"] == "implies"


def test_authentication_formula_keeps_quantifiers_order_and_arguments():
    formula = parse_formula("All a b c t #i. Commit(a,b,c,t)@#i ==> "
                            "Ex #j. Running(a,b,c,t)@#j & #j < #i")
    assert [v["name"] for v in formula["variables"]] == ["a", "b", "c", "t", "i"]
    body = formula["body"]
    assert body["left"]["fact"]["arguments"] == ["a", "b", "c", "t"]
    running, before = body["right"]["body"]["operands"]
    assert running["fact"]["arguments"] == ["a", "b", "c", "t"]
    assert before == {"kind": "order", "left": "#j", "right": "#i", "operator": "<"}


@pytest.mark.parametrize("formula", [
    "T <=> F <=> T", "T ==> F <=> T <=> F", "T ==> (F <=> T <=> F)",
    "T ==>", "==> T", "T <=>", "T ==> ==> F", "T F", "T ==> (F", "T)",
])
def test_malformed_or_unparenthesized_iff_chain_rejected(formula):
    with pytest.raises(ValueError):
        actual_units({"model_spthy": model(formula)}, "Demo")


def test_coverage_partitions_original_utf8_and_includes_comment_trivia():
    text = "// 中文: rule Fake:\n" + model().replace(
        "builtins: signing", "builtins: signing /* lemma Fake: */") + "// end\n"
    report = prepare_surface(text)
    encoded = text.encode("utf-8")
    assert report["model_sha256"] == hashlib.sha256(encoded).hexdigest()
    assert report["byte_count"] == len(encoded) > report["character_count"]
    position = 0
    for span in report["coverage"]:
        assert span["byte_start"] == position
        segment = encoded[span["byte_start"]:span["byte_end"]]
        assert span["sha256"] == hashlib.sha256(segment).hexdigest()
        position = span["byte_end"]
    assert position == len(encoded)
    assert report["declarations"] == [{"kind": "rule", "name": "R"}, {"kind": "lemma", "name": "L"}]
    assert report["proof_authority"] == "none"
    assert report["official_parser_equivalence_proved"] is False
    assert report["protocol_security_proved"] is False
    assert len(report["remaining_official_obligations"]) == 5


def test_quoted_public_atom_does_not_turn_into_comment_or_declaration():
    text = model().replace("[ ] --[ ]-> [ ]", "[ ] --[ ]-> [ Out('https://example.org/*rule*/') ]")
    units, _ = actual_units({"model_spthy": text}, "Demo")
    report = prepare_surface(text, units)
    assert units[0]["conclusions"][0]["arguments"] == ["'https://example.org/*rule*/'"]
    assert [d["name"] for d in report["declarations"]] == ["R", "L"]


@pytest.mark.parametrize("mutation", ["drop", "add", "reorder", "formula", "old_left_association"])
def test_stale_or_incomplete_supplied_units_are_rejected(mutation):
    text = model("F ==> T ==> F")
    units, _ = actual_units({"model_spthy": text}, "Demo")
    changed = deepcopy(units)
    if mutation == "drop": changed.pop()
    elif mutation == "add": changed.append({"kind": "lemma", "name": "Extra"})
    elif mutation == "reorder": changed.reverse()
    elif mutation == "formula": changed[-1]["formula"] = {"kind": "boolean", "value": True}
    else: changed[-1]["formula"] = parse_formula("(F ==> T) ==> F")
    with pytest.raises(ActualSurfaceContractError, match="supplied parse"):
        prepare_surface(text, changed)


def test_independent_lexical_inventory_detects_parser_omission():
    text = model()
    units, surface = actual_units({"model_spthy": text}, "Demo")
    with patch("sylph_tr.verification.actual_surface_contract.actual_units",
               return_value=(units[:-1], surface)):
        with pytest.raises(ActualSurfaceContractError, match="declaration coverage"):
            prepare_surface(text)


def test_independent_lexical_inventory_detects_crypto_and_rule_omission():
    text = model()
    units, surface = actual_units({"model_spthy": text}, "Demo")
    for key, value in [("rules", []), ("crypto_declarations", {"builtins": [], "functions": []})]:
        changed = {**surface, key: value}
        with patch("sylph_tr.verification.actual_surface_contract.actual_units",
                   return_value=(units, changed)):
            with pytest.raises(ActualSurfaceContractError, match="mismatch"):
                prepare_surface(text)


@pytest.mark.parametrize("change", [
    lambda s: s.replace("begin\n", "begin\n#define EXTRA\n"),
    lambda s: s.replace("builtins: signing", "builtins: signing\nequations: f(x) = x"),
    lambda s: s.replace("rule R:", "rule R [color=red]:"),
    lambda s: s.replace("lemma L:", "lemma L [reuse]:"),
    lambda s: s.replace("lemma L:", "UNCONSUMED\nlemma L:"),
    lambda s: s + "rule Hidden:\n  [ ] --[ ]-> [ ]\n",
    lambda s: s.replace("end\n", "end\nend\n"),
    lambda s: s.replace("end\n", "/* unclosed"),
    lambda s: s.replace("end\n", "/* outer /* nested */ end\n"),
])
def test_unsupported_or_unconsumed_target_text_stays_fail_closed(change):
    with pytest.raises(ValueError):
        prepare_surface(change(model()))


def test_extra_declaration_is_consumed_but_does_not_become_semantic_admission():
    text = model().replace("end\n", 'restriction Extra:\n "F"\nend\n')
    report = prepare_surface(text)
    assert report["declarations"][-1] == {"kind": "restriction", "name": "Extra"}
    assert report["discharged_blockers"] == []
    from unit.test_canonical_kernel_bridge import fixture
    from sylph_tr.verification.canonical_source_obligations import check_source_obligations, BridgeRejected
    env, plan, projection = fixture()
    compiled = projection["compiled_protocol"]
    compiled["model_spthy"] = compiled["model_spthy"].replace(
        "\nend", '\nrestriction Extra:\n "F"\nend')
    compiled["model_sha256"] = hashlib.sha256(compiled["model_spthy"].encode()).hexdigest()
    compiled["external_model_candidate"] = True
    compiled["codegen_units"] = actual_units(compiled, env["protocol_id"])[0]
    prepare_surface(compiled["model_spthy"], compiled["codegen_units"])
    with pytest.raises(BridgeRejected, match="restriction"):
        check_source_obligations(projection, env, plan)


def test_compiler_model_and_explicit_alpha_mapping_are_preserved():
    from unit.test_canonical_kernel_bridge import fixture
    from unit.test_canonical_surface_normalization import alpha_candidate
    from sylph_tr.verification.canonical_source_obligations import check_source_obligations
    env, plan, projection = fixture()
    for candidate in [projection, alpha_candidate(env, plan, projection)]:
        frozen = deepcopy(candidate)
        compiled = candidate["compiled_protocol"]
        units, _ = actual_units(compiled, env["protocol_id"])
        report = prepare_surface(compiled["model_spthy"], units,
                                 surface_mapping=compiled.get("surface_mapping"))
        assert len(report["declarations"]) == len(units)
        check_source_obligations(candidate, env, plan)
        assert candidate == frozen


@pytest.mark.parametrize("text", [None, 17, "x" * 2_000_001], ids=["none", "integer", "oversize"])
def test_model_size_and_type_limits_preserved(text):
    with pytest.raises(ValueError, match="bounded model"):
        prepare_surface(text)
