from unit.test_authentication_evidence import abstract_evidence
from sylph_tr.generation.authentication_evidence import compile_evidence
from sylph_tr.generation.tamarin_ast import render_formula
import pytest


def test_inequality_uses_negated_equality_ast_not_unsupported_tamarin_token():
    value = abstract_evidence()
    branch = value["alternatives"][0]
    args = value["trigger"]["arguments"]
    branch["constraints"] = [{"left": args[0], "operator": "!=", "right": args[1]}]
    branch["order"].append({"left": "run", "operator": "!=", "right": "commit"})
    formula = compile_evidence(value)
    text = render_formula(formula)
    assert "!=" not in text
    assert "not" in text
    from unit.test_property_formula_hygiene import holds
    assert holds(formula, [("Running", ("s", "d"), 0), ("Middle", ("s", "d"), 1), ("Commit", ("s", "d"), 2)])
    assert not holds(formula, [("Running", ("s", "s"), 0), ("Middle", ("s", "s"), 1), ("Commit", ("s", "s"), 2)])


def test_dsl_renamer_requires_explicit_fresh_mapping():
    from sylph_tr.generation.protocol_dsl import _rename_term_variables
    with pytest.raises(TypeError):
        _rename_term_variables({"kind": "variable", "name": "Nb", "type": "nonce"}, preserve=frozenset())
