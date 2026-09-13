"""Binding regression tests; the trace evaluator is independent of compilation.

The evaluator is finite and only a test oracle for these small formulas. It is
not a replacement for Tamarin, nor a proof of the full compiler refinement.
"""

from __future__ import annotations

from copy import deepcopy
from itertools import product

import pytest

from sylph_tr.generation.property_ast import (
    compile_event_relation_formula,
    compile_property,
    compile_property_ast,
)


def agreement(*, trigger=("a", "a2", "n"), witness=None, injective=True):
    witness = trigger if witness is None else witness
    return {
        "kind": "agreement", "lemma_name": "Authentication", "goal": "authenticate",
        "trigger": {"action": "Commit", "arguments": list(trigger)},
        "witness": {"action": "Running", "arguments": list(witness)},
        "agreement_variables": list(dict.fromkeys(x for x in trigger if x in witness)),
        "injective": injective, "unique_by": ["n"] if injective else [],
    }


def public_compile(prop):
    ir = {
        "action_facts": [
            {"name": "Commit", "arity": len(prop["trigger"]["arguments"])},
            {"name": "Running", "arity": len(prop["witness"]["arguments"])},
        ],
        "goal_lemma_map": [{"goal": "authenticate", "lemma": "Authentication"}],
    }
    return compile_property_ast(
        {"schema_version": "1.0", "properties": [prop]}, ir,
        expected_lemmas=["Authentication"],
    )


def bindings(formula):
    if isinstance(formula, dict):
        if formula.get("kind") == "quantifier":
            yield formula["variables"]
        for value in formula.values():
            yield from bindings(value)
    elif isinstance(formula, list):
        for value in formula:
            yield from bindings(value)


def holds(formula, trace):
    messages = sorted({value for _, args, _ in trace for value in args})
    times = sorted({time for _, _, time in trace})

    def term(value, env):
        return env[("time", value[1:])] if value.startswith("#") else env[("message", value)]

    def evaluate(node, env):
        kind = node["kind"]
        if kind == "quantifier":
            rows = node["variables"]
            domains = [times if row["sort"] == "time" else messages for row in rows]
            results = (
                evaluate(node["body"], {**env, **{
                    (row["sort"], row["name"]): value for row, value in zip(rows, values)
                }})
                for values in product(*domains)
            )
            return all(results) if node["quantifier"] == "all" else any(results)
        if kind == "action":
            fact = node["fact"]
            return (fact["name"], tuple(term(x, env) for x in fact["arguments"]),
                    term(node["timepoint"], env)) in trace
        if kind == "order":
            return term(node["left"], env) < term(node["right"], env)
        if kind == "equality":
            return term(node["left"], env) == term(node["right"], env)
        if kind == "not":
            return not evaluate(node["operand"], env)
        if kind == "and":
            return all(evaluate(x, env) for x in node["operands"])
        if kind == "or":
            return any(evaluate(x, env) for x in node["operands"])
        if kind == "implies":
            return not evaluate(node["left"], env) or evaluate(node["right"], env)
        raise AssertionError(f"unexpected test formula kind: {kind}")

    return evaluate(formula, {})


def alpha_shape(formula):
    """Resolve variable occurrences lexically, independently of spelling."""
    def variable(text, scope):
        sort, name = ("time", text[1:]) if text.startswith("#") else ("message", text)
        return scope.get((sort, name), ("free", sort, name))

    def visit(node, scope, depth=0):
        kind = node["kind"]
        if kind == "quantifier":
            extended = dict(scope)
            for index, row in enumerate(node["variables"]):
                extended[(row["sort"], row["name"])] = (depth, index, row["sort"])
            return (kind, node["quantifier"], tuple(row["sort"] for row in node["variables"]),
                    visit(node["body"], extended, depth + 1))
        if kind == "action":
            return (kind, node["fact"]["name"],
                    tuple(variable(x, scope) for x in node["fact"]["arguments"]),
                    variable(node["timepoint"], scope))
        if kind in {"equality", "order"}:
            return (kind, node["operator"], variable(node["left"], scope), variable(node["right"], scope))
        if kind == "not":
            return (kind, visit(node["operand"], scope, depth))
        if kind in {"and", "or"}:
            return (kind, tuple(visit(x, scope, depth) for x in node["operands"]))
        if kind == "implies":
            return (kind, visit(node["left"], scope, depth), visit(node["right"], scope, depth))
        raise AssertionError(kind)

    return visit(formula, {})


TWO_COMMITS = {
    ("Running", ("alice", "bob", "nonce"), 0),
    ("Commit", ("alice", "bob", "nonce"), 1),
    ("Commit", ("alice", "bob", "nonce"), 2),
}


def test_existing_numeric_suffix_cannot_hide_two_commits():
    report = public_compile(agreement())
    assert report["passed"], report["violations"]
    assert not holds(report["lemma_units"][0]["formula"], TWO_COMMITS)


def test_one_commit_remains_valid_and_noninjective_allows_repetition():
    assert holds(compile_property(agreement())["formula"], TWO_COMMITS - {("Commit", ("alice", "bob", "nonce"), 2)})
    assert holds(compile_property(agreement(injective=False))["formula"], TWO_COMMITS)


def test_unique_by_is_not_silently_widened_to_all_agreement_fields():
    # Two distinct actor pairs still reuse the frozen nonce uniqueness key.
    trace = {
        ("Running", ("alice", "bob", "nonce"), 0),
        ("Commit", ("alice", "bob", "nonce"), 1),
        ("Running", ("bob", "alice", "nonce"), 2),
        ("Commit", ("bob", "alice", "nonce"), 3),
    }
    assert not holds(compile_property(agreement())["formula"], trace)


def test_independent_uniqueness_keys_allow_multiple_sessions():
    trace = {
        ("Running", ("alice", "bob", "nonce1"), 0),
        ("Commit", ("alice", "bob", "nonce1"), 1),
        ("Running", ("alice", "bob", "nonce2"), 2),
        ("Commit", ("alice", "bob", "nonce2"), 3),
    }
    assert holds(compile_property(agreement())["formula"], trace)


def test_running_must_still_precede_commit_after_renaming():
    trace = {("Commit", ("alice", "bob", "nonce"), 0),
             ("Running", ("alice", "bob", "nonce"), 1)}
    assert not holds(compile_property(agreement())["formula"], trace)


@pytest.mark.parametrize("names", [("a", "a2", "a22", "n"), ("i", "j", "i2", "n")])
def test_all_generated_binders_are_globally_fresh(names):
    formula = compile_property(agreement(trigger=names))["formula"]
    all_names = [row["name"] for group in bindings(formula) for row in group]
    assert len(all_names) == len(set(all_names))


def test_repeated_event_field_keeps_one_duplicate_variable_binding():
    formula = compile_property(agreement(trigger=("a", "a", "n")))["formula"]
    for group in bindings(formula):
        keys = [(row["sort"], row["name"]) for row in group]
        assert len(keys) == len(set(keys))
    assert public_compile(agreement(trigger=("a", "a", "n")))["passed"]


def test_duplicate_scope_does_not_shadow_witness_only_variable():
    formula = compile_property(agreement(trigger=("a", "b", "n"), witness=("a", "a2", "n")))["formula"]
    scopes = list(bindings(formula))
    outer_and_witness = {row["name"] for group in scopes[:2] for row in group}
    duplicate_names = {row["name"] for row in scopes[2]}
    assert not outer_and_witness.intersection(duplicate_names)


def test_message_j_does_not_remove_nested_witness_time_binding():
    formula = compile_property(agreement(trigger=("j", "a2", "n")))["formula"]
    assert not holds(formula, TWO_COMMITS)


@pytest.mark.parametrize("names", [("a", "a2", "n"), ("a2", "a22", "n"), ("i", "j", "n")])
def test_semantic_variable_alpha_renaming_preserves_binding_structure(names):
    reference = compile_property(agreement(trigger=("actor", "peer", "n")))["formula"]
    renamed = compile_property(agreement(trigger=names))["formula"]
    assert alpha_shape(renamed) == alpha_shape(reference)


def test_compilation_deterministic_and_does_not_mutate_input():
    prop = agreement(trigger=("a", "a2", "a22", "n"))
    before = deepcopy(prop)
    assert public_compile(prop) == public_compile(prop)
    assert prop == before


def test_multiple_exceptions_keep_independent_nested_scopes_and_timing():
    prop = {
        "kind": "secrecy", "lemma_name": "SecretP",
        "secret_event": {"action": "Secret", "arguments": ["k", "i"]},
        "secret_variable": "k",
        "compromise_exceptions": [
            {"event": {"action": "RevealA", "arguments": ["i", "r1", "r1"]}, "timing": "before_secret"},
            {"event": {"action": "RevealB", "arguments": ["i", "r1", "r1"]}, "timing": "before_secret"},
        ],
    }
    formula = compile_property(prop)["formula"]
    leaked = {("Secret", ("nonce", "alice"), 1), ("K", ("nonce",), 2)}
    assert not holds(formula, leaked)
    assert holds(formula, leaked | {("RevealB", ("alice", "bob", "bob"), 0)})
    assert not holds(formula, leaked | {("RevealB", ("alice", "bob", "bob"), 3)})


@pytest.mark.parametrize("kind", ["reachability", "secrecy"])
def test_other_property_families_share_hygienic_time_allocation(kind):
    prop = {"kind": kind, "lemma_name": "P"}
    if kind == "reachability":
        prop.update(events=[{"action": "Seen", "arguments": ["i1", "i2"]}], ordered=True)
    else:
        prop.update(secret_event={"action": "Secret", "arguments": ["i", "k", "r1"]},
                    secret_variable="k", compromise_exceptions=[{
                        "event": {"action": "Reveal", "arguments": ["r1", "extra", "extra"]},
                        "timing": "before_secret",
                    }])
    formula = compile_property(prop)["formula"]
    all_names = [row["name"] for group in bindings(formula) for row in group]
    assert len(all_names) == len(set(all_names))


def test_shared_constructor_preserves_different_sort_witness_binder():
    formula = compile_event_relation_formula(
        trigger={"kind": "action", "fact": {"name": "Commit", "arguments": ["j"]}, "timepoint": "#i"},
        witness={"kind": "action", "fact": {"name": "Running", "arguments": ["j"]}, "timepoint": "#j"},
        trigger_variables=[{"name": "j", "sort": "message"}, {"name": "i", "sort": "time"}],
        witness_variables=[{"name": "j", "sort": "message"}, {"name": "j", "sort": "time"}],
    )
    assert holds(formula, {("Running", ("nonce",), 0), ("Commit", ("nonce",), 1)})


def test_shared_constructor_rejects_ambiguous_duplicate_binding():
    with pytest.raises(ValueError, match="duplicate.*bind|bind.*duplicate"):
        compile_event_relation_formula(
            trigger={"kind": "action", "fact": {"name": "Commit", "arguments": ["a", "a2", "n"]}, "timepoint": "#i"},
            witness={"kind": "action", "fact": {"name": "Running", "arguments": ["a", "a2", "n"]}, "timepoint": "#j"},
            trigger_variables=[*({"name": x, "sort": "message"} for x in ("a", "a2", "n")), {"name": "i", "sort": "time"}],
            witness_variables=[*({"name": x, "sort": "message"} for x in ("a", "a2", "n")), {"name": "j", "sort": "time"}],
            duplicate_trigger={"kind": "action", "fact": {"name": "Commit", "arguments": ["a2", "other", "n"]}, "timepoint": "#i2"},
            duplicate_variables=[{"name": "a2", "sort": "message"}, {"name": "other", "sort": "message"}],
        )
