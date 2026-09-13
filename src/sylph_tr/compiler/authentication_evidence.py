"""Bounded, non-injective evidence alternatives. No protocol edits or trust grants."""
from copy import deepcopy
import re
from typing import Mapping

VERSION = "sylph-tr.authentication-evidence/1.0"
IDENTIFIER = re.compile(r"[A-Za-z][A-Za-z0-9_]*\Z")


def _identifier(value):
    if not isinstance(value, str) or not IDENTIFIER.fullmatch(value):
        raise ValueError("authentication evidence requires bounded identifiers")
    if len(value) > 120:
        raise ValueError("authentication identifier too long")
    return value


def _object(value, keys):
    if not isinstance(value, Mapping) or set(value) != set(keys):
        raise ValueError("authentication evidence fields missing or unknown")
    return value


def _list(value, minimum=0, maximum=32):
    if not isinstance(value, list) or not minimum <= len(value) <= maximum:
        raise ValueError("authentication evidence list has invalid bounds")
    return value


def _names(value):
    names = [_identifier(v) for v in _list(value)]
    if len(names) != len(set(names)):
        raise ValueError("duplicate authentication variable declaration")
    return set(names)


def _term(term, scope, *, declare=False, allow_fixed_agents=True):
    if not isinstance(term, Mapping):
        raise ValueError("authentication terms must be typed objects")
    if term.get("kind") == "agent":
        _object(term, {"kind", "role"})
        _identifier(term["role"])
        if not allow_fixed_agents:
            raise ValueError("fixed agents require an explicit identity binding in the requirement environment; use bound agent variables")
        return "agent"
    _object(term, {"kind", "name", "type"})
    if term["kind"] != "variable":
        raise ValueError("only explicit variables and fixed agents are supported in evidence")
    name, typ = _identifier(term["name"]), _identifier(term["type"])
    if name not in scope and not declare:
        raise ValueError("unbound authentication evidence variable")
    if name in scope and scope[name] != typ:
        raise ValueError("authentication variable has inconsistent types")
    scope[name] = typ
    return typ


def _event(event, scope, signatures, *, allow_fixed_agents=True):
    _object(event, {"id", "action", "arguments"})
    _identifier(event["id"])
    action = _identifier(event["action"])
    types = [_term(term, scope, declare=True, allow_fixed_agents=allow_fixed_agents) for term in _list(event["arguments"], maximum=32)]
    if signatures is not None:
        if action not in signatures:
            raise ValueError("authentication references undeclared action")
        signature = signatures[action]
        if isinstance(signature, int):
            if len(types) != signature:
                raise ValueError("authentication action arity mismatch")
        elif list(signature) != types:
            raise ValueError("authentication action signature/type mismatch")


def _order(rows, ids):
    parent = {key: key for key in ids}
    def find(key):
        while parent[key] != key:
            key = parent[key]
        return key
    for row in _list(rows):
        _object(row, {"left", "operator", "right"})
        if _identifier(row["left"]) not in ids or _identifier(row["right"]) not in ids or row["operator"] not in {"<", "=", "!="}:
            raise ValueError("unknown authentication order reference or operator")
        if row["operator"] == "=":
            parent[find(row["left"])] = find(row["right"])
    edges = {(find(row["left"]), find(row["right"])) for row in rows if row["operator"] == "<"}
    if any(find(row["left"]) == find(row["right"]) for row in rows if row["operator"] == "!="):
        raise ValueError("contradictory authentication time inequality")
    closure = set(edges)
    while True:
        new = {(a, d) for a, b in closure for c, d in closure if b == c} - closure
        if not new:
            break
        closure.update(new)
    if any(a == b for a, b in closure):
        raise ValueError("contradictory authentication time order")


def validate_evidence(value, signatures=None, *, allow_fixed_agents=True):
    _object(value, {"schema_version", "mode", "trigger", "bindings", "alternatives", "compromise_exceptions"})
    if value["schema_version"] != VERSION or value["mode"] != "noninjective":
        raise ValueError("unsupported authentication evidence version or injectivity; no implicit downgrade")
    if value["compromise_exceptions"] != []:
        raise ValueError("multi-event compromise policy not supported; use reviewed binary semantics")
    shared = {}
    _event(value["trigger"], shared, signatures, allow_fixed_agents=allow_fixed_agents)
    _object(value["bindings"], {"shared", "correlation"})
    if _names(value["bindings"]["shared"]) != set(shared):
        raise ValueError("shared declarations must exactly match trigger variables")
    correlation = _names(value["bindings"]["correlation"])
    if not correlation or not correlation <= set(shared):
        raise ValueError("explicit nonempty trigger correlation variables required")
    branch_ids = set()
    for branch in _list(value["alternatives"], 1, 8):
        _object(branch, {"id", "witnesses", "locals", "constraints", "order"})
        if _identifier(branch["id"]) in branch_ids:
            raise ValueError("duplicate authentication branch id")
        branch_ids.add(branch["id"])
        scope, ids = dict(shared), {value["trigger"]["id"]}
        for event in _list(branch["witnesses"], 1, 8):
            _event(event, scope, signatures, allow_fixed_agents=allow_fixed_agents)
            if event["id"] in ids:
                raise ValueError("duplicate event id inside authentication branch")
            ids.add(event["id"])
            variables = {term["name"] for term in event["arguments"] if term["kind"] == "variable"}
            if not correlation <= variables:
                raise ValueError("witness lacks required shared correlation variables")
        if _names(branch["locals"]) != set(scope) - set(shared):
            raise ValueError("branch locals missing, unbound, or shadowing trigger")
        for row in _list(branch["constraints"]):
            _object(row, {"left", "operator", "right"})
            if row["operator"] not in {"=", "!="} or _term(row["left"], scope, allow_fixed_agents=allow_fixed_agents) != _term(row["right"], scope, allow_fixed_agents=allow_fixed_agents):
                raise ValueError("unsupported or ill-typed authentication comparison")
            if row["operator"] == "!=" and row["left"] == row["right"]:
                raise ValueError("contradictory authentication comparison")
        _order(branch["order"], ids)
    return deepcopy(dict(value))


def evidence_events(value):
    return [value["trigger"], *(event for branch in value["alternatives"] for event in branch["witnesses"])]


def compile_evidence(value, signatures=None, *, action_names=None):
    value = validate_evidence(value, signatures)
    # Delayed import avoids a circular dependency with the public AST adapter.
    from sylph_tr.compiler.property_ast import _FreshVariableNames
    from sylph_tr.compiler.tamarin_ast import render_formula
    reserved = {term["name"] for event in evidence_events(value) for term in event["arguments"] if term["kind"] == "variable"}
    names = _FreshVariableNames(sorted(reserved))
    trigger_time = names.allocate("auth_commit_time")
    def term_text(term, renaming):
        return renaming.get(term["name"], term["name"]) if term["kind"] == "variable" else "'" + term["role"] + "'"
    def event_formula(event, time, renaming):
        action = event["action"] if action_names is None else action_names[event["action"]]
        return {"kind": "action", "fact": {"name": action, "arguments": [term_text(t, renaming) for t in event["arguments"]]}, "timepoint": "#" + time}
    def combine(kind, rows):
        return rows[0] if len(rows) == 1 else {"kind": kind, "operands": rows} if len(rows) <= 32 else combine(kind, [combine(kind, rows[:32]), combine(kind, rows[32:])])
    def comparison(left, operator, right):
        atom = {"kind": "order" if operator == "<" else "equality", "left": left,
                "operator": "=" if operator == "!=" else operator, "right": right}
        return {"kind": "not", "operand": atom} if operator == "!=" else atom
    branches = []
    for branch in value["alternatives"]:
        renamed = {name: names.allocate(name + "_local") for name in branch["locals"]}
        times = {value["trigger"]["id"]: trigger_time}
        times.update({event["id"]: names.allocate("auth_witness_time") for event in branch["witnesses"]})
        clauses = [event_formula(event, times[event["id"]], renamed) for event in branch["witnesses"]]
        clauses += [comparison(term_text(row["left"], renamed), row["operator"], term_text(row["right"], renamed)) for row in branch["constraints"]]
        clauses += [comparison("#" + times[row["left"]], row["operator"], "#" + times[row["right"]]) for row in branch["order"]]
        declarations = [{"name": name, "sort": "message"} for name in renamed.values()]
        declarations += [{"name": times[event["id"]], "sort": "time"} for event in branch["witnesses"]]
        branches.append({"kind": "quantifier", "quantifier": "exists", "variables": declarations, "body": combine("and", clauses)})
    formula = {"kind": "quantifier", "quantifier": "all",
        "variables": [{"name": name, "sort": "message"} for name in value["bindings"]["shared"]] + [{"name": trigger_time, "sort": "time"}],
        "body": {"kind": "implies", "left": event_formula(value["trigger"], trigger_time, {}), "right": combine("or", branches)}}
    render_formula(formula)
    return formula
