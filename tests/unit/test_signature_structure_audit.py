"""Prevent renamed topologies and self-labelled retrieval from evading holdout."""

from copy import deepcopy
import importlib
import importlib.util

import pytest

from sylph_tr.generation.semantic_action_rag import build_semantic_action_retrieval
from sylph_tr.hashing import canonical_sha256


def api(name):
    module = "sylph_tr.benchmark.signature_structure_audit"
    assert importlib.util.find_spec(module) is not None, "missing executable structure-isolation audit"
    fn = getattr(importlib.import_module(module), name, None)
    assert callable(fn), name
    return fn


def messages(pattern, roles=("Client", "Server")):
    return [{"id": f"Message{i}", "sender": roles[s], "receiver": roles[1-s], "fields": [f"Field{i}"]}
            for i, s in enumerate(pattern)]


def test_topology_ignores_role_field_and_message_names_but_not_sequence():
    fingerprint = api("ordered_message_topology")
    a = fingerprint(messages([0, 1, 0]))
    renamed = messages([1, 0, 1], ("AnotherParty", "DifferentParty"))
    for row in renamed:
        row["id"] += "Renamed"
        row["fields"] = ["OtherPayload", "MoreContext"]
    assert fingerprint(renamed) == a
    assert a["edges"] == [[0, 1], [1, 0], [0, 1]]
    assert a["topology_sha256"] != fingerprint(messages([0, 0, 1]))["topology_sha256"]
    assert a["topology_sha256"] != fingerprint(messages([0, 1]))["topology_sha256"]


@pytest.mark.parametrize("bad", [None, [], {}, [None], [{"sender": "A"}],
    [{"sender": "A", "receiver": "A"}], [{"sender": True, "receiver": "B"}],
    [{"sender": "A", "receiver": "B"}, {"sender": "B", "receiver": "C"}]])
def test_unknown_or_out_of_scope_topology_is_not_silently_accepted(bad):
    fn = api("ordered_message_topology")
    with pytest.raises(ValueError):
        fn(bad)


def test_atomic_payload_audit_is_bound_to_the_exact_actual_retrieval():
    q = "Authenticate using a fresh signature challenge."
    retrieval = build_semantic_action_retrieval(natural_language=q, atomic_only=True)
    before = deepcopy(retrieval)
    report = api("audit_atomic_structure_isolation")(messages=messages([0, 1]), retrieval=retrieval, natural_language=q)
    assert report["passed"] is True
    assert report["complete_topology_units"] == 0
    assert report["scope"] == "closed_atomic_retrieval_payload_only"
    assert report["retrieval_sha256"] == retrieval["retrieval_sha256"]
    assert report["report_sha256"] == canonical_sha256({k: v for k,v in report.items() if k != "report_sha256"})
    assert retrieval == before


@pytest.mark.parametrize("fault", ["full_unit", "extra_field", "operator_hint", "query", "scope", "hash", "missing_id", "duplicate"])
def test_even_rehashed_retrieval_cannot_smuggle_a_target_answer(fault):
    q = "Authenticate using a fresh signature challenge."
    r = build_semantic_action_retrieval(natural_language=q, atomic_only=True)
    if fault == "full_unit": r["retrieved_units"] = [{"messages": messages([0, 1])}]
    elif fault == "extra_field": r["hidden_hint"] = {"messages": messages([0, 1])}
    elif fault == "operator_hint": r["retrieved_atomic_operators"][0]["contract"]["example"] = messages([0, 1])
    elif fault == "query": q = "An entirely different request."
    elif fault == "scope": r["retrieval_scope"] = "cross_family_and_composite"
    elif fault == "missing_id": r["retrieved_atomic_operator_ids"].pop()
    elif fault == "duplicate": r["retrieved_atomic_operators"].append(deepcopy(r["retrieved_atomic_operators"][0]))
    r["retrieval_sha256"] = canonical_sha256({k: v for k,v in r.items() if k != "retrieval_sha256"})
    if fault == "hash": r["retrieval_sha256"] = "0" * 64
    fn = api("audit_atomic_structure_isolation")
    with pytest.raises(ValueError, match="retrieval"):
        fn(messages=messages([0, 1]), retrieval=r, natural_language=q)


@pytest.mark.parametrize("field", ["retrieved_target_family", "forbidden_oracle_material_present"])
def test_atomic_payload_audit_rejects_numeric_replacement_for_unknown_or_false(field):
    # Family isolation is unknown without a host benchmark policy. Neither
    # unknown nor False may be relabelled as numeric zero under the old digest.
    q = "Authenticate using a fresh signature challenge."
    r = build_semantic_action_retrieval(natural_language=q, atomic_only=True)
    assert r[field] is (None if field == "retrieved_target_family" else False)
    r[field] = 0
    with pytest.raises(ValueError, match="retrieval"):
        api("audit_atomic_structure_isolation")(
            messages=messages([0, 1]), retrieval=r, natural_language=q,
        )
