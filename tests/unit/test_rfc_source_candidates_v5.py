"""The reviewed RFC passages must remain conditional in the new L1 candidates."""
import hashlib
import importlib.util
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
HISTORY = ROOT / "artifacts/layer1-handoff-20260922/real-source-review-v2"


def candidates():
    path = ROOT / "tools/evaluation/prepare_rfc_source_candidates_v5.py"
    spec = importlib.util.spec_from_file_location("rfc_candidates_v5", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.prepare_revision(ROOT)


def facts(case):
    return {fact["id"]: fact for buckets in case["proposal"]["structure"]["modules"].values()
            for rows in buckets.values() for fact in rows}


def test_dpop_checklist_is_source_bound_and_conditional():
    before = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in HISTORY.iterdir() if p.is_file()}
    case = candidates()["rfc9449_fragment"]
    assert before == {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in HISTORY.iterdir() if p.is_file()}
    gates = case["audit"]["source_checks"]
    assert [g["number"] for g in gates] == [str(i) for i in range(1, 12)] + ["12a", "12b"]
    assert len({g["fact_id"] for g in gates}) == 13
    assert {g["number"] for g in gates if g["condition"] != "always"} == {"10", "12a", "12b"}
    rows = facts(case)
    source = case["request"]["natural_language"]
    for gate in gates:
        fact = rows[gate["fact_id"]]
        assert fact["kind"] == "local_check"
        assert fact["fields"]["actor"]["value"] == "Server"
        assert gate["condition"] in fact["fields"]["predicate"]["value"]
        for span in fact["source"]["spans"]:
            assert source[span["start"]:span["end"]] == span["quote"]
    assert rows["jwt_signature_check"]["fields"]["predicate"]["value"].startswith("always:")
    assert rows["dpop_check_1"]["fields"]["inputs"]["value"] == ["HTTPRequest"]
    assert rows["dpop_check_2"]["fields"]["inputs"]["value"] == ["HTTPRequest"]
    assert "bound" in rows["dpop_check_12b"]["fields"]["predicate"]["value"]
    assert all(g["machine_enforced"] is False for g in gates)
    assert case["audit"]["runtime_admission_granted"] is False
    assert case["draft"]["accepted"] is False


def test_totp_formula_and_per_prover_scope_are_in_structured_fields():
    case = candidates()["rfc6238_fragment"]
    rows = facts(case)
    formula = rows["time_step_computation"]["fields"]
    assert formula["inputs"]["value"] == ["UnixTime", "T0", "X"]
    assert formula["outputs"]["value"] == ["T"]
    assert "floor" in formula["composition"]["value"]
    assert "UnixTime" in formula["composition"]["value"]
    assert "each prover" in rows["per_prover_key_unique"]["fields"]["behavior"]["value"]
    assert "session" not in rows["per_prover_key_unique"]["fields"]["behavior"]["value"].lower()
    assert "same time-step value X" in rows["same_time_step"]["fields"]["behavior"]["value"]
    assert "same OTP" in rows["reject_second_acceptance"]["fields"]["predicate"]["value"]
    statements = {s["id"]: s for s in case["proposal"]["structure"]["statements"]}
    assert statements["r5_per_prover_uniqueness"]["status"] == "unsupported"
    assert "per_prover_key_unique" in statements["r5_per_prover_uniqueness"]["fact_ids"]
    assert statements["integer_time_step_count"]["status"] == "unsupported"
    assert "time_step_computation" in statements["integer_time_step_count"]["fact_ids"]
    assert case["audit"]["normal_generation_eligible"] is False
    assert case["draft"]["semantic_fidelity_passed"] is False


def test_v5_retains_original_replay_and_source_boundaries():
    cases = candidates()
    dpop = cases["rfc9449_fragment"]
    rows = facts(dpop)
    assert rows["server_jti_tracking"]["fields"]["behavior"]["value"].startswith("May ")
    assert "jti" in rows["nonce_replay_condition"]["fields"]["when"]["value"]
    assert "duplicates" in rows["nonce_replay_condition"]["fields"]["when"]["value"]
    assert "lifetime" in rows["nonce_replay_condition"]["fields"]["when"]["value"]
    assert dpop["audit"]["task_sufficiency"]["status"] == "incomplete"
    assert cases["rfc6238_fragment"]["audit"]["task_sufficiency"]["status"] == "incomplete"
    for case in cases.values():
        assert case["request"]["task_mode"] == "model_existing"
        assert case["audit"]["model_calls"] == case["audit"]["prover_calls"] == 0
        source = case["request"]["natural_language"]
        parent = (ROOT / "artifacts/layer1-handoff-20260922/real-source-pilot" /
                  ("rfc6238.txt" if case["audit"]["case_id"] == "rfc6238_fragment" else "rfc9449.txt")).read_text(encoding="utf8")
        assert "\n\n".join(span["text"] for span in case["audit"]["parent_spans"]) == source
        for span in case["audit"]["parent_spans"]:
            assert parent[span["start"]:span["end"]] == span["text"]


def test_unknown_causes_and_sufficiency_cover_new_capability_gaps():
    cases = candidates()
    totp = cases["rfc6238_fragment"]
    dpop = cases["rfc9449_fragment"]
    totp_rows = facts(totp)
    dpop_rows = facts(dpop)
    assert totp_rows["time_step_computation"]["fields"]["actor"]["cause"] == "representation_unsupported"
    assert totp_rows["time_step_computation"]["fields"]["scope"]["cause"] == "representation_unsupported"
    assert dpop_rows["dpop_check_1"]["fields"]["on_failure"]["cause"] == "source_unspecified"
    assert dpop_rows["dpop_check_1"]["fields"]["scope"]["cause"] == "representation_unsupported"
    assert "statement/same_x_requirement" in totp["audit"]["task_sufficiency"]["blocking_targets"]
    assert "statement/resource_all_checks_required" in dpop["audit"]["task_sufficiency"]["blocking_targets"]
    assert "fact/dpop_check_1" in dpop["audit"]["task_sufficiency"]["blocking_targets"]
