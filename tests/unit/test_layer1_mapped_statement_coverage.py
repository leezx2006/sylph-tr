"""A source statement cannot claim fact coverage without a linked fact."""
from copy import deepcopy
import json
from pathlib import Path

from sylph_tr.requirements.layer1_checks import check_structure
from sylph_tr.requirements.layer1_source_repair import inspect_candidate


ROOT = Path(__file__).resolve().parents[2]
V6 = ROOT / "tests/fixtures/rfc_v26_totp_source_attribution_candidate_v1/proposal.json"


def test_mapped_statement_without_fact_or_logic_group_is_structural_conflict():
    structure = deepcopy(json.loads(V6.read_text(encoding="utf8"))["structure"])
    target = structure["statements"][0]
    target["fact_ids"] = []
    target["logic_group_ids"] = []
    target["status"] = "mapped"
    result = check_structure(structure)
    assert any(d["code"] == "coverage.mapped_without_fact" and d["fact_ids"] == [target["id"]]
               and d["status"] == "conflict" and d["path"] == "/statements/0/fact_ids"
               for d in result["diagnostics"])
    assert result["consistent"] is False


def test_logic_group_only_mapping_remains_pending_not_falsely_conflicted():
    structure = deepcopy(json.loads(V6.read_text(encoding="utf8"))["structure"])
    target = structure["statements"][0]
    target["fact_ids"] = []
    target["logic_group_ids"] = [structure["logic_groups"][0]["id"]]
    target["status"] = "mapped"
    result = check_structure(structure)
    assert not any(d["code"] == "coverage.mapped_without_fact" and d["fact_ids"] == [target["id"]]
                   for d in result["diagnostics"])
    assert result["status"] == "needs_review"


def test_missing_statement_fact_and_object_scope_use_actual_paths():
    structure = deepcopy(json.loads(V6.read_text(encoding="utf8"))["structure"])
    statement = structure["statements"][0]
    statement["fact_ids"] = ["missing_fact"]
    obj = structure["objects"][0]
    obj["scope"] = {"status": "specified", "value": "missing_scope", "question": ""}
    diagnostics = check_structure(structure)["diagnostics"]
    assert any(row["code"] == "coverage.fact_missing"
               and row["path"] == "/statements/0/fact_ids" for row in diagnostics)
    assert any(row["code"] == "reference.missing"
               and row["path"] == "/objects/0/scope" for row in diagnostics)


def test_object_scope_diagnostic_keeps_object_type_and_source():
    request = json.loads((V6.parent / "request.json").read_text(encoding="utf8"))
    proposal = deepcopy(json.loads(V6.read_text(encoding="utf8")))
    obj = proposal["structure"]["objects"][0]
    obj["scope"] = {"status": "specified", "value": "missing_scope", "question": ""}
    inspection = inspect_candidate(proposal, source_text=request["natural_language"])
    diagnostic = next(row for row in inspection["diagnostics"]
                      if row["code"] == "reference.missing"
                      and row["path"] == "/structure/objects/0/scope")
    assert diagnostic["object_id"] == obj["id"]
    assert diagnostic["expected_kind"] == "scope"
    assert diagnostic["source_positions"]
