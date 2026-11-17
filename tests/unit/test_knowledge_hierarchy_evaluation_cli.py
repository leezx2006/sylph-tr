"""Existing evaluation CLI with pinned pending classification and test vectors.

Synthetic query labels and document vectors test admission/report boundaries,
not relevance, real document embedding or independent classification review.
"""
import json
import pytest

from unit._knowledge_hierarchy_fixture import write
from unit.test_knowledge_hierarchy_index import development
from unit.test_knowledge_hierarchy_index_cli import cli_case, run


@pytest.fixture
def evaluation_case(cli_case):
    _, _, _, checked, folder = cli_case
    options = list(checked)
    position = options.index("--namespace")
    del options[position:position + 2]
    query_path = folder / "queries.json"
    queries = []
    for identity, module, expected in (
            ("q-key", "initial_trust", "knowledge-jws-key-trust"),
            ("q-state", "state_and_threat", "knowledge-tamarin-state-resources")):
        queries.append({"query_id": identity, "module": module,
            "text": "signature key trust state consume replay", "source_passage_id": "test-public-passage",
            "expected_evidence_document_ids": [expected], "answer_in_corpus": None,
            "label_status": "machine_proposed_pending_independent_review", "split": "development"})
    write(query_path, {"schema_version": "sylph-tr.rag-development-queries/1.0", "queries": queries})
    return options + ["--queries", str(query_path), "--phase", "initial",
        "--spec", str(folder / "spec.json")], folder


def test_existing_cli_pins_classification_route_and_whole_card_budgets(evaluation_case):
    options, folder = evaluation_case
    result = run("evaluate_development_cards.py", ["create-spec", *options])
    assert result.returncode == 0, result.stderr
    value = json.loads((folder / "spec.json").read_text(encoding="utf-8"))
    assert value["schema_version"] == "sylph-tr.rag-development-comparison-spec/1.1"
    assert value["formal_admission"] is False
    assert value["hierarchy_preview"]["query_module_ids"] == {
        "q-key": ["initial_trust"], "q-state": ["state_and_threat"]}
    assert value["hierarchy_preview"]["phase"] == "initial"
    assert value["hierarchy_preview"]["delivery_byte_budget"] == 16000
    assert value["hierarchy_preview"]["max_preview_cards"] == 8


@pytest.mark.parametrize("missing", ["--expected-index-manifest-sha256",
    "--expected-encoder-fingerprint-sha256", "--expected-knowledge-hierarchy-sha256",
    "--expected-hierarchy-routing-sha256", "--phase"])
def test_existing_cli_rejects_unpinned_hierarchy_without_using_model(evaluation_case, missing):
    options, folder = evaluation_case
    position = options.index(missing)
    del options[position:position + 2]
    options[options.index("--model-cache") + 1] = str(folder / "missing-model")
    result = run("evaluate_development_cards.py", ["create-spec", *options])
    assert result.returncode == 2
    assert "development comparison rejected: hierarchy" in result.stderr
    assert not (folder / "spec.json").exists()


def test_actual_cli_run_keeps_pending_cards_out_of_model_delivery(evaluation_case):
    options, folder = evaluation_case
    created = run("evaluate_development_cards.py", ["create-spec", *options])
    assert created.returncode == 0, created.stderr
    result = run("evaluate_development_cards.py", ["run", *options, "--report", str(folder / "report.json")])
    assert result.returncode == 0, result.stderr
    value = json.loads((folder / "report.json").read_text(encoding="utf-8"))
    assert value["schema_version"] == "sylph-tr.rag-development-hierarchy-comparison/1.0"
    assert value["formal_admission"] is False and value["actual_model_delivery_executed"] is False
    assert value["hierarchical"]["queries"][0]["allowed_document_ids"] == ["knowledge-jws-key-trust"]
    assert value["hierarchical"]["queries"][1]["allowed_document_ids"] == ["knowledge-tamarin-state-resources"]
    assert all(check["applicability"]["state"] == "unknown" for check in value["compatibility"].values())


def test_actual_cli_rejects_changed_phase_before_any_report(evaluation_case):
    options, folder = evaluation_case
    created = run("evaluate_development_cards.py", ["create-spec", *options])
    assert created.returncode == 0, created.stderr
    options[options.index("--phase") + 1] = "repair"
    result = run("evaluate_development_cards.py", ["run", *options, "--report", str(folder / "report.json")])
    assert result.returncode == 2
    assert "differ from the pre-run spec" in result.stderr
    assert not (folder / "report.json").exists()
