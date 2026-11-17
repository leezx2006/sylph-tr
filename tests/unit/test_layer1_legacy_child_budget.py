"""Historical child extraction repairs must still consume the shared budget."""

from types import SimpleNamespace

import pytest

from sylph_tr.runtime.api.layer1_workflow import (
    _candidate_lineage, budget_count, reserve_repair,
)


@pytest.mark.parametrize("lineage_stage", ["source-lineage", "registry-lineage"])
def test_legacy_child_extraction_repairs_are_counted_across_lineage(lineage_stage):
    records = {("child", lineage_stage): {"parent_clarification_id": "root"}}
    attempts = {("root", 0): {"role": "first_pass"},
                ("child", 0): {"role": "first_pass"},
                ("child", 1): {"role": "automatic_repair"},
                ("child", 2): {"role": "automatic_repair"}}

    class Store:
        def load_clarification(self, identity, stage):
            return records.get((identity, stage))

        def save_clarification(self, identity, stage, record):
            key = (identity, stage)
            if key in records:
                raise FileExistsError(key)
            records[key] = record

        def load_extraction_attempt(self, identity, round_index):
            return attempts.get((identity, round_index))

    runtime = SimpleNamespace(_contract_store=Store())
    assert budget_count(runtime, "child") == 2
    with pytest.raises(ValueError, match="used both automatic repair attempts"):
        reserve_repair(runtime, "child", "third-automatic-repair")
    assert records[("root", "repair-budget-1")]["operation_id"] == "legacy-recorded-use"
    assert records[("root", "repair-budget-2")]["operation_id"] == "legacy-recorded-use"


def test_conflicting_parent_records_cannot_redirect_budget_or_call_lineage(tmp_path):
    records = {
        ("child", "draft"): {"extraction": {"parent_clarification_id": "other-root"}},
        ("child", "source-lineage"): {"parent_clarification_id": "root"},
        ("root", "repair-budget-1"): {"operation_id": "old-repair-1"},
        ("root", "repair-budget-2"): {"operation_id": "old-repair-2"},
    }

    class Store:
        root = tmp_path

        def load_clarification(self, identity, stage):
            return records.get((identity, stage))

        def load_extraction_attempt(self, identity, round_index):
            return None

    runtime = SimpleNamespace(_contract_store=Store())
    with pytest.raises(ValueError, match="conflicting ancestry"):
        budget_count(runtime, "child")
    with pytest.raises(ValueError, match="conflicting ancestry"):
        _candidate_lineage(runtime, "child")


def test_source_version_parent_alone_keeps_child_on_original_budget():
    records = {
        ("child", "source-version"): {"parent_clarification_id": "root"},
        ("root", "repair-budget-1"): {"operation_id": "old-repair-1"},
        ("root", "repair-budget-2"): {"operation_id": "old-repair-2"},
    }

    class Store:
        def load_clarification(self, identity, stage):
            return records.get((identity, stage))

        def load_extraction_attempt(self, identity, round_index):
            return None

    runtime = SimpleNamespace(_contract_store=Store())
    assert budget_count(runtime, "child") == 2
