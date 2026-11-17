"""The production trainer must optimize only reviewed assistant targets."""

import json
import pytest

from unit.test_layer2_training import sample
from unit.test_semantic_lora_preflight import FakeTokenizer, config


def test_training_examples_mask_the_full_runtime_prompt():
    from sylph_tr.training.semantic_runner import prepare_semantic_examples

    row = sample("SemanticPlanClarify")
    receipt, examples = prepare_semantic_examples(
        [row], config(), FakeTokenizer(), allow_synthetic_smoke=True)

    assert receipt["sample_count"] == 1
    assert len(examples) == 1
    assert examples[0]["input_ids"] == [1] * receipt["samples"][0]["tokens"]
    assert examples[0]["labels"].count(1) == receipt["samples"][0]["assistant_tokens"]
    assert examples[0]["labels"].count(-100) > 0
    assert set(examples[0]) == {"input_ids", "attention_mask", "labels"}


def test_training_examples_reject_pending_real_labels():
    from sylph_tr.training.semantic_runner import prepare_semantic_examples

    row = sample("SemanticPlanClarify")
    row["audit"]["layer1_input_kind"] = "observed_layer1"
    row["audit"]["annotation_status"] = "pending_review"
    with pytest.raises(ValueError, match="reviewed_correct"):
        prepare_semantic_examples([row], config(), FakeTokenizer())


def test_training_collator_pads_without_making_padding_or_prompt_a_target():
    from sylph_tr.training.semantic_runner import collate_semantic_examples

    batch = collate_semantic_examples([
        {"input_ids": [10, 11, 12], "attention_mask": [1, 1, 1], "labels": [-100, 11, 12]},
        {"input_ids": [20, 21], "attention_mask": [1, 1], "labels": [-100, 21]},
    ], pad_token_id=0)

    assert batch["input_ids"].tolist() == [[10, 11, 12], [20, 21, 0]]
    assert batch["attention_mask"].tolist() == [[1, 1, 1], [1, 1, 0]]
    assert batch["labels"].tolist() == [[-100, 11, 12], [-100, 21, -100]]


def test_trainer_refuses_lora_targets_absent_from_loaded_model():
    from sylph_tr.training.semantic_runner import validate_target_modules

    modules = ["model.layers.0.self_attn.q_proj", "model.layers.0.self_attn.v_proj"]
    assert validate_target_modules(modules, ["q_proj", "v_proj"]) == {
        "q_proj": 1, "v_proj": 1}
    with pytest.raises(ValueError, match="k_proj"):
        validate_target_modules(modules, ["q_proj", "k_proj"])


def test_real_training_requires_paper_identity_and_located_evidence():
    from sylph_tr.training.semantic_runner import validate_paper_manifest

    row = sample("SemanticPlanClarify")
    with pytest.raises(ValueError, match="paper manifest"):
        validate_paper_manifest([row], None, synthetic_smoke_only=False)
    paper = {row["id"]: {"venue": "IEEE S&P", "year": 2025,
                         "title": "Illustrative protocol paper",
                         "publication_url": "https://example.org/paper",
                         "pdf_sha256": "a" * 64,
                         "label_basis": "independently_reviewed_annotation",
                         "evidence": [{"page": 3, "quote": "Alice sends a challenge."}]}}
    assert validate_paper_manifest([row], paper, synthetic_smoke_only=False)["paper_count"] == 1
    paper[row["id"]]["evidence"] = []
    with pytest.raises(ValueError, match="located evidence"):
        validate_paper_manifest([row], paper, synthetic_smoke_only=False)
    paper[row["id"]]["evidence"] = [{"page": 3, "quote": "Alice sends a challenge."}]
    paper[row["id"]]["venue"] = "Unreviewed Workshop"
    with pytest.raises(ValueError, match="venue"):
        validate_paper_manifest([row], paper, synthetic_smoke_only=False)
    paper[row["id"]]["venue"] = "IEEE S&P"
    paper[row["id"]]["label_basis"] = "published_tamarin_artifact"
    with pytest.raises(ValueError, match="artifact_url"):
        validate_paper_manifest([row], paper, synthetic_smoke_only=False)
    paper[row["id"]]["artifact_url"] = "https://example.org/model.spthy"
    assert validate_paper_manifest([row], paper, synthetic_smoke_only=False)["paper_count"] == 1


def test_evaluation_rejects_a_protocol_family_seen_during_training():
    from sylph_tr.training.semantic_runner import build_split_lock, reject_split_overlap

    trained = sample("SemanticPlanGenerate")
    lock = build_split_lock([trained])
    heldout = sample("SemanticPlanClarify")
    heldout["id"] = "heldout-case"
    heldout["split"] = "ood"
    with pytest.raises(ValueError, match="protocol_family"):
        reject_split_overlap([heldout], lock)
    heldout["protocol_family"] = "different-family"
    with pytest.raises(ValueError, match="source_sha256"):
        reject_split_overlap([heldout], lock)


def test_csf_paper_metadata_is_supported_without_weakening_evidence_gate():
    from sylph_tr.training.semantic_runner import validate_paper_manifest

    row = sample("SemanticPlanClarify")
    manifest = {row["id"]: {"venue": "IEEE CSF", "year": 2020,
        "title": "Illustrative CSF protocol paper",
        "publication_url": "https://example.org/csf-paper",
        "pdf_sha256": "b" * 64, "label_basis": "published_tamarin_artifact",
        "artifact_url": "https://example.org/csf-artifact",
        "evidence": [{"page": 6, "quote": "A checks the response."}]}}
    assert validate_paper_manifest([row], manifest, synthetic_smoke_only=False)["paper_count"] == 1
    manifest[row["id"]]["evidence"] = []
    with pytest.raises(ValueError, match="located evidence"):
        validate_paper_manifest([row], manifest, synthetic_smoke_only=False)


def test_generated_plan_is_scored_by_host_contract_without_claiming_fidelity():
    from sylph_tr.training.semantic_runner import score_generated_candidate

    row = sample("SemanticPlanClarify")
    good = score_generated_candidate(row, json.dumps(row["output"]))
    bad = score_generated_candidate(row, "not-json")
    assert good["json_valid"] and good["contract_valid"] and good["mechanical_valid"]
    assert good["independent_fidelity_passed"] is False
    assert bad["json_valid"] is False
    assert bad["mechanical_valid"] is False
