"""Legacy long records must be covered by bounded, source-spanned views."""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path

from fastembed.common.preprocessor_utils import load_tokenizer

from sylph_tr.rag.legacy_encoding_view import (
    project_legacy_encoding_views,
    validate_legacy_view_projection,
    write_legacy_view_projection,
)
from sylph_tr.rag.neural_vector import _chunk_text, _verify_cached_model_file


ROOT = Path(__file__).resolve().parents[2]


def tokenizer():
    model = _verify_cached_model_file(ROOT / "knowledge_base/vector_store/model_cache", required=True)
    assert model is not None
    result, _special = load_tokenizer(model.parent)
    result.no_truncation()
    result.no_padding()
    return result


def assert_complete(text: str, views: list[dict], model_tokenizer) -> None:
    assert views
    assert "".join(view["text"] for view in views) == text
    assert views[0]["source_start"] == 0
    assert views[-1]["source_end"] == len(text)
    assert len({view["view_id"] for view in views}) == len(views)
    for index, view in enumerate(views):
        assert view["source_start"] < view["source_end"]
        if index:
            assert views[index - 1]["source_end"] == view["source_start"]
        assert view["source_text_sha256"] == hashlib.sha256(text.encode("utf-8")).hexdigest()
        assert view["text_sha256"] == hashlib.sha256(view["text"].encode("utf-8")).hexdigest()
        assert view["token_count"] == len(model_tokenizer.encode(view["text"]).ids) <= 128


def test_real_chunk_has_complete_coverage_without_static_token_truncation():
    row = json.loads((ROOT / "knowledge_base/active/chunks.jsonl").open(
        encoding="utf-8").readline())
    text = _chunk_text(row)
    model_tokenizer = tokenizer()
    assert len(model_tokenizer.encode(text).ids) > 128
    views = project_legacy_encoding_views(
        parent_doc_id=f"chunk:{row['chunk_id']}", text=text,
        tokenizer=model_tokenizer, max_input_tokens=128, target_payload_tokens=112,
    )
    assert len(views) > 1
    assert_complete(text, views, model_tokenizer)
    assert any("PATCH" in view["text"] for view in views)


def test_long_unbroken_and_negative_condition_survive_fallback_split():
    text = "scenario\n" + "tokenvalue" * 900 + "\nMUST NOT accept a replayed value.\n"
    model_tokenizer = tokenizer()
    views = project_legacy_encoding_views(
        parent_doc_id="model:synthetic-long", text=text,
        tokenizer=model_tokenizer, max_input_tokens=128, target_payload_tokens=112,
    )
    assert len(views) > 2
    assert_complete(text, views, model_tokenizer)
    assert any("MUST NOT accept a replayed value." in view["text"] for view in views)


def test_projection_writes_audited_records_without_promoting_legacy_trust():
    source = json.loads((ROOT / "knowledge_base/active/chunks.jsonl").open(
        encoding="utf-8").readline())
    text = _chunk_text(source)
    document = {
        "doc_id": f"chunk:{source['chunk_id']}",
        "document_type": "chunk",
        "source_path": source["source_path"],
        "source_sha256": source["source_sha256"],
        "text_for_embedding": text,
        "trusted": True,
    }
    audit = {
        "doc_id": document["doc_id"], "document_type": "chunk",
        "embedding_text_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        "token_count": len(tokenizer().encode(text).ids),
    }
    output = io.StringIO()
    summary = write_legacy_view_projection(
        documents=[document], audits=[audit], tokenizer=tokenizer(),
        output=output, max_input_tokens=128, target_payload_tokens=112,
    )
    views = [json.loads(line) for line in output.getvalue().splitlines()]
    assert summary["documents"] == 1
    assert summary["views"] == len(views) > 1
    assert summary["over_limit_documents"] == 1
    assert "trusted" not in output.getvalue()
    assert "".join(view["text"] for view in views) == text
    assert all(view["namespace"] == "legacy-isolated" for view in views)
    validation = validate_legacy_view_projection(
        documents=[document], views=views, tokenizer=tokenizer(),
        max_input_tokens=128,
    )
    assert validation["documents"] == 1
    assert validation["views"] == len(views)


def test_projection_validator_rejects_modified_span():
    text = "MUST NOT replay the nonce. " * 20
    document = {"doc_id": "chunk:one", "document_type": "chunk",
                "source_path": "x", "source_sha256": "0" * 64,
                "text_for_embedding": text}
    model_tokenizer = tokenizer()
    audit = {"doc_id": "chunk:one", "document_type": "chunk",
             "embedding_text_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
             "token_count": len(model_tokenizer.encode(text).ids)}
    output = io.StringIO()
    write_legacy_view_projection(
        documents=[document], audits=[audit], tokenizer=model_tokenizer,
        output=output, max_input_tokens=128, target_payload_tokens=112,
    )
    views = [json.loads(line) for line in output.getvalue().splitlines()]
    views[0]["text"] = views[0]["text"].replace("NOT", "MAY", 1)
    try:
        validate_legacy_view_projection(
            documents=[document], views=views, tokenizer=model_tokenizer,
            max_input_tokens=128,
        )
    except ValueError as error:
        assert "content" in str(error)
    else:
        raise AssertionError("modified source span was accepted")


def test_projection_rejects_stale_per_record_audit():
    document = {"doc_id": "chunk:one", "document_type": "chunk",
                "source_path": "x", "source_sha256": "0" * 64,
                "text_for_embedding": "MUST NOT replay"}
    audit = {"doc_id": "chunk:one", "document_type": "chunk",
             "embedding_text_sha256": "0" * 64, "token_count": 5}
    try:
        write_legacy_view_projection(
            documents=[document], audits=[audit], tokenizer=tokenizer(),
            output=io.StringIO(), max_input_tokens=128, target_payload_tokens=112,
        )
    except ValueError as error:
        assert "audit" in str(error)
    else:
        raise AssertionError("stale audit was accepted")
