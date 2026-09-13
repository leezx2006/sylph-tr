"""Versioned lexical behavior on public synthetic data, never a catalog load."""
from copy import deepcopy
import importlib

import pytest

from sylph_tr.rag import ranking
from sylph_tr.hashing import canonical_sha256


def analyzer():
    assert hasattr(ranking, "analyze"), "current ranker needs a shared structured analyzer"
    return ranking.analyze


def test_crypto_short_terms_survive_but_role_letters_are_not_keywords():
    assert ranking.tokens("DH pk sk A B") == ["dh", "pk", "sk"]


def test_exact_single_letter_identifiers_have_a_separate_case_sensitive_channel():
    result = analyzer()("DH pk sk A B a")
    assert result["identifiers"] == ["A", "B", "a"]
    assert not set(result["identifiers"]) & set(result["terms"])


def test_single_letter_parts_of_compound_names_keep_case_outside_keyword_channel():
    upper = analyzer()("pk_A")
    lower = analyzer()("pk_a")
    assert upper["identifiers"] == ["A"]
    assert lower["identifiers"] == ["a"]
    assert "a" not in lower["terms"]
    ranked = ranking.rank_documents(query="pk_A", documents=[{"id": "a", "text": "pk_a"},
        {"id": "z", "text": "pk_A"}], id_key="id")
    assert ranked["ordered_ids"][0] == "z"


def test_chinese_terms_and_low_confidence_bigrams_are_separate():
    result = analyzer()("验证签名并绑定身份")
    assert {"验证", "签名", "绑定", "身份"} <= set(result["terms"])
    assert "名并" in result["cjk_bigrams"]
    assert "名并" not in result["terms"]
    assert "验证签名并绑定身份" not in result["terms"]


def test_unknown_chinese_text_still_has_partial_recall():
    result = analyzer()("甲乙丙丁")
    assert result["cjk_bigrams"] == ["甲乙", "乙丙", "丙丁"]


def test_underscore_hyphen_and_camel_case_keep_whole_identifier_and_parts():
    terms = ranking.tokens("verify_signature revealing-signing SessionKey")
    assert {"verify_signature", "verify", "signature", "revealing-signing", "revealing", "signing",
            "sessionkey", "session", "key"} <= set(terms)


@pytest.mark.parametrize("left,right", [("pk", "sk"), ("sign", "verify"), ("MAC", "hash"),
                                         ("普通签名", "可恢复消息签名"), ("密钥确认", "收到通知")])
def test_no_unsafe_crypto_synonym_collapse(left, right):
    assert set(ranking.tokens(left)) != set(ranking.tokens(right))


def test_search_projection_ignores_metadata_but_keeps_typed_contract_values():
    doc = {"text": "DH", "source_hash": "secretcanary", "schema_version": "versioncanary",
           "proof_report": {"text": "proofcanary"}, "unknown_container": {"text": "unknowncanary"},
           "contract": {"ports": {"key_ref": {"types": {"kind": ["signing_private"]}}},
                        "preconditions": ["owner holds sk"], "source_hash": "nestedcanary"}}
    before = deepcopy(doc)
    terms = ranking.tokens(doc)
    assert {"dh", "signing_private", "owner", "sk"} <= set(terms)
    assert not {"secretcanary", "versioncanary", "proofcanary", "unknowncanary", "nestedcanary"} & set(terms)
    assert doc == before


def test_metadata_changes_identity_but_not_lexical_ranking():
    docs = [{"id": "d1", "text": "DH", "source_hash": "aaa"}, {"id": "d2", "text": "nonce"}]
    before = ranking.rank_documents(query="DH", documents=docs, id_key="id")
    docs[0]["source_hash"] = "nonce " * 100
    after = ranking.rank_documents(query="DH", documents=docs, id_key="id")
    assert before["ordered_ids"] == after["ordered_ids"]
    assert [r["score"] for r in before["ranked_candidates"]] == [r["score"] for r in after["ranked_candidates"]]
    assert before["candidates_sha256"] != after["candidates_sha256"]


def test_current_public_type_and_constraint_fields_remain_searchable():
    contract = {"ports": {"signature_ref": {"types": {"signer": "SignerRole", "owner": "OwnerRole",
        "message_type": "PayloadType"}}}, "static_constraints": [{"predicate": "field_in",
        "values": ["registered", "certificate", "initial"]}]}
    assert {"signerrole", "ownerrole", "payloadtype", "certificate"} <= set(ranking.tokens({"contract": contract}))


def test_new_ranking_identity_carries_analyzer_and_search_projection_hashes():
    result = ranking.rank_documents(query="DH A", documents=[{"id": "d", "text": "DH A"}], id_key="id")
    assert result["schema_version"] == "sylph-tr.public-subset-ranking/2.0"
    assert result["analyzer"]["version"] == "sylph-tr.crypto-lexical-analyzer/1.0"
    assert len(result["analyzer"]["config_sha256"]) == 64
    assert len(result["analyzed_query_sha256"]) == 64
    assert len(result["ranked_candidates"][0]["analyzed_content_sha256"]) == 64
    weights = result["parameters"]["weights"]
    assert 0 < weights["cjk_bigrams"] < weights["overlap"]
    assert 0 < weights["identifiers"] < weights["overlap"]


def test_old_overlap_keeps_old_tokenizer_and_schema():
    result = ranking.rank_documents(query="DH pk sk A B", documents=[{"id": "d", "text": "DH pk sk A B"}],
                                    id_key="id", mode="overlap")
    assert result["schema_version"] == "sylph-tr.public-subset-ranking/1.0"
    assert result["ranked_candidates"][0]["score"] == 0
    assert "analyzer" not in result


def test_analyzer_is_deterministic_and_input_map_order_independent():
    first = analyzer()({"text": "DH 签名", "title": "sk A"})
    assert first == analyzer()({"title": "sk A", "text": "DH 签名"})


@pytest.mark.parametrize("damage", ["missing", "version", "hash", "collection_mode"])
def test_live_context_cannot_drop_or_relabel_analyzer_identity(damage):
    api = importlib.import_module("sylph_tr.generation.retrieval_search")
    context = api.prepare_retrieval_search_context(natural_language="DH pk sk", candidate_id="test",
        phase="initial", rag_enabled=True, atomic_only=True)
    assert context["ranking"]["schema_version"] == "sylph-tr.semantic-action-ranking/2.0"
    evidence = context["ranking"]["collections"]["atomic_operators"]
    if damage == "missing":
        evidence.pop("analyzer")
    elif damage == "collection_mode":
        evidence["mode"] = "overlap"
    else:
        evidence["analyzer"]["version" if damage == "version" else "config_sha256"] = "bad"
    context["ranking"]["ranking_sha256"] = canonical_sha256({k: v for k, v in context["ranking"].items() if k != "ranking_sha256"})
    context["context_sha256"] = canonical_sha256({k: v for k, v in context.items() if k != "context_sha256"})
    with pytest.raises(ValueError, match="analyzer|ranking"):
        api.validate_retrieval_search_context(context)
