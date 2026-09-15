"""Hand-labelled public lexical probes, not protocol or LLM evaluation data.

The fixture is deliberately independent of the analyzer implementation.  Its
opaque document IDs prevent title/ID labels from supplying the expected answer.
It contains short knowledge descriptions only: no protocol plans, hidden goals,
reference models, catalogs, or proof evidence.  Freeze these labels before the
first baseline run; report misses instead of relabelling them after ranking.
"""

from copy import deepcopy

import pytest

from sylph_tr.rag.ranking import rank_documents, tokens


PUBLIC_DOCUMENTS = [
    {"document_id": "d01", "text": "DH Diffie-Hellman exchanges public group shares to derive a shared value. 密钥交换。"},
    {"document_id": "d02", "text": "pk is a public verification key. 公钥用于验签。"},
    {"document_id": "d03", "text": "sk is a private signing key. 私钥用于签名。"},
    {"document_id": "d04", "text": "sign constructs a signature from the message and a signing key. 签名操作。"},
    {"document_id": "d05", "text": "verify_signature checks a signature against the supplied message and verification key. 验签操作。"},
    {"document_id": "d06", "text": "MAC message authentication code uses a symmetric secret key to authenticate a message. 消息认证码。"},
    {"document_id": "d07", "text": "hash computes an unkeyed digest. 哈希函数生成摘要。"},
    {"document_id": "d08", "text": "ordinary signing uses an external message during verification. 普通签名。"},
    {"document_id": "d09", "text": "revealing-signing has an explicit message recovery operation. 可恢复消息的签名。"},
    {"document_id": "d10", "text": "key confirmation provides authenticated evidence that a peer possesses a key. 密钥确认。"},
    {"document_id": "d11", "text": "notification reports receipt of a message. 确认收到消息的通知。"},
    {"document_id": "d12", "text": "transcript_binding checks identity fields in the signed transcript. 验证签名绑定身份。"},
    {"document_id": "d13", "text": "State consumption binds the owner and session and retires the linear state. 状态消费关联会话。"},
    {"document_id": "d14", "text": "A fresh nonce is generated for a challenge. 新鲜随机数。"},
    {"document_id": "d15", "text": "Encryption and decryption protect message confidentiality with a cipher. 加密与解密。"},
    {"document_id": "d16", "text": "A certificate trust chain connects an issued verification key to a trust anchor. 证书信任链。"},
]

# Literal relevance judgements, written without calling the tokenizer/ranker.
# These are topical retrieval probes, not tests of logical entailment or safety.
PUBLIC_QUERIES = [
    {"query_id": "q01", "query": "DH", "gold_id": "d01"},
    {"query_id": "q02", "query": "pk", "gold_id": "d02"},
    {"query_id": "q03", "query": "sk", "gold_id": "d03"},
    {"query_id": "q04", "query": "签名的私钥", "gold_id": "d03"},
    {"query_id": "q05", "query": "验签的公钥", "gold_id": "d02"},
    {"query_id": "q06", "query": "sign", "gold_id": "d04"},
    {"query_id": "q07", "query": "verify_signature", "gold_id": "d05"},
    {"query_id": "q08", "query": "消息认证码", "gold_id": "d06"},
    {"query_id": "q09", "query": "哈希", "gold_id": "d07"},
    {"query_id": "q10", "query": "revealing-signing", "gold_id": "d09"},
    {"query_id": "q11", "query": "普通签名 external message", "gold_id": "d08"},
    {"query_id": "q12", "query": "key_confirmation", "gold_id": "d10"},
    {"query_id": "q13", "query": "收到消息后的 notification", "gold_id": "d11"},
    {"query_id": "q14", "query": "验证签名并绑定身份", "gold_id": "d12"},
    {"query_id": "q15", "query": "transcript_binding", "gold_id": "d12"},
    {"query_id": "q16", "query": "状态消费绑定会话", "gold_id": "d13"},
    {"query_id": "q17", "query": "新鲜 nonce", "gold_id": "d14"},
    {"query_id": "q18", "query": "证书信任链", "gold_id": "d16"},
]


@pytest.mark.parametrize("probe", PUBLIC_QUERIES, ids=[row["query_id"] for row in PUBLIC_QUERIES])
def test_public_crypto_query_recalls_its_hand_labelled_document(probe):
    """Dropping crypto abbreviations/CJK boundaries loses relevant top-three hits."""
    result = rank_documents(query=probe["query"], documents=PUBLIC_DOCUMENTS,
                            id_key="document_id", mode="bm25_rrf")
    assert probe["gold_id"] in result["ordered_ids"][:3], (
        probe["query"], probe["gold_id"], result["ordered_ids"][:5]
    )
    relevant = next(row for row in result["ranked_candidates"] if row["id"] == probe["gold_id"])
    assert relevant["score"] > 0, "An all-zero stable-ID fallback is not a lexical retrieval hit"


@pytest.mark.parametrize("query,preferred,confusable", [
    ("pk", "d02", "d03"),
    ("sk", "d03", "d02"),
    ("sign", "d04", "d05"),
    ("verify_signature", "d05", "d04"),
    ("MAC", "d06", "d07"),
    ("hash", "d07", "d06"),
    ("revealing-signing", "d09", "d08"),
    ("ordinary signing", "d08", "d09"),
    ("key_confirmation", "d10", "d11"),
    ("notification", "d11", "d10"),
])
def test_specific_crypto_operation_outranks_a_distinct_confusable_operation(query, preferred, confusable):
    """Unsafe synonym collapse must not equal-score the exact intended operation."""
    result = rank_documents(query=query, documents=PUBLIC_DOCUMENTS,
                            id_key="document_id", mode="bm25_rrf")
    scores = {row["id"]: row["score"] for row in result["ranked_candidates"]}
    assert scores[preferred] > scores[confusable], (query, scores[preferred], scores[confusable])


def test_negation_and_signature_equational_theory_are_not_erased_into_one_representation():
    """Preserve differing language; this does not ask ranking to prove negation."""
    ordinary = "ordinary signing 普通签名不能恢复消息"
    revealing = "revealing-signing 可恢复消息的签名"
    assert set(tokens(ordinary)) != set(tokens(revealing))


def test_public_fixture_is_not_mutated_by_ranking():
    before = deepcopy(PUBLIC_DOCUMENTS)
    rank_documents(query="DH pk sk", documents=PUBLIC_DOCUMENTS,
                   id_key="document_id", mode="bm25_rrf")
    assert PUBLIC_DOCUMENTS == before
