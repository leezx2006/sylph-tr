"""Deterministic advisory lexical analysis, NOT a cryptographic type checker.

Public text is selected by field, not by serializing every JSON key/hash. CJK
dictionary hits are primary terms; character bigrams are a weaker fallback.
Single-letter identifiers retain case in their own weak channel. No synonym
expansion claims that different keys, operations or equational theories agree.
Callers must still apply host provenance/isolation policy BEFORE analysis.
"""
from __future__ import annotations

from collections.abc import Mapping
import re
from typing import Any
import unicodedata

from sylph_tr.hashing import canonical_sha256

ANALYZER_VERSION = "sylph-tr.crypto-lexical-analyzer/1.1"
SHORT_TERMS = frozenset({"dh", "pk", "sk", "iv", "ec", "zk", "prf", "mac", "kdf"})
CJK_TERMS = frozenset({
    "签名", "验签", "验证", "绑定", "身份", "公钥", "私钥", "密钥", "密钥确认", "密钥交换",
    "消息认证码", "认证", "授权", "哈希", "摘要", "加密", "解密", "证书", "信任链", "信任",
    "新鲜", "随机数", "重放", "会话", "状态", "消费", "创建", "恢复", "失效", "生命周期",
    "泄漏", "妥协", "秘密", "保密性", "完整性", "单射", "协议", "消息", "挑战", "响应",
    "共享", "对称", "非对称", "转录", "普通", "可恢复", "不能", "禁止", "通知", "确认",
})
# A deliberately small translation lexicon, rather than general synonym
# expansion. These are advisory retrieval terms, never a type conversion or a
# statement that two signature theories have the same equations. In particular
# sign/verify, private/public keys, MAC/hash, and ordinary/message-recovering
# signatures retain different terms.
CJK_ENGLISH_TERMS = {
    "签名": ("signature", "sign", "signing"),
    "验签": ("verify_signature", "verify", "signature"),
    "验证": ("verify", "verification"),
    "认证": ("authentication", "authenticate"),
    "消息认证码": ("mac",),
    "公钥": ("public", "pk"), "私钥": ("private", "sk"),
    "密钥": ("key",), "密钥确认": ("key_confirmation",),
    "密钥交换": ("key_exchange",), "会话密钥": ("session_key", "session", "key"),
    "共享密钥": ("shared_key", "shared", "key"),
    "普通签名": ("ordinary_signature", "signing"),
    "可恢复消息签名": ("revealing-signing", "message_recovery_signature"),
    "可恢复消息的签名": ("revealing-signing", "message_recovery_signature"),
    "可恢复签名": ("revealing-signing", "message_recovery_signature"),
    "对称加密": ("symmetric_encryption", "senc"),
    "非对称加密": ("asymmetric_encryption", "aenc"),
    "加密": ("encrypt", "encryption"), "解密": ("decrypt", "decryption"),
    "哈希": ("hash",), "摘要": ("digest",),
    "绑定": ("bind", "binding"), "身份": ("identity",),
    "消息": ("message",), "转录": ("transcript",),
    "随机数": ("nonce",), "新鲜": ("fresh", "freshness"),
    "挑战": ("challenge",), "响应": ("response",),
    "重放": ("replay",), "会话": ("session",),
    "状态": ("state",), "消费": ("consume",), "创建": ("create",),
    "证书": ("certificate",), "授权": ("authorization",),
    "保密性": ("secrecy", "confidentiality"), "完整性": ("integrity",),
    "单射": ("injective",), "妥协": ("compromise",),
    "泄漏": ("reveal",), "泄露": ("reveal",),
}
# Only these public semantic fields contribute terms. Unknown containers are
# ignored, including proof/audit records; this is relevance hygiene, not ACLs.
TEXT_FIELDS = frozenset({
    "text", "title", "name", "description", "summary", "natural_language", "semantic_intent",
    "security_intent", "preconditions", "postconditions", "negative_conditions", "prevents",
    "usage_notes", "operator_id", "contract", "inputs", "outputs", "ports", "type_constraints",
    "owner_constraints", "static_constraints", "allowed_sources", "state_effect", "knowledge_effect",
    "failure_conditions", "ir_operation", "network_or_event_effect", "domain", "direction", "types",
    "kind", "same_type_as", "signer", "owner", "message_type", "values",
    "port", "field", "relation", "predicate", "value", "value_type_kinds",
    "key_kinds", "states", "roles", "messages", "fields", "parameters", "requires", "produces",
    "operation_kinds", "crypto_primitives", "message_pattern", "state_pattern", "event_pattern",
})
MAP_FIELDS = frozenset({"ports", "type_constraints"})
# Only public knowledge payloads are searchable. Provenance, evidence labels,
# allowed-use policy, proof scope and audit/hash fields are not relevance text.
KNOWLEDGE_TEXT_FIELDS = frozenset({
    "inputs", "outputs", "preconditions", "state_effects", "negative_conditions",
    "abstractions", "reference_fragment", "ir_operations", "usage_notes", "operator_ids",
})
KNOWLEDGE_ASSUMPTION_FIELDS = frozenset({
    "signature_theory", "key_kind", "role_id", "trust_source", "state_id",
    "persistent", "compromise", "equational_theories",
})
WORD_PATTERN = r"[A-Za-z][A-Za-z0-9]*(?:[_-][A-Za-z0-9]+)*"
WORD = re.compile(WORD_PATTERN)
CJK_PATTERN = r"[\u3400-\u4dbf\u4e00-\u9fff]+"
CJK = re.compile(CJK_PATTERN)
CAMEL_PATTERN = r"[A-Z]+(?=[A-Z][a-z]|$)|[A-Z]?[a-z]+|[0-9]+"
CAMEL = re.compile(CAMEL_PATTERN)
_CJK_LONGEST = tuple(sorted(CJK_TERMS | CJK_ENGLISH_TERMS.keys(), key=lambda term: (-len(term), term)))


def analyzer_identity() -> dict[str, str]:
    config = {"version": ANALYZER_VERSION, "short_terms": sorted(SHORT_TERMS),
              "cjk_terms": sorted(CJK_TERMS), "text_fields": sorted(TEXT_FIELDS),
              "map_fields": sorted(MAP_FIELDS), "word_pattern": WORD_PATTERN,
              "cjk_english_terms": CJK_ENGLISH_TERMS,
              "knowledge_text_fields": sorted(KNOWLEDGE_TEXT_FIELDS),
              "knowledge_assumption_fields": sorted(KNOWLEDGE_ASSUMPTION_FIELDS),
              "cjk_pattern": CJK_PATTERN, "camel_pattern": CAMEL_PATTERN,
              "normalization": "NFKC; latin lowercase except single-letter identifiers",
              "identifier_segmentation": "standalone letters and underscore/hyphen-delimited single letters",
              "cjk_segmentation": "longest dictionary match; overlapping 2-char fallback within each run",
              "projection": "known semantic string values only; never JSON key serialization",
              "synonym_expansion": "controlled CJK to English retrieval terms only; no type or theory equivalence"}
    return {"version": ANALYZER_VERSION, "config_sha256": canonical_sha256(config)}


def _fragments(value: Any):
    if isinstance(value, str):
        yield value
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _fragments(item)
    elif isinstance(value, Mapping):
        for key in sorted(k for k in value if isinstance(k, str) and (k in TEXT_FIELDS or k == "knowledge")):
            item = value[key]
            if key == "knowledge":
                if isinstance(item, Mapping):
                    for field in sorted(KNOWLEDGE_TEXT_FIELDS & item.keys()):
                        yield from _fragments(item[field])
                    assumptions = item.get("assumptions")
                    if isinstance(assumptions, Mapping):
                        for field in sorted(KNOWLEDGE_ASSUMPTION_FIELDS & assumptions.keys()):
                            yield from _fragments(assumptions[field])
            elif key in MAP_FIELDS and isinstance(item, Mapping):
                for map_key in sorted(k for k in item if isinstance(k, str)):
                    # Port names are structural; their declared type/owner
                    # values, not arbitrary dynamic keys, supply the signal.
                    yield from _fragments(item[map_key])
            else:
                yield from _fragments(item)


def analyze(value: Any) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {"terms": [], "cjk_bigrams": [], "identifiers": []}
    for fragment in _fragments(value):
        material = unicodedata.normalize("NFKC", fragment)
        for word in WORD.findall(material):
            if len(word) == 1:
                result["identifiers"].append(word)
                continue
            # Keep the full identifier and each distinct part once per
            # occurrence; repeated words across text still provide BM25 TF.
            variants = [word.lower()]
            for part in re.split(r"[_-]", word):
                if len(part) == 1 and part.isalpha():
                    result["identifiers"].append(part)
                variants.append(part.lower())
                variants.extend(piece.lower() for piece in CAMEL.findall(part))
            result["terms"].extend(term for term in dict.fromkeys(variants)
                                   if term in SHORT_TERMS or (len(term) >= 3 and not term.isdigit()))
        for run in CJK.findall(material):
            result["cjk_bigrams"].extend(run[i:i + 2] for i in range(len(run) - 1))
            position = 0
            while position < len(run):
                match = next((term for term in _CJK_LONGEST if run.startswith(term, position)), None)
                if match:
                    result["terms"].append(match)
                    result["terms"].extend(CJK_ENGLISH_TERMS.get(match, ()))
                position += len(match) if match else 1
    return result


def tokens(value: Any) -> list[str]:
    """Primary tokens only; fallback/identifier evidence stays distinguishable."""
    return analyze(value)["terms"]
