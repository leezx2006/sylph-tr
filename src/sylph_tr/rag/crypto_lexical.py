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

ANALYZER_VERSION = "sylph-tr.crypto-lexical-analyzer/1.0"
SHORT_TERMS = frozenset({"dh", "pk", "sk", "iv", "ec", "zk", "prf", "mac", "kdf"})
CJK_TERMS = frozenset({
    "签名", "验签", "验证", "绑定", "身份", "公钥", "私钥", "密钥", "密钥确认", "密钥交换",
    "消息认证码", "认证", "授权", "哈希", "摘要", "加密", "解密", "证书", "信任链", "信任",
    "新鲜", "随机数", "重放", "会话", "状态", "消费", "创建", "恢复", "失效", "生命周期",
    "泄漏", "妥协", "秘密", "保密性", "完整性", "单射", "协议", "消息", "挑战", "响应",
    "共享", "对称", "非对称", "转录", "普通", "可恢复", "不能", "禁止", "通知", "确认",
})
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
WORD_PATTERN = r"[A-Za-z][A-Za-z0-9]*(?:[_-][A-Za-z0-9]+)*"
WORD = re.compile(WORD_PATTERN)
CJK_PATTERN = r"[\u3400-\u4dbf\u4e00-\u9fff]+"
CJK = re.compile(CJK_PATTERN)
CAMEL_PATTERN = r"[A-Z]+(?=[A-Z][a-z]|$)|[A-Z]?[a-z]+|[0-9]+"
CAMEL = re.compile(CAMEL_PATTERN)
_CJK_LONGEST = tuple(sorted(CJK_TERMS, key=lambda term: (-len(term), term)))


def analyzer_identity() -> dict[str, str]:
    config = {"version": ANALYZER_VERSION, "short_terms": sorted(SHORT_TERMS),
              "cjk_terms": sorted(CJK_TERMS), "text_fields": sorted(TEXT_FIELDS),
              "map_fields": sorted(MAP_FIELDS), "word_pattern": WORD_PATTERN,
              "cjk_pattern": CJK_PATTERN, "camel_pattern": CAMEL_PATTERN,
              "normalization": "NFKC; latin lowercase except single-letter identifiers",
              "identifier_segmentation": "standalone letters and underscore/hyphen-delimited single letters",
              "cjk_segmentation": "longest dictionary match; overlapping 2-char fallback within each run",
              "projection": "known semantic string values only; never JSON key serialization",
              "synonym_expansion": "none"}
    return {"version": ANALYZER_VERSION, "config_sha256": canonical_sha256(config)}


def _fragments(value: Any):
    if isinstance(value, str):
        yield value
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _fragments(item)
    elif isinstance(value, Mapping):
        for key in sorted(k for k in value if isinstance(k, str) and k in TEXT_FIELDS):
            item = value[key]
            if key in MAP_FIELDS and isinstance(item, Mapping):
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
                position += len(match) if match else 1
    return result


def tokens(value: Any) -> list[str]:
    """Primary tokens only; fallback/identifier evidence stays distinguishable."""
    return analyze(value)["terms"]
