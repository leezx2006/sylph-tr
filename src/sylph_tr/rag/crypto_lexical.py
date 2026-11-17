"""Deterministic advisory lexical analysis, NOT a cryptographic type checker.

Public text is selected by field, not by serializing every JSON key/hash. CJK
dictionary hits are primary terms; character bigrams are a weaker fallback.
Single-letter identifiers retain case in their own weak channel. No synonym
expansion claims that different keys, operations or equational theories agree.
Callers must still apply host provenance/isolation policy BEFORE analysis.
"""
from __future__ import annotations

from collections.abc import Mapping
import json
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


LAYER1_QUERY_TEXT_PROJECTION_VERSION = "sylph-tr.layer1-query-text-projection/1.0"
PUBLIC_CARD_TEXT_PROJECTION_VERSION = "sylph-tr.public-card-text-projection/1.1"
PUBLIC_CARD_TEXT_PROJECTION_VERSION_12 = "sylph-tr.public-card-text-projection/1.2"


def project_public_card_text(card: Mapping[str, Any], *, revision: str = "1.1") -> list[str]:
    """Index a public card's substantive prose without IDs or provenance text.

    Applicability requirements are checked separately, not treated as lexical
    evidence. In 1.2, negative conditions remain in the delivered card but
    cannot independently create a positive lexical match. This projection
    grants no authority to the card or its claims.
    """
    if revision not in {"1.1", "1.2"}:
        raise ValueError("unsupported public card text projection revision")
    if not isinstance(card, Mapping) or not isinstance(card.get("knowledge"), Mapping):
        raise ValueError("public card text projection requires knowledge metadata")
    fields = ["inputs", "outputs", "preconditions", "state_effects"]
    if revision == "1.1":
        fields.append("negative_conditions")
    fields.extend(("abstractions", "reference_fragment", "usage_notes"))
    pieces = []
    intent = card.get("semantic_intent")
    if isinstance(intent, str) and intent.strip():
        pieces.append(intent)
    knowledge = card["knowledge"]
    for field in fields:
        value = knowledge.get(field)
        if value is None:
            continue
        if isinstance(value, str):
            if value.strip():
                pieces.append(value)
        elif isinstance(value, list) and all(isinstance(item, str) for item in value):
            pieces.extend(item for item in value if item.strip())
        else:
            raise ValueError(f"public card {field} must contain prose strings")
    if not pieces:
        raise ValueError("public card has no semantic text to index")
    return pieces


def project_layer1_query_text(query_text: str) -> list[str]:
    """Keep semantic query values while discarding serialized transport metadata.

    This is an opt-in ranking input, not a source interpreter or proof checker.
    Object/fact IDs, origin/status/cause labels, and source positions never
    become lexical evidence. Historical raw-JSON rankings remain untouched.
    """
    from sylph_tr.requirements.layer1_schema import FIELDS

    try:
        content = json.loads(query_text)
    except (TypeError, ValueError) as exc:
        raise ValueError("layer1 query text must be valid structured JSON") from exc
    required = {"modules", "objects", "facts", "relations", "sections", "modeling_questions"}
    if (not isinstance(content, dict) or not required <= set(content)
            or any(not isinstance(content[key], list) for key in required)):
        raise ValueError("layer1 query text has an unsupported shape")

    pieces: list[str] = []
    seen: set[str] = set()

    def add(value: Any) -> None:
        if isinstance(value, str) and value.strip() and value not in seen:
            seen.add(value)
            pieces.append(value)

    for row in content["facts"]:
        if not isinstance(row, dict) or row.get("kind") not in FIELDS or not isinstance(row.get("fields"), dict):
            raise ValueError("layer1 query text contains an invalid fact")
        kind = row["kind"]
        add(kind)
        for name, descriptor in FIELDS[kind].items():
            if descriptor not in {"text", "texts"}:
                continue
            cell = row["fields"].get(name)
            if not isinstance(cell, dict) or cell.get("status") != "specified":
                continue
            value = cell.get("value")
            if descriptor == "text":
                add(value)
            elif isinstance(value, list):
                for item in value:
                    add(item)
    for row in content["relations"]:
        if not isinstance(row, dict) or not isinstance(row.get("kind"), str):
            raise ValueError("layer1 query text contains an invalid relation")
        add(row["kind"])
    groups = content.get("logic_groups", [])
    if not isinstance(groups, list):
        raise ValueError("layer1 query text contains invalid source alternatives")
    for group in groups:
        if (not isinstance(group, dict) or group.get("operator") not in {"at_least_one", "exactly_one"}
                or not isinstance(group.get("alternatives"), list)
                or len(group["alternatives"]) < 2):
            raise ValueError("layer1 query text contains invalid source alternatives")
        add("at least one source alternative" if group["operator"] == "at_least_one"
            else "exactly one source alternative")
        for alternative in group["alternatives"]:
            if not isinstance(alternative, dict) or not isinstance(alternative.get("text"), str):
                raise ValueError("layer1 query text contains invalid source alternative text")
            add(alternative["text"])
    for row in content["sections"]:
        if not isinstance(row, dict) or not isinstance(row.get("text"), str):
            raise ValueError("layer1 query text contains an invalid section")
        add(row["text"])
    for row in content["modeling_questions"]:
        if not isinstance(row, dict) or not isinstance(row.get("text"), str):
            raise ValueError("layer1 query text contains an invalid modeling question")
        add(row["text"])
    return pieces
