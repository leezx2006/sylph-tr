"""Dependency-free, persisted semantic-vector retrieval for Tamarin metadata.

The encoder is deliberately local and reproducible: bilingual security concepts,
word/CJK features, IDF weighting, and a signed hash projection form a dense vector.
It is not presented as a neural embedding model; its purpose is deterministic
semantic recall when an external embedding service is unavailable.
"""

from __future__ import annotations

from collections import Counter
import hashlib
import json
import math
from pathlib import Path
import re
import sqlite3
from contextlib import closing
import struct
from typing import Any, Iterable, Mapping


VECTOR_DIMENSIONS = 384
ENCODER_NAME = "bilingual-security-concept-hash-projection-v2"

CONCEPT_ALIASES: dict[str, tuple[str, ...]] = {
    "reachability": ("reachability", "exists trace", "exists-trace", "可达性", "完整执行", "诚实轨迹", "目标事件"),
    "secrecy": ("secrecy", "confidentiality", "attacker knowledge", "机密性", "保密", "攻击者不应学到", "不能知道秘密", "不应学到", "秘密材料", "学到新生成"),
    "weak_agreement": ("weak agreement", "弱一致", "参与过", "对端参与", "不要求数据一致"),
    "noninjective_agreement": ("non injective agreement", "non-injective agreement", "niagree", "非注入一致", "允许复用", "数据必须出现", "运行被复用", "对端运行事件中出现"),
    "injective_agreement": ("injective agreement", "iagree", "注入一致", "唯一对端会话", "唯一的对端会话", "唯一运行", "防止多个接受", "支持多个接受"),
    "key_agreement": ("key agreement", "key confirmation", "密钥一致", "会话密钥必须相同", "双方算出的密钥"),
    "replay_resistance": ("replay resistance", "anti replay", "重放抵抗", "防重放", "只能被接受一次", "重复接受", "重复报文", "不得再次成功"),
    "session_consistency": ("session key consistency", "session binding", "会话密钥一致性", "相同会话标识", "不同密钥"),
    "forward_secrecy": ("forward secrecy", "perfect forward secrecy", "pfs", "post session compromise", "after session completion", "old session key", "past session key", "前向保密", "事后泄露", "恢复旧会话密钥", "会话结束后长期私钥"),
    "kci": ("key compromise impersonation", "kci", "密钥泄露冒充", "拿到长期私钥", "伪装未泄露", "冒充对端"),
    "authentication": ("authentication", "agreement", "commit running", "认证", "身份一致", "对端运行"),
    "compromise": ("compromise", "reveal", "corruption", "泄露", "私钥被偷", "长期密钥"),
    "freshness": ("freshness", "fresh nonce", "fresh", "新鲜性", "随机数", "令牌"),
    "diffie_hellman": ("diffie hellman", "diffie-hellman", "dh", "迪菲赫尔曼"),
    "signing": ("signature", "signing", "签名"),
    "symmetric_encryption": ("symmetric encryption", "symmetric-encryption", "对称加密"),
    "hashing": ("hashing", "hash function", "哈希", "散列"),
}


def _conceptualize(text: str) -> str:
    lowered = text.lower().replace("_", " ").replace("-", " ")
    concepts: list[str] = []
    for concept, aliases in CONCEPT_ALIASES.items():
        if any(alias.replace("-", " ") in lowered for alias in aliases):
            concepts.extend([f"concept:{concept}"] * 4)
    return f"{lowered} {' '.join(concepts)}"


def semantic_features(text: str) -> Counter[str]:
    normalized = _conceptualize(text)
    features: Counter[str] = Counter()
    for word in re.findall(r"[a-z0-9][a-z0-9_:.-]{1,}", normalized):
        features[f"w:{word}"] += 1
    for run in re.findall(r"[\u3400-\u9fff]+", normalized):
        if len(run) == 1:
            features[f"c:{run}"] += 1
        else:
            for index in range(len(run) - 1):
                features[f"c:{run[index:index + 2]}"] += 1
    return features


def _project(features: Mapping[str, int], idf: Mapping[str, float]) -> tuple[float, ...]:
    vector = [0.0] * VECTOR_DIMENSIONS
    default_idf = max(idf.values(), default=1.0)
    for feature, frequency in features.items():
        weight = (1.0 + math.log(max(1, frequency))) * idf.get(feature, default_idf)
        if feature.startswith("w:concept:"):
            weight *= 8.0
        digest = hashlib.sha256(feature.encode("utf-8")).digest()
        for offset in range(0, 12, 4):
            slot = int.from_bytes(digest[offset:offset + 2], "little") % VECTOR_DIMENSIONS
            sign = 1.0 if digest[offset + 2] & 1 else -1.0
            vector[slot] += sign * weight
    norm = math.sqrt(sum(value * value for value in vector))
    return tuple(value / norm for value in vector) if norm else tuple(vector)


def _pack(vector: Iterable[float]) -> bytes:
    values = tuple(vector)
    return struct.pack(f"<{len(values)}f", *values)


def _unpack(value: bytes) -> tuple[float, ...]:
    return struct.unpack(f"<{len(value) // 4}f", value)


def _model_text(item: Mapping[str, Any]) -> str:
    return "\n".join(
        [
            str(item.get("theory_name", "")),
            str(item.get("source_path", "")),
            " ".join(item.get("security_properties", {}).get("labels", [])),
            " ".join(item.get("security_properties", {}).get("formula_shapes", [])),
            " ".join(item.get("security_properties", {}).get("families", [])),
            str(item.get("protocol", {}).get("archetype", "")),
            " ".join(item.get("cryptography", {}).get("primitives", [])),
            " ".join(item.get("threat_model", {}).get("models", [])),
            " ".join(item.get("threat_model", {}).get("reveal_capabilities", [])),
            " ".join(item.get("dependencies", {}).get("action_facts", [])),
            " ".join(lemma.get("name", "") for lemma in item.get("structure", {}).get("lemmas", [])),
        ]
    )


def _template_text(item: Mapping[str, Any]) -> str:
    return "\n".join(
        [
            str(item.get("name_zh", "")),
            str(item.get("name_en", "")),
            str(item.get("property_type", "")),
            str(item.get("intent", "")),
            " ".join(item.get("applicability", [])),
            " ".join(item.get("retrieval_tags", [])),
            str(item.get("formula_shape", "")),
        ]
    )


def build_semantic_vector_index(
    models_jsonl: Path,
    templates_jsonl: Path,
    output: Path,
) -> dict[str, Any]:
    documents: list[tuple[str, str, str, str, bool, dict[str, Any], Counter[str]]] = []
    for line in models_jsonl.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        item = json.loads(line)
        text = _model_text(item)
        documents.append(
            (
                f"model:{item['model_id']}", "model", item["source_path"],
                item["theory_name"], bool(item["retrieval"]["trusted_for_generation"]),
                item, semantic_features(text),
            )
        )
    for line in templates_jsonl.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        item = json.loads(line)
        verified = item.get("validation", {}).get("status") == "verified_pair"
        documents.append(
            (
                f"template:{item['template_id']}", "property_template",
                item["fixtures"]["positive"]["path"], item["name_en"], verified,
                item, semantic_features(_template_text(item)),
            )
        )
    document_frequency: Counter[str] = Counter()
    for *_, features in documents:
        document_frequency.update(features)
    total = len(documents)
    idf = {
        feature: math.log(1.0 + (total + 1.0) / (frequency + 1.0)) + 1.0
        for feature, frequency in document_frequency.items()
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists():
        output.unlink()
    connection = sqlite3.connect(output)
    try:
        connection.executescript(
            """
            CREATE TABLE metadata (key TEXT PRIMARY KEY, value_json TEXT NOT NULL);
            CREATE TABLE feature_idf (feature TEXT PRIMARY KEY, idf REAL NOT NULL);
            CREATE TABLE documents (
              doc_id TEXT PRIMARY KEY, document_type TEXT NOT NULL,
              source_path TEXT NOT NULL, title TEXT NOT NULL,
              trusted INTEGER NOT NULL, metadata_json TEXT NOT NULL,
              embedding BLOB NOT NULL
            );
            CREATE INDEX documents_type_trust ON documents(document_type, trusted);
            """
        )
        source_hash = hashlib.sha256(models_jsonl.read_bytes() + templates_jsonl.read_bytes()).hexdigest()
        meta = {
            "schema_version": "1.0", "encoder": ENCODER_NAME,
            "dimensions": VECTOR_DIMENSIONS, "document_count": total,
            "source_sha256": source_hash,
        }
        connection.execute("INSERT INTO metadata VALUES (?, ?)", ("manifest", json.dumps(meta)))
        connection.executemany("INSERT INTO feature_idf VALUES (?, ?)", idf.items())
        for doc_id, document_type, source_path, title, trusted, item, features in documents:
            connection.execute(
                "INSERT INTO documents VALUES (?, ?, ?, ?, ?, ?, ?)",
                (doc_id, document_type, source_path, title, int(trusted),
                 json.dumps(item, ensure_ascii=False), _pack(_project(features, idf))),
            )
        connection.commit()
        return meta
    finally:
        connection.close()


class SemanticVectorIndex:
    def __init__(self, path: Path) -> None:
        self.path = path
        with closing(sqlite3.connect(path)) as connection:
            self.manifest = json.loads(connection.execute(
                "SELECT value_json FROM metadata WHERE key='manifest'"
            ).fetchone()[0])
            self.idf = dict(connection.execute("SELECT feature, idf FROM feature_idf"))

    def search(
        self,
        query: str,
        *,
        document_types: Iterable[str] = (),
        trusted_only: bool = True,
        top_k: int = 20,
    ) -> list[dict[str, Any]]:
        query_vector = _project(semantic_features(query), self.idf)
        wanted = set(document_types)
        with closing(sqlite3.connect(self.path)) as connection:
            rows = connection.execute(
                "SELECT doc_id, document_type, source_path, title, trusted, metadata_json, embedding FROM documents"
            ).fetchall()
        scored: list[tuple[float, tuple[Any, ...]]] = []
        for row in rows:
            if trusted_only and not row[4]:
                continue
            if wanted and row[1] not in wanted:
                continue
            score = sum(left * right for left, right in zip(query_vector, _unpack(row[6])))
            if score > 0:
                scored.append((score, row))
        scored.sort(key=lambda pair: (-pair[0], pair[1][0]))
        return [
            {
                "doc_id": row[0], "document_type": row[1], "source_path": row[2],
                "title": row[3], "trusted": bool(row[4]),
                "metadata": json.loads(row[5]), "vector_score": round(score, 6),
            }
            for score, row in scored[: max(1, min(int(top_k), 100))]
        ]


__all__ = ["ENCODER_NAME", "SemanticVectorIndex", "build_semantic_vector_index", "semantic_features"]
