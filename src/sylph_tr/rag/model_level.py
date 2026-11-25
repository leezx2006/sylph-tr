"""Governed model-first retrieval for Tamarin generation.

The retrieval unit in the first two stages is a complete model.  Chunks are
opened only after model candidates have been structurally reranked.  This
keeps a large theory from winning merely because it produced many chunks.
"""

from __future__ import annotations

from collections import Counter
import hashlib
import json
import math
from pathlib import Path
import re
import sqlite3
from typing import Any, Iterable, Mapping, Sequence

from .governance import KnowledgeGovernanceIndex, canonical_json, sha256_file, sha256_text


SCHEMA_VERSION = "1.0"


def logical_index_sha256(path: Path) -> str:
    """Bind logical records independently of SQLite's versioned file layout."""
    digest = hashlib.sha256()
    connection = sqlite3.connect(path)
    try:
        for table, order in (("models", "model_id"), ("model_chunks", "model_id,chunk_id"), ("models_fts", "model_id")):
            columns = connection.execute(f"PRAGMA table_info({table})").fetchall()
            digest.update((canonical_json([table, columns]) + "\n").encode("utf-8"))
            for row in connection.execute(f"SELECT * FROM {table} ORDER BY {order}"):
                digest.update((canonical_json(row) + "\n").encode("utf-8"))
    finally:
        connection.close()
    return digest.hexdigest()
TOKEN_RE = re.compile(r"[A-Za-z][A-Za-z0-9_.-]*|[\u3400-\u9fff]+")

FAMILY_TERMS: dict[str, tuple[str, ...]] = {
    "post_quantum_key_exchange": ("post quantum", "post-quantum", "pq", "kem", "ml-kem", "后量子", "抗量子"),
    "secure_messaging": ("signal", "double ratchet", "ratchet", "messaging", "消息", "双棘轮", "棘轮"),
    "web_authentication": ("oauth", "oidc", "openid", "openid4vci", "pkce", "web authentication", "网页认证"),
    "group_key_protocol": ("group key", "mls", "group messaging", "群组", "组密钥"),
    "vehicular_credential_management": ("v2x", "vehicle", "vehicular", "车联网", "车辆"),
    "hardware_security": ("tee", "tpm", "attestation", "enclave", "可信执行", "远程证明"),
    "vpn_secure_channel": ("wireguard", "vpn", "secure channel", "安全信道"),
    "telecom_authentication": ("5g", "aka", "akma", "telecom", "移动认证"),
    "authenticated_key_exchange": ("ake", "key exchange", "密钥交换", "认证密钥"),
}

PROPERTY_TERMS: dict[str, tuple[str, ...]] = {
    "secrecy": ("secrecy", "secret", "confidential", "机密", "保密"),
    "authentication": ("authentication", "agreement", "authentic", "认证", "一致性"),
    "forward_secrecy": ("forward secrecy", "pfs", "前向保密", "前向安全"),
    "post_compromise_security": ("post compromise", "pcs", "break-in recovery", "入侵恢复", "泄露后安全"),
    "replay_resistance": ("replay", "freshness", "重放", "新鲜性"),
    "executability": ("executability", "reachable", "exists-trace", "可执行", "可达"),
    "unlinkability": ("unlinkability", "anonymity", "隐私", "匿名", "不可链接"),
}

VARIANT_TERMS: dict[str, tuple[str, ...]] = {
    "attack": ("attack", "vulnerable", "broken", "攻击", "漏洞", "脆弱"),
    "fixed": ("fix", "fixed", "patched", "repair", "修复", "补丁"),
}


def _tokens(value: Any) -> list[str]:
    return [item.lower() for item in TOKEN_RE.findall(str(value or ""))]


def _fingerprint(value: Any) -> str:
    return sha256_text(canonical_json(value))


def _model_fingerprints(model: Mapping[str, Any]) -> dict[str, str]:
    protocol = model.get("protocol", {})
    structure = model.get("structure", {})
    rules = structure.get("rules", [])
    message_flow = [
        {
            "in": sorted(rule.get("premise_facts", [])),
            "actions": sorted(rule.get("action_facts", [])),
            "out": sorted(rule.get("conclusion_facts", [])),
            "subtype": rule.get("subtype"),
        }
        for rule in rules if isinstance(rule, Mapping)
    ]
    security = model.get("security_properties", {})
    crypto = model.get("cryptography", {})
    return {
        "protocol_family_fingerprint": _fingerprint({
            "archetype": protocol.get("archetype"),
            "topology": protocol.get("topology"),
            "roles": sorted(protocol.get("roles", [])),
        }),
        "message_flow_fingerprint": _fingerprint(message_flow),
        "security_property_fingerprint": _fingerprint({
            "families": sorted(security.get("families", [])),
            "labels": sorted(security.get("labels", [])),
            "formula_shapes": sorted(security.get("formula_shapes", [])),
        }),
        "equational_theory_fingerprint": _fingerprint({
            "builtins": sorted(crypto.get("builtins", [])),
            "primitives": sorted(crypto.get("primitives", [])),
            "equations": structure.get("equation_section_count", 0),
        }),
    }


def _search_text(model: Mapping[str, Any], governance: Mapping[str, Any]) -> str:
    return " ".join([
        str(model.get("theory_name", "")), str(model.get("source_path", "")),
        str(model.get("source", {}).get("family", "")),
        str(model.get("protocol", {}).get("archetype", "")),
        str(model.get("protocol", {}).get("topology", "")),
        " ".join(model.get("protocol", {}).get("roles", [])),
        " ".join(model.get("security_properties", {}).get("families", [])),
        " ".join(model.get("security_properties", {}).get("labels", [])),
        " ".join(model.get("security_properties", {}).get("formula_shapes", [])),
        " ".join(model.get("cryptography", {}).get("primitives", [])),
        " ".join(model.get("cryptography", {}).get("builtins", [])),
        " ".join(model.get("threat_model", {}).get("models", [])),
        " ".join(model.get("threat_model", {}).get("reveal_capabilities", [])),
        str(model.get("variant", {}).get("type", "")),
        " ".join(str(item) for item in governance.get("proof_strategies", [])),
        " ".join(str(item) for item in governance.get("attack_patterns", [])),
        " ".join(str(item) for item in governance.get("repair_patterns", [])),
    ])


def build_model_level_index(repository_root: Path, output_path: Path | None = None) -> dict[str, Any]:
    root = repository_root.resolve()
    active = root / "knowledge_base/active"
    governance_root = root / "knowledge_base/governance"
    governance = KnowledgeGovernanceIndex(governance_root)
    output = (output_path or governance_root / "model_level.sqlite3").resolve()
    manifest_path = output.with_name("model_level_manifest.json")
    models = [json.loads(line) for line in (active / "models.jsonl").read_text(encoding="utf-8").splitlines() if line]
    chunk_by_source: dict[str, list[dict[str, Any]]] = {}
    with sqlite3.connect(active / "tamarin_rag.sqlite3") as source_db:
        source_db.row_factory = sqlite3.Row
        for row in source_db.execute("SELECT metadata_json FROM chunks ORDER BY chunk_id"):
            item = json.loads(row["metadata_json"])
            chunk_by_source.setdefault(str(item["source_path"]).replace("\\", "/"), []).append(item)

    if output.exists():
        output.unlink()
    connection = sqlite3.connect(output)
    try:
        connection.executescript("""
            PRAGMA journal_mode=DELETE;
            PRAGMA synchronous=FULL;
            CREATE TABLE models (
                model_id TEXT PRIMARY KEY,
                source_path TEXT NOT NULL,
                source_repository TEXT NOT NULL,
                source_family TEXT NOT NULL,
                protocol_family TEXT NOT NULL,
                variant_type TEXT NOT NULL,
                semantic_fingerprint TEXT NOT NULL,
                protocol_family_fingerprint TEXT NOT NULL,
                message_flow_fingerprint TEXT NOT NULL,
                security_property_fingerprint TEXT NOT NULL,
                equational_theory_fingerprint TEXT NOT NULL,
                trust_tier TEXT NOT NULL,
                metadata_json TEXT NOT NULL
            );
            CREATE VIRTUAL TABLE models_fts USING fts5(model_id UNINDEXED, search_text, tokenize='unicode61');
            CREATE TABLE model_chunks (
                model_id TEXT NOT NULL,
                chunk_id TEXT NOT NULL,
                kind TEXT NOT NULL,
                normalized_sha256 TEXT NOT NULL,
                metadata_json TEXT NOT NULL,
                PRIMARY KEY(model_id, chunk_id)
            );
            CREATE INDEX model_chunks_model ON model_chunks(model_id);
            CREATE INDEX models_source ON models(source_repository);
            CREATE INDEX models_semantic ON models(semantic_fingerprint);
        """)
        authorized = 0
        chunk_links = 0
        for model in sorted(models, key=lambda row: str(row["model_id"])):
            document = governance.by_id.get(f"model:{model['model_id']}")
            if document is None or "generation" not in document.get("allowed_capabilities", []):
                continue
            authorized += 1
            fps = _model_fingerprints(model)
            metadata = {**model, "model_fingerprints": fps, "governance": document}
            connection.execute(
                "INSERT INTO models VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    model["model_id"], model["source_path"], document["source_repository"],
                    model.get("source", {}).get("family", "unknown"), document["protocol_family"],
                    model.get("variant", {}).get("type", "unknown"), document["semantic_fingerprint"],
                    fps["protocol_family_fingerprint"], fps["message_flow_fingerprint"],
                    fps["security_property_fingerprint"], fps["equational_theory_fingerprint"],
                    document["trust_tier"], canonical_json(metadata),
                ),
            )
            connection.execute("INSERT INTO models_fts VALUES (?,?)", (model["model_id"], _search_text(model, document)))
            for chunk in chunk_by_source.get(str(model["source_path"]).replace("\\", "/"), []):
                connection.execute(
                    "INSERT INTO model_chunks VALUES (?,?,?,?,?)",
                    (model["model_id"], chunk["chunk_id"], chunk.get("kind", "document"),
                     chunk.get("normalized_sha256", ""), canonical_json(chunk)),
                )
                chunk_links += 1
        connection.commit()
        connection.execute("VACUUM")
    finally:
        connection.close()
    index_sha = sha256_file(output)
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "build_contract": "sylph-tr.model-level-index/2.0",
        "sqlite_runtime": sqlite3.sqlite_version,
        "logical_content_sha256": logical_index_sha256(output),
        "method": "governed_model_candidate_then_structural_rerank_then_section_and_chunk_selection",
        "model_count": authorized,
        "model_chunk_link_count": chunk_links,
        "governance_corpus_hash": governance.corpus_hash,
        "input_sha256": {
            "models_jsonl": sha256_file(active / "models.jsonl"),
            "chunks_sqlite3": sha256_file(active / "tamarin_rag.sqlite3"),
            "governance_manifest": sha256_file(governance_root / "manifest.json"),
            "governance_documents": sha256_file(governance_root / "documents.jsonl"),
        },
        "index_sha256": index_sha,
    }
    manifest["manifest_sha256"] = sha256_text(canonical_json(manifest))
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return manifest


def _fts_query(query: str) -> str:
    terms = list(dict.fromkeys(token for token in _tokens(query) if len(token) > 1))[:48]
    return " OR ".join('"' + term.replace('"', '""') + '"' for term in terms)


def _query_features(query: str) -> dict[str, set[str]]:
    lowered = query.lower()
    return {
        "families": {name for name, terms in FAMILY_TERMS.items() if any(term in lowered for term in terms)},
        "properties": {name for name, terms in PROPERTY_TERMS.items() if any(term in lowered for term in terms)},
        "variants": {name for name, terms in VARIANT_TERMS.items() if any(term in lowered for term in terms)},
        "tokens": set(_tokens(query)),
    }


def _overlap(query: set[str], values: Iterable[Any]) -> float:
    tokens = set(_tokens(" ".join(str(value) for value in values)))
    return len(query.intersection(tokens)) / math.sqrt(max(1, len(tokens)))


class ModelLevelIndex:
    """Runtime model-first index with deterministic counterfactual controls."""

    def __init__(self, repository_root: Path, *, data_root: Path | None = None) -> None:
        self.root = (data_root or repository_root).resolve()
        self.governance = KnowledgeGovernanceIndex(self.root / "knowledge_base/governance")
        self.path = self.root / "knowledge_base/governance/model_level.sqlite3"
        manifest_path = self.root / "knowledge_base/governance/model_level_manifest.json"
        self.manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest_hash = self.manifest.get("manifest_sha256")
        payload = {key: value for key, value in self.manifest.items() if key != "manifest_sha256"}
        if manifest_hash != sha256_text(canonical_json(payload)):
            raise ValueError("model-level manifest hash mismatch")
        if self.manifest.get("governance_corpus_hash") != self.governance.corpus_hash:
            raise ValueError("model-level index governance corpus mismatch")
        if sha256_file(self.path) != self.manifest.get("index_sha256"):
            raise ValueError("model-level SQLite hash mismatch")
        expected = self.manifest.get("input_sha256", {})
        actual_paths = {
            "models_jsonl": self.root / "knowledge_base/active/models.jsonl",
            "chunks_sqlite3": self.root / "knowledge_base/active/tamarin_rag.sqlite3",
            "governance_manifest": self.root / "knowledge_base/governance/manifest.json",
            "governance_documents": self.root / "knowledge_base/governance/documents.jsonl",
        }
        for name, digest in expected.items():
            if name not in actual_paths or sha256_file(actual_paths[name]) != digest:
                raise ValueError(f"model-level input hash mismatch: {name}")

    def stats(self) -> dict[str, Any]:
        return dict(self.manifest)

    def retrieve(
        self,
        query: str,
        *,
        top_models: int = 12,
        max_total_hits: int = 12,
        max_chunks_per_model: int = 2,
        context_token_budget: int = 6_000,
        source_diversity: bool = True,
        max_models_per_source: int = 2,
        model_level_enabled: bool = True,
    ) -> dict[str, Any]:
        if not model_level_enabled:
            return {"enabled": False, "model_candidates": [], "hits": [], "context_tokens": 0}
        features = _query_features(query)
        match = _fts_query(query)
        query_normalization = {"strategy": "original", "original_query_sha256": sha256_text(query)}
        with sqlite3.connect(self.path) as connection:
            connection.row_factory = sqlite3.Row
            if match:
                rows = connection.execute(
                    """SELECT m.*, bm25(models_fts,0.0,1.0) AS lexical
                       FROM models_fts JOIN models m USING(model_id)
                       WHERE models_fts MATCH ? ORDER BY lexical LIMIT 400""", (match,),
                ).fetchall()
            else:
                rows = connection.execute("SELECT m.*, 0.0 AS lexical FROM models m LIMIT 400").fetchall()
            if not rows and re.search(r"[\u3400-\u9fff]", query):
                # Preserve the original route. A controlled bilingual lexicon
                # supplies a fallback only when the raw FTS query is empty;
                # a selected property template never controls this channel.
                from .crypto_lexical import analyzer_identity, tokens
                translated = " ".join(dict.fromkeys(term for term in tokens(query) if term.isascii()))
                fallback = _fts_query(translated)
                if fallback:
                    rows = connection.execute(
                        """SELECT m.*, bm25(models_fts,0.0,1.0) AS lexical
                           FROM models_fts JOIN models m USING(model_id)
                           WHERE models_fts MATCH ? ORDER BY lexical LIMIT 400""", (fallback,),
                    ).fetchall()
                    query_normalization.update(strategy="empty_raw_then_bilingual_lexicon",
                        fallback_query_sha256=sha256_text(translated), analyzer=analyzer_identity())
            scored: list[tuple[float, dict[str, Any]]] = []
            for row in rows:
                model = json.loads(row["metadata_json"])
                document = model["governance"]
                if "generation" not in document.get("allowed_capabilities", []):
                    continue
                protocol = model.get("protocol", {})
                security = model.get("security_properties", {})
                variant = str(model.get("variant", {}).get("type", "unknown"))
                family = str(protocol.get("archetype", ""))
                score = -float(row["lexical"] or 0.0)
                score += 8.0 if family in features["families"] else 0.0
                score += 5.0 * len(features["properties"].intersection(set(_tokens(" ".join(security.get("labels", []))))))
                score += 4.0 if features["variants"] and any(item in variant for item in features["variants"]) else 0.0
                score += 2.5 * _overlap(features["tokens"], security.get("labels", []))
                score += 2.0 * _overlap(features["tokens"], model.get("cryptography", {}).get("primitives", []))
                score += 1.5 * _overlap(features["tokens"], model.get("threat_model", {}).get("reveal_capabilities", []))
                score += {"T1_analyzed_reference": 2.0, "T2_trusted_unreproduced": 1.0}.get(document["trust_tier"], 0.0)
                model["model_retrieval"] = {
                    "lexical_score": round(-float(row["lexical"] or 0.0), 6),
                    "rerank_score": round(score, 6),
                    "matched_family": family in features["families"],
                    "query_features": {key: sorted(value) for key, value in features.items() if key != "tokens"},
                }
                scored.append((score, model))
            scored.sort(key=lambda pair: (-pair[0], pair[1]["model_id"]))
            selected_models: list[dict[str, Any]] = []
            per_source: Counter[str] = Counter()
            seen_semantic: set[str] = set()
            diversity_rejections = 0
            duplicate_rejections = 0
            for _, model in scored:
                source = model["governance"]["source_repository"]
                semantic = model["governance"]["semantic_fingerprint"]
                if semantic in seen_semantic:
                    duplicate_rejections += 1
                    continue
                if source_diversity and per_source[source] >= max_models_per_source:
                    diversity_rejections += 1
                    continue
                selected_models.append(model)
                per_source[source] += 1
                seen_semantic.add(semantic)
                if len(selected_models) >= max(1, min(top_models, 50)):
                    break

            query_tokens = features["tokens"]
            hit_rows: list[tuple[float, dict[str, Any], dict[str, Any]]] = []
            for model_rank, model in enumerate(selected_models, 1):
                rows_for_model = connection.execute(
                    "SELECT metadata_json FROM model_chunks WHERE model_id=?", (model["model_id"],),
                ).fetchall()
                for chunk_row in rows_for_model:
                    chunk = json.loads(chunk_row["metadata_json"])
                    overlap = _overlap(query_tokens, [chunk.get("title", ""), chunk.get("text", ""), *chunk.get("property_labels", [])])
                    kind_bonus = {"complete_model": 3.0, "lemma": 2.5, "restriction": 1.5, "rule": 1.0, "equational_theory": 1.5}.get(chunk.get("kind"), 0.0)
                    score = model["model_retrieval"]["rerank_score"] + overlap + kind_bonus - 0.1 * model_rank
                    hit_rows.append((score, model, chunk))

        hit_rows.sort(key=lambda item: (-item[0], item[2]["chunk_id"]))
        hits: list[dict[str, Any]] = []
        per_model_chunks: Counter[str] = Counter()
        seen_chunk_fingerprints: set[str] = set()
        token_count = 0
        for score, model, chunk in hit_rows:
            model_id = str(model["model_id"])
            if per_model_chunks[model_id] >= max(1, max_chunks_per_model):
                continue
            fingerprint = str(chunk.get("normalized_sha256") or hashlib.sha256(str(chunk.get("text", "")).encode()).hexdigest())
            if fingerprint in seen_chunk_fingerprints:
                continue
            governed = self.governance.govern_hit(chunk)
            if governed is None:
                continue
            estimated = max(1, len(_tokens(chunk.get("text", ""))))
            if token_count + estimated > max(128, context_token_budget):
                continue
            hits.append({
                **governed,
                "context_type": "code_example",
                "model_id": model_id,
                "model_rank": next(index for index, item in enumerate(selected_models, 1) if item["model_id"] == model_id),
                "model_first_score": round(score, 6),
                "model_fingerprints": model["model_fingerprints"],
                "variant_type": model.get("variant", {}).get("type", "unknown"),
                "estimated_tokens": estimated,
            })
            per_model_chunks[model_id] += 1
            seen_chunk_fingerprints.add(fingerprint)
            token_count += estimated
            if len(hits) >= max(1, max_total_hits):
                break
        return {
            "schema_version": SCHEMA_VERSION,
            "enabled": True,
            "query_sha256": sha256_text(query),
            "query_normalization": query_normalization,
            "model_candidates": [
                {
                    "model_id": model["model_id"], "source_path": model["source_path"],
                    "source_repository": model["governance"]["source_repository"],
                    "protocol_family": model["protocol"].get("archetype"),
                    "variant_type": model.get("variant", {}).get("type"),
                    "semantic_fingerprint": model["governance"]["semantic_fingerprint"],
                    "model_fingerprints": model["model_fingerprints"],
                    **model["model_retrieval"],
                }
                for model in selected_models
            ],
            "hits": hits,
            "context_tokens": token_count,
            "policy": {
                "generation_authorized_only": True,
                "source_diversity": source_diversity,
                "max_models_per_source": max_models_per_source,
                "max_chunks_per_model": max_chunks_per_model,
                "context_token_budget": context_token_budget,
                "cross_chunk_normalized_dedup": True,
            },
            "rejections": {
                "source_diversity": diversity_rejections,
                "semantic_duplicate": duplicate_rejections,
            },
        }


__all__ = ["ModelLevelIndex", "build_model_level_index"]
