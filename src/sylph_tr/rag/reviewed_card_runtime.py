"""Host-owned configuration for an independently reviewed public-card release."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
from typing import Any

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.card_index_admission import CardSnapshot, load_card_snapshot, open_card_index
from sylph_tr.rag.card_query import CardIndexQueryEngine
from sylph_tr.rag.card_vector_index import CardVectorIndex
from sylph_tr.rag.card_encoding_view import VIEW_VERSION, validate_encoding_view_version
from sylph_tr.rag.release_switch import _validate_acceptance
from sylph_tr.rag.knowledge_hierarchy import KnowledgeHierarchySnapshot, load_knowledge_hierarchy, read_hierarchy_json
from sylph_tr.rag.knowledge_hierarchy_routing import validate_hierarchy_routing_config


LEGACY_CONFIG_SCHEMA = "sylph-tr.reviewed-card-runtime/1.0"
CONFIG_SCHEMA = "sylph-tr.reviewed-card-runtime/1.1"
HIERARCHICAL_CONFIG_SCHEMA = "sylph-tr.reviewed-card-runtime/1.2"
PROFILE_CONFIG_SCHEMA = "sylph-tr.reviewed-card-runtime/1.3"
VIEW_CONFIG_SCHEMA = "sylph-tr.reviewed-card-runtime/1.4"
_LEGACY_FIELDS = {"schema_version", "backend", "release_path", "expected_release_sha256",
           "source_ledger_path", "expected_source_ledger_sha256", "revocations_path",
           "index_path", "expected_index_manifest_sha256", "model_cache_path",
           "expected_encoder_fingerprint_sha256", "layer1_query_revision",
           "query_analysis_revision", "document_analysis_revision", "candidate_limit",
           "delivery_token_budget", "min_dense_score", "fallback"}
_FIELDS = _LEGACY_FIELDS | {"layer1_query_strategy"}
_HIERARCHICAL_FIELDS = _FIELDS | {"knowledge_hierarchy_path", "expected_knowledge_hierarchy_sha256",
    "knowledge_hierarchy_revocations_path", "knowledge_hierarchy_routing", "forbidden_source_ids"}
_PROFILE_FIELDS = _HIERARCHICAL_FIELDS | {'encoder_profile'}
_VIEW_FIELDS = _PROFILE_FIELDS | {'encoding_view_version'}


def _path(value: Any, label: str) -> Path:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"reviewed card config {label} path is required")
    path = Path(value)
    if not path.is_absolute():
        raise ValueError(f"reviewed card config {label} path must be absolute")
    path = path.resolve()
    if path.name == "blind-oracle.json":
        raise ValueError("hidden oracle is not a public-card configuration source")
    return path


def _revocations(path: Path) -> tuple[str, ...]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if (not isinstance(value, dict)
            or set(value) != {"schema_version", "revoked_release_sha256"}
            or value["schema_version"] != "sylph-tr.rag-revocations/1.0"
            or not isinstance(value["revoked_release_sha256"], list)):
        raise ValueError("reviewed card host revocation schema is invalid")
    return tuple(value["revoked_release_sha256"])


def _load_config_hierarchy(config, snapshot, repository_root):
    if config.get("schema_version") not in {HIERARCHICAL_CONFIG_SCHEMA, PROFILE_CONFIG_SCHEMA, VIEW_CONFIG_SCHEMA}:
        return None
    validate_hierarchy_routing_config(config["knowledge_hierarchy_routing"])
    value=read_hierarchy_json(_path(config["knowledge_hierarchy_revocations_path"],"hierarchy_revocations"))
    if (not isinstance(value,dict) or set(value)!={"schema_version","revoked_hierarchy_sha256"}
            or value["schema_version"]!="sylph-tr.knowledge-hierarchy-revocations/1.0"
            or not isinstance(value["revoked_hierarchy_sha256"],list)
            or any(not isinstance(v,str) for v in value["revoked_hierarchy_sha256"])
            or len(set(value["revoked_hierarchy_sha256"]))!=len(value["revoked_hierarchy_sha256"])):
        raise ValueError("hierarchy.revocations: exact host schema required")
    return load_knowledge_hierarchy(_path(config["knowledge_hierarchy_path"],"knowledge_hierarchy"),
        snapshot=snapshot,namespace="formal",repository_root=repository_root,
        source_ledger=_path(config["source_ledger_path"],"source_ledger"),
        expected_hierarchy_sha256=config["expected_knowledge_hierarchy_sha256"],
        forbidden_source_ids=config["forbidden_source_ids"],revoked_hierarchy_sha256=value["revoked_hierarchy_sha256"])


@dataclass
class ReviewedCardRuntime:
    config: dict[str, Any]
    repository_root: Path
    snapshot: CardSnapshot
    index: CardVectorIndex | None
    query_engine: CardIndexQueryEngine | None
    config_path: Path
    config_sha256: str
    acceptance_path: Path | None = None
    acceptance_sha256: str | None = None
    knowledge_hierarchy: KnowledgeHierarchySnapshot | None = None

    @property
    def backend(self) -> str:
        return self.config["backend"]

    def revalidate(self) -> None:
        """Reject post-start release, source, revocation, index or encoder mutation."""
        active_config = json.loads(self.config_path.read_text(encoding="utf-8"))
        if (canonical_sha256(active_config) != self.config_sha256
                or canonical_sha256(self.config) != self.config_sha256):
            raise ValueError("reviewed card host config changed during runtime; restart required")
        if self.acceptance_path is not None:
            acceptance_bytes = self.acceptance_path.read_bytes()
            if hashlib.sha256(acceptance_bytes).hexdigest() != self.acceptance_sha256:
                raise ValueError("reviewed card acceptance changed during runtime; restart required")
            _validate_acceptance(json.loads(acceptance_bytes), self.config)
        current = load_card_snapshot(namespace="formal",
            source_ledger=_path(self.config["source_ledger_path"], "source_ledger"),
            repository_root=self.repository_root,
            release_path=_path(self.config["release_path"], "release"),
            expected_release_sha256=self.config["expected_release_sha256"],
            expected_source_ledger_sha256=self.config["expected_source_ledger_sha256"],
            revoked_release_sha256=_revocations(_path(self.config["revocations_path"], "revocations")))
        if canonical_sha256(current.catalog) != canonical_sha256(self.snapshot.catalog):
            raise ValueError("reviewed card release changed during runtime")
        current_hierarchy=_load_config_hierarchy(self.config,current,self.repository_root)
        if current_hierarchy!=self.knowledge_hierarchy:
            raise ValueError("hierarchy.runtime: current classification differs from cached host snapshot")
        if self.index is not None:
            if current_hierarchy is not None:
                from sylph_tr.rag.card_hierarchy_binding import require_hierarchy_index
                require_hierarchy_index(self.index, knowledge_hierarchy=current_hierarchy,
                    hierarchy_routing=self.config["knowledge_hierarchy_routing"])
            from sylph_tr.rag.card_vector_index import card_encoder_fingerprint

            profile = self.config.get('encoder_profile', 'minilm')
            if profile == 'e5-small' and self.query_engine is not None:
                fingerprint = self.query_engine.revalidate_contract()
            else:
                fingerprint = card_encoder_fingerprint(_path(self.config["model_cache_path"], "model_cache"),
                    **({'encoder_profile': profile} if profile != 'minilm' else {}),
                    **({'encoding_view_version': self.config['encoding_view_version']} if self.config.get('encoding_view_version',VIEW_VERSION) != VIEW_VERSION else {}))
            if (canonical_sha256(fingerprint) != self.config["expected_encoder_fingerprint_sha256"]
                    or fingerprint != self.index.manifest["binding"]["encoder_fingerprint"]
                    or self.query_engine is None or fingerprint != self.query_engine.fingerprint):
                raise ValueError("reviewed card encoder execution contract changed during runtime; rebuild and restart required")
            manifest_path = self.index.root / "manifest.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            if canonical_sha256(manifest) != self.config["expected_index_manifest_sha256"]:
                raise ValueError("reviewed card index manifest changed during runtime")
            from sylph_tr.rag.card_vector_index import _sha256

            if any(_sha256(self.index.root / name) != digest
                   for name, digest in self.index.manifest["artifacts_sha256"].items()):
                raise ValueError("reviewed card index artifact changed during runtime")

    def close(self) -> None:
        if self.query_engine is not None and callable(getattr(self.query_engine, 'close', None)):
            self.query_engine.close()
        if self.index is not None:
            self.index.close()


def load_reviewed_card_runtime(config_path: Path, *, repository_root: Path,
                               acceptance_path: Path | None = None) -> ReviewedCardRuntime:
    config_path = Path(config_path)
    if not config_path.is_absolute():
        raise ValueError("reviewed card runtime config path must be absolute")
    config_path = config_path.resolve()
    config = json.loads(config_path.read_text(encoding="utf-8"))
    if (not isinstance(config, dict)
            or not ((config.get("schema_version") == CONFIG_SCHEMA and set(config) == _FIELDS)
                    or (config.get("schema_version") == HIERARCHICAL_CONFIG_SCHEMA
                        and set(config) == _HIERARCHICAL_FIELDS)
                    or (config.get('schema_version') == PROFILE_CONFIG_SCHEMA and set(config) == _PROFILE_FIELDS)
                    or (config.get('schema_version') == VIEW_CONFIG_SCHEMA and set(config) == _VIEW_FIELDS)
                    or (config.get("schema_version") == LEGACY_CONFIG_SCHEMA
                        and set(config) == _LEGACY_FIELDS))):
        raise ValueError("reviewed card runtime config schema is invalid")
    if config["schema_version"] in {HIERARCHICAL_CONFIG_SCHEMA, PROFILE_CONFIG_SCHEMA, VIEW_CONFIG_SCHEMA}:
        validate_hierarchy_routing_config(config["knowledge_hierarchy_routing"])
    acceptance_file = None
    acceptance_sha256 = None
    if acceptance_path is not None:
        acceptance_file = Path(acceptance_path)
        if not acceptance_file.is_absolute():
            raise ValueError("reviewed card acceptance path must be absolute")
        acceptance_file = acceptance_file.resolve()
        acceptance_bytes = acceptance_file.read_bytes()
        _validate_acceptance(json.loads(acceptance_bytes), config)
        acceptance_sha256 = hashlib.sha256(acceptance_bytes).hexdigest()
    backend = config["backend"]
    if backend not in {"bm25", "dense", "bm25_dense_rrf"}:
        raise ValueError("reviewed card backend is unsupported")
    profile = config.get('encoder_profile', 'minilm')
    if config['schema_version'] in {PROFILE_CONFIG_SCHEMA, VIEW_CONFIG_SCHEMA}:
        if backend == 'bm25':
            if profile is not None:
                raise ValueError('BM25-only config cannot select an encoder profile')
        else:
            from sylph_tr.rag.card_vector_index import validate_card_encoder_profile
            validate_card_encoder_profile(profile)
    view_version = config.get('encoding_view_version', VIEW_VERSION)
    if config['schema_version'] == VIEW_CONFIG_SCHEMA:
        if backend == 'bm25':
            if view_version is not None:
                raise ValueError('BM25-only config cannot select an encoding view version')
        else:
            validate_encoding_view_version(view_version)
    view_options = {'encoding_view_version': view_version} if backend != 'bm25' and view_version != VIEW_VERSION else {}
    query_strategy = config.get("layer1_query_strategy", "A")
    if (not isinstance(query_strategy, str) or query_strategy not in {"A", "B", "C", "D"}
            or query_strategy == "D" and config["layer1_query_revision"] in {"1.7", "1.8"}):
        raise ValueError("reviewed card query strategy is unsupported for the query revision")
    if (config["layer1_query_revision"] not in {"1.5", "1.6", "1.7", "1.8"}
            or config["query_analysis_revision"] not in {"1.0", "1.1"}
            or config["document_analysis_revision"] not in {"1.0", "1.1", "1.2"}
            or config["query_analysis_revision"] == "1.1"
               and config["layer1_query_revision"] not in {"1.7", "1.8"}):
        raise ValueError("reviewed card query or document revision is unsupported")
    if (type(config["candidate_limit"]) is not int or not 1 <= config["candidate_limit"] <= 64
            or type(config["delivery_token_budget"]) is not int
            or not 64 <= config["delivery_token_budget"] <= 16000
            or type(config["min_dense_score"]) not in {int, float}
            or not -1 <= config["min_dense_score"] <= 1
            or config["fallback"] not in {"error", "bm25_explicit"}):
        raise ValueError("reviewed card candidate, token, threshold or fallback configuration is invalid")
    if backend == "bm25" and (config["index_path"] is not None
                               or config["model_cache_path"] is not None
                               or config["expected_index_manifest_sha256"] is not None
                               or config["expected_encoder_fingerprint_sha256"] is not None):
        raise ValueError("BM25-only mode cannot depend on a vector index or model")
    snapshot = load_card_snapshot(namespace="formal",
        source_ledger=_path(config["source_ledger_path"], "source_ledger"),
        repository_root=Path(repository_root).resolve(),
        release_path=_path(config["release_path"], "release"),
        expected_release_sha256=config["expected_release_sha256"],
        expected_source_ledger_sha256=config["expected_source_ledger_sha256"],
        revoked_release_sha256=_revocations(_path(config["revocations_path"], "revocations")))
    index = None
    engine = None
    hierarchy=_load_config_hierarchy(config,snapshot,Path(repository_root).resolve())
    if backend != "bm25":
        index = open_card_index(snapshot=snapshot, namespace="formal",
            index_dir=_path(config["index_path"], "index"),
            model_cache=_path(config["model_cache_path"], "model_cache"),
            expected_index_manifest_sha256=config["expected_index_manifest_sha256"],
            expected_encoder_fingerprint_sha256=config["expected_encoder_fingerprint_sha256"],
            knowledge_hierarchy=hierarchy, hierarchy_routing=config.get("knowledge_hierarchy_routing"),
            **({'encoder_profile': profile} if profile != 'minilm' else {}), **view_options)
        try:
            engine = CardIndexQueryEngine(index,
                model_cache=_path(config["model_cache_path"], "model_cache"), threads=1,
                **({'encoder_profile': profile} if profile != 'minilm' else {}), **view_options)
        except BaseException:
            index.close()
            raise
    return ReviewedCardRuntime(config, Path(repository_root).resolve(), snapshot, index, engine,
                               config_path, canonical_sha256(config),
                               acceptance_file, acceptance_sha256,hierarchy)
