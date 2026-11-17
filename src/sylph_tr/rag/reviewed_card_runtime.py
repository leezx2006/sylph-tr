"""Host-owned configuration for an independently reviewed public-card release."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.card_index_admission import CardSnapshot, load_card_snapshot, open_card_index
from sylph_tr.rag.card_query import CardIndexQueryEngine
from sylph_tr.rag.card_vector_index import CardVectorIndex


CONFIG_SCHEMA = "sylph-tr.reviewed-card-runtime/1.0"
_FIELDS = {"schema_version", "backend", "release_path", "expected_release_sha256",
           "source_ledger_path", "expected_source_ledger_sha256", "revocations_path",
           "index_path", "expected_index_manifest_sha256", "model_cache_path",
           "expected_encoder_fingerprint_sha256", "layer1_query_revision",
           "query_analysis_revision", "document_analysis_revision", "candidate_limit",
           "delivery_token_budget", "min_dense_score", "fallback"}


def _path(value: Any, label: str) -> Path:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"reviewed card config {label} path is required")
    path = Path(value).expanduser().resolve()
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


@dataclass
class ReviewedCardRuntime:
    config: dict[str, Any]
    repository_root: Path
    snapshot: CardSnapshot
    index: CardVectorIndex | None
    query_engine: CardIndexQueryEngine | None
    config_path: Path
    config_sha256: str

    @property
    def backend(self) -> str:
        return self.config["backend"]

    def revalidate(self) -> None:
        """Reject post-start release, source, revocation or index mutation."""
        active_config = json.loads(self.config_path.read_text(encoding="utf-8"))
        if (canonical_sha256(active_config) != self.config_sha256
                or canonical_sha256(self.config) != self.config_sha256):
            raise ValueError("reviewed card host config changed during runtime; restart required")
        current = load_card_snapshot(namespace="formal",
            source_ledger=_path(self.config["source_ledger_path"], "source_ledger"),
            repository_root=self.repository_root,
            release_path=_path(self.config["release_path"], "release"),
            expected_release_sha256=self.config["expected_release_sha256"],
            expected_source_ledger_sha256=self.config["expected_source_ledger_sha256"],
            revoked_release_sha256=_revocations(_path(self.config["revocations_path"], "revocations")))
        if canonical_sha256(current.catalog) != canonical_sha256(self.snapshot.catalog):
            raise ValueError("reviewed card release changed during runtime")
        if self.index is not None:
            manifest_path = self.index.root / "manifest.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            if canonical_sha256(manifest) != self.config["expected_index_manifest_sha256"]:
                raise ValueError("reviewed card index manifest changed during runtime")
            from sylph_tr.rag.card_vector_index import _sha256

            if any(_sha256(self.index.root / name) != digest
                   for name, digest in self.index.manifest["artifacts_sha256"].items()):
                raise ValueError("reviewed card index artifact changed during runtime")

    def close(self) -> None:
        if self.index is not None:
            self.index.close()


def load_reviewed_card_runtime(config_path: Path, *, repository_root: Path) -> ReviewedCardRuntime:
    config_path = Path(config_path).resolve()
    config = json.loads(config_path.read_text(encoding="utf-8"))
    if not isinstance(config, dict) or set(config) != _FIELDS or config.get("schema_version") != CONFIG_SCHEMA:
        raise ValueError("reviewed card runtime config schema is invalid")
    backend = config["backend"]
    if backend not in {"bm25", "dense", "bm25_dense_rrf"}:
        raise ValueError("reviewed card backend is unsupported")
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
    if backend != "bm25":
        index = open_card_index(snapshot=snapshot, namespace="formal",
            index_dir=_path(config["index_path"], "index"),
            model_cache=_path(config["model_cache_path"], "model_cache"),
            expected_index_manifest_sha256=config["expected_index_manifest_sha256"],
            expected_encoder_fingerprint_sha256=config["expected_encoder_fingerprint_sha256"])
        try:
            engine = CardIndexQueryEngine(index,
                model_cache=_path(config["model_cache_path"], "model_cache"), threads=1)
        except BaseException:
            index.close()
            raise
    return ReviewedCardRuntime(config, Path(repository_root).resolve(), snapshot, index, engine,
                               config_path, canonical_sha256(config))
