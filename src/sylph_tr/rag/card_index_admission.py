"""Host-side admission for a reviewed release and its dedicated card index."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any, Mapping

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.benchmark_rag_isolation import (
    filter_public_documents, resolve_benchmark_rag_policy, resolve_public_rag_policy,
)
from sylph_tr.rag.card_encoding_view import project_card_encoding_views
from sylph_tr.rag.card_vector_index import CardVectorIndex, card_encoder_fingerprint
from sylph_tr.rag.knowledge_release import (ReviewedPublicRelease,
    RELEASE_SCHEMA_V2, load_reviewed_public_release)
from sylph_tr.rag.source_ledger import validate_card_source_bindings, verify_source_ledger


@dataclass
class CardSnapshot:
    catalog: dict[str, Any]
    release: ReviewedPublicRelease | None
    source_ledger_sha256: str

    @property
    def documents(self) -> list[dict[str, Any]]:
        return self.catalog["documents"]

    def allowed_documents(self, task_id: str | None = None) -> list[dict[str, Any]]:
        if self.release is None:
            if task_id is not None:
                raise ValueError("development catalog has no formal host task policy")
            return self.documents
        if not task_id:
            raise ValueError("formal card query requires a host task ID")
        policy = (resolve_public_rag_policy(host_manifest=self.release.manifest)
                  if task_id == "ordinary" else
                  resolve_benchmark_rag_policy(task_id, host_manifest=self.release.manifest))
        allowed, _blocked = filter_public_documents(self.documents, policy)
        return allowed


def load_card_snapshot(*, namespace: str, source_ledger: Path, repository_root: Path,
                       catalog_path: Path | None = None, release_path: Path | None = None,
                       expected_release_sha256: str | None = None,
                       expected_source_ledger_sha256: str | None = None,
                       revoked_release_sha256: tuple[str, ...] = ()) -> CardSnapshot:
    if namespace not in {"development", "formal"}:
        raise ValueError("unknown card namespace")
    report = verify_source_ledger(source_ledger, root=repository_root)
    if not report["ok"]:
        raise ValueError("card source ledger path, raw hash or passage differs")
    ledger = json.loads(Path(source_ledger).read_text(encoding="utf-8"))
    ledger_sha = canonical_sha256(ledger)
    if expected_source_ledger_sha256 is not None and ledger_sha != expected_source_ledger_sha256:
        raise ValueError("card source ledger differs from host pin")
    release = None
    if namespace == "formal":
        if (catalog_path is not None or release_path is None or not expected_release_sha256
                or not expected_source_ledger_sha256):
            raise ValueError("formal cards require release and source pins, not a development catalog")
        release = load_reviewed_public_release(release_path,
            expected_release_sha256=expected_release_sha256,
            revoked_release_sha256=revoked_release_sha256)
        if json.loads(Path(release_path).read_text(encoding="utf-8")).get("schema_version") != RELEASE_SCHEMA_V2:
            raise ValueError("new formal card index requires release 2.0 with per-claim reviews")
        catalog = {"documents": release.documents, "source_ledger_sha256": ledger_sha,
                   "reviewed_release_sha256": release.release_sha256}
    else:
        if catalog_path is None or release_path is not None or expected_release_sha256 is not None:
            raise ValueError("development cards require only a pending development catalog")
        catalog = json.loads(Path(catalog_path).read_text(encoding="utf-8"))
        if (catalog.get("status") != "analyst_development_pending_independent_review"
                or catalog.get("runtime_admission_granted") is not False
                or catalog.get("source_ledger_sha256") != ledger_sha):
            raise ValueError("development catalog admission status or ledger differs")
    bindings = validate_card_source_bindings(catalog["documents"], ledger)
    if not bindings["ok"]:
        raise ValueError("card source passage binding differs")
    return CardSnapshot(catalog, release, ledger_sha)


def open_card_index(*, snapshot: CardSnapshot, namespace: str, index_dir: Path,
                    model_cache: Path, expected_index_manifest_sha256: str | None = None,
                    expected_encoder_fingerprint_sha256: str | None = None,
                    validate_views: bool = True) -> CardVectorIndex:
    if namespace == "formal" and (snapshot.release is None or not expected_index_manifest_sha256
                                  or not expected_encoder_fingerprint_sha256):
        raise ValueError("formal card index needs release, manifest and encoder host pins")
    fingerprint = card_encoder_fingerprint(model_cache)
    if (expected_encoder_fingerprint_sha256 is not None
            and canonical_sha256(fingerprint) != expected_encoder_fingerprint_sha256):
        raise ValueError("card encoder differs from host fingerprint pin")
    index = CardVectorIndex(index_dir, expected_catalog_sha256=canonical_sha256(snapshot.catalog),
        expected_encoder_fingerprint=fingerprint, require_formal=namespace == "formal",
        expected_release_sha256=snapshot.release.release_sha256 if snapshot.release else None,
        expected_manifest_sha256=expected_index_manifest_sha256,
        expected_source_ledger_sha256=snapshot.source_ledger_sha256)
    try:
        if validate_views:
            from fastembed.common.preprocessor_utils import load_tokenizer
            from sylph_tr.rag.neural_vector import _verify_cached_model_file

            model_file = _verify_cached_model_file(model_cache, required=True)
            assert model_file is not None
            tokenizer, _special = load_tokenizer(model_file.parent)
            tokenizer.no_truncation()
            tokenizer.no_padding()
            token_count = lambda text: len(tokenizer.encode(text).ids)
            expected = []
            for card in snapshot.documents:
                card_sha = canonical_sha256(card)
                for view in project_card_encoding_views(card, token_count=token_count,
                    max_tokens=fingerprint["max_input_tokens"]):
                    expected.append((card["document_id"], view["view_id"],
                                     view["text_sha256"], view["token_count"], card_sha))
            stored = [(row["document_id"], row["view_id"], row["text_sha256"],
                       row["token_count"], row["card_sha256"]) for row in index.rows]
            if stored != expected:
                raise ValueError("card index views differ from current source-bound catalog")
        return index
    except BaseException:
        index.close()
        raise
