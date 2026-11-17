"""Offline, bounded queries against one host-validated public card index."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Mapping

import numpy as np

from sylph_tr.rag.card_vector_index import CardVectorIndex, DIMENSIONS, card_encoder_fingerprint


class CardQueryTooLong(ValueError):
    """Public query cannot be encoded without silently truncating conditions."""


class CardIndexQueryEngine:
    """Encode only explicit public query text; index admission is caller-owned."""

    def __init__(self, index: CardVectorIndex, *, model_cache: Path,
                 encoder=None, token_count=None,
                 encoder_contract: Mapping[str, Any] | None = None,
                 threads: int = 1) -> None:
        if not isinstance(index, CardVectorIndex):
            raise ValueError("card query requires a validated card index")
        self.index = index
        self.model_cache = Path(model_cache)
        injected = [encoder is not None, token_count is not None, encoder_contract is not None]
        if any(injected) and not all(injected):
            raise ValueError("card query test encoder requires a complete contract")
        if not any(injected):
            from fastembed.common.preprocessor_utils import load_tokenizer
            from sylph_tr.rag.neural_vector import (
                RUNTIME_MODEL_NAME, _configured_text_embedding, _verify_cached_model_file,
            )

            model_file = _verify_cached_model_file(self.model_cache, required=True)
            assert model_file is not None
            encoder_contract = card_encoder_fingerprint(self.model_cache)
            tokenizer, _special = load_tokenizer(model_file.parent)
            tokenizer.no_truncation()
            tokenizer.no_padding()
            token_count = lambda text: len(tokenizer.encode(text).ids)
            os.environ.setdefault("HF_HUB_OFFLINE", "1")
            encoder = _configured_text_embedding()(
                model_name=RUNTIME_MODEL_NAME, cache_dir=str(self.model_cache),
                threads=max(1, threads), lazy_load=True, enable_cpu_mem_arena=False,
                specific_model_path=str(model_file.parent), local_files_only=True,
                providers=["CPUExecutionProvider"],
            )
        assert encoder is not None and token_count is not None and encoder_contract is not None
        self.fingerprint = dict(encoder_contract)
        if self.fingerprint != index.manifest["binding"]["encoder_fingerprint"]:
            raise ValueError("card query encoder fingerprint differs from the index")
        self._encoder = encoder
        self._token_count = token_count
        self._real_encoder = not any(injected)

    def _revalidate_encoder_contract(self) -> None:
        if self._real_encoder and card_encoder_fingerprint(self.model_cache) != self.fingerprint:
            raise ValueError("card query encoder execution contract changed; rebuild and restart required")

    def search(self, query: str, *, allowed_document_ids: set[str],
               limit: int = 10, min_score: float = 0.0) -> list[dict[str, Any]]:
        """Exact cosine ranking on the allowed IDs; reject implicit truncation."""
        if not isinstance(query, str) or not query.strip():
            raise ValueError("card query text must be nonempty")
        if not isinstance(allowed_document_ids, set):
            raise ValueError("card query requires an explicit allowed ID set")
        if not np.isfinite(min_score) or not -1.0 <= min_score <= 1.0:
            raise ValueError("card query minimum score must be finite cosine similarity")
        if not allowed_document_ids:
            return []
        self._revalidate_encoder_contract()
        token_total = self._token_count(query)
        bound = self.fingerprint.get("max_input_tokens")
        if type(bound) is not int or token_total > bound:
            raise CardQueryTooLong("card query exceeds the encoder token limit; split the public query")
        vector = np.asarray(list(self._encoder.embed([query], batch_size=1)), dtype="float32")
        if vector.shape != (1, DIMENSIONS) or not np.isfinite(vector).all():
            raise ValueError("card query encoder returned an invalid vector")
        self._revalidate_encoder_contract()
        return [hit for hit in self.index.search_vector(vector[0],
            allowed_document_ids=allowed_document_ids, limit=limit) if hit["score"] >= min_score]
