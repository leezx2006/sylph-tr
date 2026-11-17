"""Offline, bounded queries against one host-validated public card index."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Mapping

import numpy as np
from sylph_tr.rag.card_encoding_view import VIEW_VERSION, validate_encoding_view_version

from sylph_tr.rag.card_vector_index import (CardVectorIndex, DIMENSIONS,
    card_encoder_fingerprint, validate_card_encoder_profile)


class CardQueryTooLong(ValueError):
    """Public query cannot be encoded without silently truncating conditions."""


class CardIndexQueryEngine:
    """Encode only explicit public query text; index admission is caller-owned."""

    def __init__(self, index: CardVectorIndex, *, model_cache: Path,
                 encoder=None, token_count=None,
                 encoder_contract: Mapping[str, Any] | None = None,
                 threads: int = 1, encoder_profile: str = 'minilm',
                 encoding_view_version: str = VIEW_VERSION) -> None:
        if not isinstance(index, CardVectorIndex):
            raise ValueError("card query requires a validated card index")
        self.index = index
        self._encoder_profile = validate_card_encoder_profile(encoder_profile)
        self._encoding_view_version = validate_encoding_view_version(encoding_view_version)
        view_options = {'encoding_view_version': encoding_view_version} if encoding_view_version != VIEW_VERSION else {}
        self.model_cache = Path(model_cache)
        self._closed = False
        self._encoder = None
        injected = [encoder is not None, token_count is not None, encoder_contract is not None]
        self._owns_encoder = not any(injected)
        if any(injected) and not all(injected):
            raise ValueError("card query test encoder requires a complete contract")
        if not any(injected):
            if index.manifest['binding']['encoder_fingerprint'].get('view_version') != encoding_view_version:
                raise ValueError('card query encoding view version differs from the index fingerprint')
            expected_model = ('intfloat/multilingual-e5-small' if encoder_profile == 'e5-small'
                else 'sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2')
            if index.manifest['binding']['encoder_fingerprint'].get('model') != expected_model:
                raise ValueError('card query encoder profile differs from the index fingerprint')
        if not any(injected) and encoder_profile == 'e5-small':
            from sylph_tr.rag.e5_encoder import E5CardEncoder
            encoder = E5CardEncoder(self.model_cache, mode='query', threads=threads, **view_options)
            encoder_contract = encoder.fingerprint
            token_count = encoder.count_tokens
        elif not any(injected):
            from fastembed.common.preprocessor_utils import load_tokenizer
            from sylph_tr.rag.neural_vector import (
                RUNTIME_MODEL_NAME, _configured_text_embedding, _verify_cached_model_file,
            )

            model_file = _verify_cached_model_file(self.model_cache, required=True)
            assert model_file is not None
            encoder_contract = card_encoder_fingerprint(self.model_cache, **view_options)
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
            if self._owns_encoder and callable(getattr(encoder, 'close', None)):
                encoder.close()
            raise ValueError("card query encoder fingerprint differs from the index")
        self._encoder = encoder
        self._token_count = token_count
        self._real_encoder = not any(injected)

    def revalidate_contract(self) -> dict[str, Any]:
        """Recheck current owned model assets and execution contract."""
        if self._closed:
            raise ValueError('card query engine is closed; restart required')
        if self._real_encoder and self._encoder_profile == 'e5-small':
            current = self._encoder.revalidate_contract()
        elif self._real_encoder:
            current = card_encoder_fingerprint(self.model_cache,
                **({'encoding_view_version': self._encoding_view_version} if self._encoding_view_version != VIEW_VERSION else {}))
        else:
            current = self.fingerprint
        if current != self.fingerprint:
            raise ValueError("card query encoder execution contract changed; rebuild and restart required")
        return dict(current)

    def _revalidate_encoder_contract(self) -> None:
        self.revalidate_contract()

    def close(self) -> None:
        self._closed = True
        if self._owns_encoder and callable(getattr(self._encoder, 'close', None)):
            self._encoder.close()

    def __enter__(self):
        self.revalidate_contract()
        return self

    def __exit__(self, *_args):
        self.close()

    def search(self, query: str, *, allowed_document_ids: set[str],
               limit: int = 10, min_score: float = 0.0) -> list[dict[str, Any]]:
        """Exact cosine ranking on the allowed IDs; reject implicit truncation."""
        if self._closed:
            raise ValueError('card query engine is closed; restart required')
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
