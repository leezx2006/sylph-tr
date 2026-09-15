#!/usr/bin/env python3
"""Build the persisted semantic-vector channel used by hybrid RAG."""

from __future__ import annotations

import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.rag.semantic_vector import build_semantic_vector_index  # noqa: E402


def main() -> int:
    output_dir = ROOT / "knowledge_base" / "hybrid_retrieval"
    output_dir.mkdir(parents=True, exist_ok=True)
    manifest = build_semantic_vector_index(
        ROOT / "knowledge_base" / "active" / "models.jsonl",
        ROOT / "knowledge_base" / "security_property_templates" / "templates.jsonl",
        output_dir / "semantic_vectors.sqlite3",
    )
    (output_dir / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(json.dumps(manifest, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
