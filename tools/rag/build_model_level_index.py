#!/usr/bin/env python3
"""Build the governed model-first retrieval index."""

from __future__ import annotations

import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.rag.model_level import build_model_level_index  # noqa: E402


if __name__ == "__main__":
    print(json.dumps(build_model_level_index(ROOT), ensure_ascii=False, indent=2))
