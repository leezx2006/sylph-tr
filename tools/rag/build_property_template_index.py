#!/usr/bin/env python3
"""Rebuild only the derived property-template SQLite index."""

from __future__ import annotations

from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.rag.property_templates import (  # noqa: E402
    build_property_template_index,
    load_property_templates,
)


def main() -> int:
    library = ROOT / "knowledge_base" / "security_property_templates"
    templates = load_property_templates(library / "templates.jsonl")
    build_property_template_index(templates, library / "property_templates.sqlite3")
    print(f"rebuilt property template index with {len(templates)} templates")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
