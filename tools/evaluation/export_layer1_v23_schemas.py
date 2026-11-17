"""Export the opt-in source-logic schemas without changing older contracts."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.requirements.layer1_extraction import anchored_extraction_schema
from sylph_tr.requirements.layer1_schema import STRUCTURE_VERSION_12, structure_schema


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=ROOT / "docs/contracts")
    args = parser.parse_args()
    structure = structure_schema(version=STRUCTURE_VERSION_12)
    extraction = anchored_extraction_schema("sample source", revision="2.3")
    extraction["$defs"]["citation_id"] = {
        "type": "string", "pattern": "^source_[0-9]{4}$",
        "description": "Runtime replaces this with IDs from the current host source catalog.",
    }
    extraction["$comment"] = (
        "Static shape only. Production uses anchored_extraction_schema(original_source, revision=2.3) "
        "and compile_anchored_extraction. Logic alternatives quote source fragments and remain unselected."
    )
    args.output_dir.mkdir(parents=True, exist_ok=True)
    for name, value in (("layer1-structure-1.2.schema.json", structure),
                        ("layer1-extraction-2.3.schema.json", extraction)):
        path = args.output_dir / name
        if path.exists():
            raise FileExistsError(path)
        path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf8")
        print(path)


if __name__ == "__main__":
    main()
