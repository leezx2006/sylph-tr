#!/usr/bin/env python3
"""Emit deterministic compiler fixtures used by the real-Tamarin acceptance run."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sylph_tr.generation import compile_protocol_dsl
from tests.test_protocol_dsl import challenge_response, encrypted_protocol


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)

    fixtures = {
        "challenge_response": challenge_response(),
        "symmetric": encrypted_protocol("symmetric"),
        "public_key": encrypted_protocol("public_key"),
        "signature": encrypted_protocol("signature"),
    }
    manifest: list[dict[str, object]] = []
    for name, dsl in fixtures.items():
        compiled = compile_protocol_dsl(dsl)
        source_path = args.output_dir / f"{name}.spthy"
        source_path.write_text(compiled["model_spthy"], encoding="utf-8", newline="\n")
        manifest.append(
            {
                "name": name,
                "source": source_path.name,
                "source_sha256": compiled["model_sha256"],
                "dsl_sha256": compiled["protocol_dsl_sha256"],
                "compiler_binding": compiled["compiler_report"]["artifact_binding"],
                "lemmas": [row["id"] for row in dsl["security_properties"]],
            }
        )
    (args.output_dir / "manifest.json").write_text(
        json.dumps({"fixtures": manifest}, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(json.dumps({"output_dir": str(args.output_dir), "fixtures": manifest}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
