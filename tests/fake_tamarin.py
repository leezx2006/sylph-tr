#!/usr/bin/env python3
"""Bundled fake executable for testing the evaluator without Tamarin installed."""

from __future__ import annotations

import sys
from pathlib import Path


def main() -> int:
    if "--version" in sys.argv:
        print("tamarin-prover fake-1.0")
        return 0
    source_args = [arg for arg in sys.argv[1:] if not arg.startswith("-")]
    if not source_args:
        print("tool error: missing source", file=sys.stderr)
        return 3
    source = Path(source_args[0])
    text = source.read_text(encoding="utf-8")
    if "PARSE_ERROR" in text:
        print("parse error: unexpected token 'end'; expecting rule or lemma", file=sys.stderr)
        return 1
    if "WELLFORMED_ERROR" in text:
        print(
            "WARNING: the following wellformedness checks failed!\n\n"
            "Unbound variables\n=================\n"
            "rule `Broken' contains unbound variable x",
            file=sys.stderr,
        )
        return 1 if "--quit-on-warning" in sys.argv else 0
    if "TOOL_ERROR" in text:
        print("database backend failed", file=sys.stderr)
        return 3
    prove_args = [arg for arg in sys.argv[1:] if arg.startswith("--prove=")]
    if prove_args:
        lemma = prove_args[-1].split("=", 1)[1]
        if "EXECUTABILITY_UNKNOWN" in text:
            print(f"analyzed: {source.name}\nproof search completed without summary")
            return 0
        verdict = "falsified" if "EXECUTABILITY_FALSIFIED" in text else "verified"
        print(
            f"analyzed: {source.name}\n"
            "summary of summaries:\n"
            f"{lemma} (exists-trace): {verdict} (1 steps)"
        )
        return 0
    print(f"analyzed: {source.name}\nsummary of summaries: wellformed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
