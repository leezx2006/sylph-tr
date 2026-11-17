#!/usr/bin/env python3
"""Bundled fake executable for testing the evaluator without Tamarin installed."""

from __future__ import annotations

import re
import sys
import time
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
    if "CHECK_TIMEOUT" in text and not any(
        arg.startswith("--prove=") for arg in sys.argv[1:]
    ):
        time.sleep(60)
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
        declaration = re.search(
            rf"(?im)^[ \t]*lemma[ \t]+{re.escape(lemma)}\b"
            rf"(?:\s*\[[^\]]*\])?\s*:\s*(exists-trace\b)?",
            text,
        )
        trace_quantifier = (
            "exists-trace"
            if declaration and declaration.group(1)
            else "all-traces"
        )
        if f"PROOF_TIMEOUT:{lemma}" in text:
            time.sleep(60)
        if (
            "EXECUTABILITY_UNKNOWN" in text
            or f"PROOF_UNKNOWN:{lemma}" in text
        ):
            print(f"analyzed: {source.name}\nproof search completed without summary")
            return 0
        falsified = (
            f"PROOF_FALSIFIED:{lemma}" in text
            or (
                "EXECUTABILITY_FALSIFIED" in text
                and trace_quantifier == "exists-trace"
            )
            or (
                lemma == "alice_authenticates_challenge"
                and "SendChallenge('Bob', 'Alice'" in text
            )
            or lemma == "SylphTR_PublishedValueNotKnown"
        )
        verdict = "falsified" if falsified else "verified"
        print(
            f"analyzed: {source.name}\n"
            "summary of summaries:\n"
            f"{lemma} ({trace_quantifier}): {verdict} (1 steps)"
        )
        return 0
    print(f"analyzed: {source.name}\nsummary of summaries: wellformed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
