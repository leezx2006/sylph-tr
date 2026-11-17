from __future__ import annotations

import importlib.util
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def _load():
    spec = importlib.util.spec_from_file_location(
        "direct_tamarin_dev", ROOT / "tools/research/run_direct_tamarin_development_v1.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_summary_parser_distinguishes_trace_quantifiers() -> None:
    module = _load()
    text = """
    honest_execution (exists-trace): verified (3 steps)
    authentication (all-traces): falsified - found trace
    secrecy (all-traces): verified (7 steps)
    """
    rows = [
        (match.group(1), match.group(2), match.group(3).lower())
        for match in module.SUMMARY_RE.finditer(text)
    ]
    assert rows == [
        ("honest_execution", "exists-trace", "verified"),
        ("authentication", "all-traces", "falsified"),
        ("secrecy", "all-traces", "verified"),
    ]
