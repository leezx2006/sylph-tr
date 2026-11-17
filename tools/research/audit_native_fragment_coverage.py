#!/usr/bin/env python3
"""Measure NativeFragment-v1 support and UNKNOWN reasons without filtering files."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import csv
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sylph_tr.adequacy.native_frontend import observe_native_fragment  # noqa: E402
from sylph_tr.adequacy.native_ir import canonical_hash  # noqa: E402


SCHEMA_VERSION = "sylph-tr.native-fragment-coverage/1.0"


def category(path: Path) -> str:
    posix = path.relative_to(ROOT).as_posix()
    if "paper-a-native-adequacy-pilot-v1" in posix:
        return "paper_a_frozen_pilot"
    if posix.startswith("third_party/tamarin-book/"):
        return "tamarin_book"
    if posix.startswith("benchmark/reproduction/tamarin/claude_generation/"):
        return "llm_claude_generation"
    if posix.startswith("benchmarks/sylph_tr_legacy/"):
        return "sylph_tr_legacy"
    if posix.startswith("artifacts/research/"):
        return "research_artifacts"
    return "other"


def audit(paths: list[Path]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for path in sorted(set(item.resolve() for item in paths)):
        raw = path.read_bytes()
        try:
            source = raw.decode("utf-8")
        except UnicodeDecodeError as error:
            rows.append(
                {
                    "path": path.relative_to(ROOT).as_posix(),
                    "category": category(path),
                    "source_sha256": hashlib.sha256(raw).hexdigest(),
                    "status": "unknown",
                    "supported": False,
                    "unknown_codes": ["native.include_encoding"],
                    "rules": 0,
                    "lemmas": 0,
                    "restrictions": 0,
                    "builtins": [],
                    "custom_equations": False,
                    "error": str(error),
                }
            )
            continue
        observation = observe_native_fragment(source)
        syntax = observation["syntax"]
        rows.append(
            {
                "path": path.relative_to(ROOT).as_posix(),
                "category": category(path),
                "source_sha256": hashlib.sha256(raw).hexdigest(),
                "status": observation["status"],
                "supported": observation["supported"],
                "unknown_codes": sorted({str(item.get("code")) for item in observation["diagnostics"]}),
                "rules": syntax["parsed_counts"]["rules"],
                "lemmas": syntax["parsed_counts"]["lemmas"],
                "restrictions": syntax["parsed_counts"]["restrictions"],
                "builtins": syntax["builtins"],
                "custom_equations": bool(syntax["equations"]),
                "ir_sha256": syntax["ir_sha256"],
                "observation_sha256": observation["observation_sha256"],
            }
        )
    by_category: dict[str, Any] = {}
    for name in sorted({row["category"] for row in rows}):
        selected = [row for row in rows if row["category"] == name]
        counts = Counter(code for row in selected for code in row["unknown_codes"])
        supported = sum(bool(row["supported"]) for row in selected)
        by_category[name] = {
            "total": len(selected),
            "supported": supported,
            "unknown": len(selected) - supported,
            "support_rate": supported / len(selected) if selected else None,
            "unknown_codes": dict(sorted(counts.items(), key=lambda item: (-item[1], item[0]))),
        }
    total_supported = sum(bool(row["supported"]) for row in rows)
    semantic_findings = sum(row["status"] == "fail" for row in rows)
    report = {
        "schema_version": SCHEMA_VERSION,
        "fragment_id": "NativeFragment-v1",
        "corpus_policy": "every discovered .spthy is retained; parse failures and unsupported features remain UNKNOWN",
        "measurement": "structural observer coverage only; certification support additionally requires a source-bound real-Tamarin front-end attestation",
        "total": len(rows),
        "supported": total_supported,
        "unknown": len(rows) - total_supported,
        "semantic_findings": semantic_findings,
        "support_rate": total_supported / len(rows) if rows else None,
        "by_category": by_category,
        "overall_unknown_codes": dict(sorted(Counter(code for row in rows for code in row["unknown_codes"]).items(), key=lambda item: (-item[1], item[0]))),
        "rows": rows,
        "limitations": [
        "structural surface coverage is not certification support or semantic adequacy recall",
            "no unsupported file is dropped or counted as a failure instead of UNKNOWN",
            "in-memory corpus audit does not resolve include closures; include-bearing sources require path-mode evaluation",
        ],
    }
    report["report_sha256"] = canonical_hash(report)
    return report


def write_report(report: dict[str, Any], output: Path) -> None:
    output.mkdir(parents=True, exist_ok=True)
    (output / "coverage-report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    fields = ["path", "category", "source_sha256", "status", "supported", "unknown_codes", "rules", "lemmas", "restrictions", "builtins", "custom_equations", "ir_sha256", "observation_sha256"]
    with (output / "coverage-rows.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for row in report["rows"]:
            writer.writerow({field: json.dumps(row.get(field), ensure_ascii=False) if isinstance(row.get(field), (list, dict)) else row.get(field) for field in fields})
    lines = [
        "# NativeFragment-v1 coverage audit",
        "",
        f"Artifact hash: `{report['report_sha256']}`",
        "",
        "No `.spthy` file was filtered. Unsupported or ambiguous constructs are counted as `UNKNOWN`. Supported here means structurally observed, not certification-supported; real Tamarin attestation is measured separately.",
        "",
        "| Corpus | Total | Supported | UNKNOWN | Support rate |",
        "|---|---:|---:|---:|---:|",
    ]
    for name, row in report["by_category"].items():
        lines.append(f"| {name} | {row['total']} | {row['supported']} | {row['unknown']} | {row['support_rate']:.1%} |")
    lines.extend(["", "## Overall UNKNOWN reasons", "", "| Code | Files |", "|---|---:|"])
    lines.extend(f"| `{code}` | {count} |" for code, count in report["overall_unknown_codes"].items())
    lines.extend(["", "## Interpretation boundary", "", "This is parser/observer surface coverage, not a claim that supported candidates are adequate or secure. A candidate still needs an independent contract and source-bound Tamarin proof evidence.", ""])
    (output / "coverage-report.md").write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", action="append", default=[], help="File or directory below the repository; repeatable")
    parser.add_argument("--output", default="artifacts/research/native-fragment-v1-coverage")
    args = parser.parse_args()
    paths: list[Path] = []
    if args.root:
        roots = [ROOT / item for item in args.root]
        for item in roots:
            paths.extend([item] if item.is_file() and item.suffix == ".spthy" else item.rglob("*.spthy"))
    else:
        # Match the repository's normal corpus boundary: respect ignore files
        # and avoid caches/download mirrors/tmp trees that duplicate theories.
        completed = subprocess.run(
            ["rg", "--files", "-g", "*.spthy"],
            cwd=ROOT,
            text=True,
            encoding="utf-8",
            capture_output=True,
            check=True,
        )
        paths = [ROOT / line for line in completed.stdout.splitlines() if line.strip()]
    report = audit(paths)
    write_report(report, ROOT / args.output)
    print(json.dumps({key: report[key] for key in ("total", "supported", "unknown", "support_rate", "report_sha256")}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
