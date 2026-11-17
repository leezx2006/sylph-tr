#!/usr/bin/env python3
"""Fail before service startup if Python resolves Sylph-TR outside this repository."""

from __future__ import annotations

import argparse
import importlib
import importlib.util
import json
from pathlib import Path
import sys


RUNTIME_MODULES = (
    "sylph_tr.runtime.providers.codex_cli_provider",
    "sylph_tr.rag.reviewed_card_runtime",
    "sylph_tr.generation.search.retrieval_search",
)


def verify_repository_import(repository_root: Path) -> dict[str, object]:
    root = repository_root.resolve()
    expected = (root / "src" / "sylph_tr").resolve()
    report: dict[str, object] = {
        "schema_version": "sylph-tr.repository-import-verification/1.0",
        "repository_root": str(root),
        "expected_package_root": str(expected),
        "python_executable": sys.executable,
        "package_root": None,
        "modules": {},
        "passed": False,
        "reason": None,
    }
    if not (expected / "__init__.py").is_file():
        report["reason"] = "repository_package_missing"
        return report

    spec = importlib.util.find_spec("sylph_tr")
    if spec is None or spec.origin is None:
        report["reason"] = "package_import_missing"
        return report
    package_root = Path(spec.origin).resolve().parent
    report["package_root"] = str(package_root)
    if package_root != expected:
        report["reason"] = "repository_package_path_mismatch"
        return report

    modules: dict[str, str] = {}
    try:
        for name in RUNTIME_MODULES:
            module = importlib.import_module(name)
            origin = Path(module.__file__).resolve()
            if not origin.is_relative_to(expected):
                report["reason"] = "runtime_module_path_mismatch"
                report["modules"] = {**modules, name: str(origin)}
                return report
            modules[name] = str(origin)
    except (ImportError, AttributeError, OSError) as exc:
        report["reason"] = "runtime_module_import_failed"
        report["error"] = f"{type(exc).__name__}: {exc}"
        report["modules"] = modules
        return report
    report["modules"] = modules
    report["passed"] = True
    report["reason"] = "repository_runtime_import_verified"
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository-root", type=Path, required=True)
    args = parser.parse_args(argv)
    report = verify_repository_import(args.repository_root)
    print(json.dumps(report, ensure_ascii=False))
    return 0 if report["passed"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
