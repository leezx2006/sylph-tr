#!/usr/bin/env python3
"""Run a loopback-only six-module host for a pinned, pre-acceptance RAG experiment."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.rag.actual_end_to_end_evaluation_host import (  # noqa: E402
    EvaluationApiServer, open_evaluation_runtime, validate_evaluation_host_binding,
)
from sylph_tr.runtime.api.server import _assert_server_source_matches_repository  # noqa: E402


def _token(path: Path) -> str:
    if not path.is_absolute() or path.is_symlink() or not path.is_file():
        raise ValueError("console token needs an existing direct absolute file")
    try:
        value = path.read_text(encoding="utf-8").strip()
    except UnicodeError as exc:
        raise ValueError("console token must be UTF-8") from exc
    if len(value) < 32 or any(character.isspace() for character in value):
        raise ValueError("console token must contain at least 32 non-space characters")
    return value


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-spec", type=Path, required=True)
    parser.add_argument("--expected-run-spec-sha256", required=True)
    parser.add_argument("--selected-config", type=Path, required=True)
    parser.add_argument("--expected-selected-config-sha256", required=True)
    parser.add_argument("--bm25-config", type=Path, required=True)
    parser.add_argument("--expected-bm25-config-sha256", required=True)
    parser.add_argument("--host-artifacts-root", type=Path, required=True)
    parser.add_argument("--arm", choices=("no_rag", "bm25", "selected"), required=True)
    parser.add_argument("--console-token-file", type=Path, required=True)
    parser.add_argument("--bind-host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8788)
    parser.add_argument("--tamarin")
    parser.add_argument("--preflight-only", action="store_true")
    args = parser.parse_args(argv)
    if not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")
    try:
        _assert_server_source_matches_repository(ROOT)
        for name in ("SYLPH_TR_REVIEWED_CARD_RUNTIME",
                     "SYLPH_TR_REVIEWED_CARD_ACCEPTANCE"):
            if os.environ.get(name, "").strip():
                raise ValueError("evaluation cannot inherit formal service activation environment")
            # A local .env must not convert this dedicated process into a
            # normal formally activated service while it is being constructed.
            os.environ.setdefault(name, "")
        binding = validate_evaluation_host_binding(
            run_spec_path=args.run_spec,
            expected_run_spec_sha256=args.expected_run_spec_sha256,
            selected_config_path=args.selected_config,
            expected_selected_config_sha256=args.expected_selected_config_sha256,
            bm25_config_path=args.bm25_config,
            expected_bm25_config_sha256=args.expected_bm25_config_sha256,
            host_artifacts_root=args.host_artifacts_root,
            arm=args.arm,
            bind_host=args.bind_host,
            console_token=_token(args.console_token_file),
        )
        report = {
            "schema_version": "sylph-tr.rag-evaluation-host-preflight/1.0",
            "status": "preflight_only_not_running" if args.preflight_only else
                      "local_evaluation_service_running",
            "run_spec_sha256": binding.run_spec_sha256,
            "arm": binding.arm,
            "bind_host": binding.bind_host,
            "formal_release_activated": False,
            "independent_freeze_verified": False,
        }
        if args.preflight_only:
            print(json.dumps(report, ensure_ascii=False), flush=True)
            return 0
        runtime = open_evaluation_runtime(binding, tamarin=args.tamarin)
        try:
            server = EvaluationApiServer((binding.bind_host, args.port), runtime)
        except BaseException:
            runtime.close()
            raise
        print(json.dumps(report, ensure_ascii=False), flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
        return 0
    except (OSError, UnicodeError, json.JSONDecodeError, TypeError,
            KeyError, RuntimeError, ValueError) as exc:
        parser.error(f"evaluation host rejected: {exc}")


if __name__ == "__main__":
    raise SystemExit(main())
