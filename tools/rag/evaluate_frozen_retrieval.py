#!/usr/bin/env python3
"""Score externally pinned retrieval inputs; this command does not admit a release."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.rag.formal_retrieval_eval import evaluate_frozen_retrieval  # noqa: E402


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-spec", type=Path, required=True)
    parser.add_argument("--expected-run-spec-sha256", required=True)
    parser.add_argument("--gold", type=Path, required=True)
    parser.add_argument("--expected-gold-sha256", required=True)
    parser.add_argument("--results", type=Path, required=True)
    parser.add_argument("--expected-results-sha256", required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--acceptance-bundle", type=Path,
                        help="new file binding this report and the four-channel inputs")
    parser.add_argument("--selected-backend", choices=("bm25", "dense", "bm25_dense_rrf"),
                        help="host backend to assess when writing an acceptance bundle")
    args = parser.parse_args(argv)
    try:
        if args.report.exists():
            raise ValueError("report path already exists")
        if (args.acceptance_bundle is None) != (args.selected_backend is None):
            raise ValueError("acceptance bundle and selected backend must be supplied together")
        if args.acceptance_bundle is not None and (
                args.acceptance_bundle.exists()
                or args.acceptance_bundle.resolve() == args.report.resolve()):
            raise ValueError("acceptance bundle path must be new and distinct from the report")
        paths = {"run_spec": args.run_spec, "gold": args.gold,
                 "results": args.results}
        expected = {"run_spec": args.expected_run_spec_sha256,
                    "gold": args.expected_gold_sha256,
                    "results": args.expected_results_sha256}
        for name, path in paths.items():
            if _sha256(path) != expected[name]:
                raise ValueError(f"{name} file differs from externally supplied SHA-256")
        payloads = {name: json.loads(path.read_text(encoding="utf-8"))
                    for name, path in paths.items()}
        report = evaluate_frozen_retrieval(payloads["run_spec"], payloads["gold"],
                                           payloads["results"])
        report["input_files_sha256"] = expected
        report["evaluation_scope"] = "offline_scoring_only_not_release_admission"
        args.report.parent.mkdir(parents=True, exist_ok=True)
        with args.report.open("x", encoding="utf-8") as stream:
            json.dump(report, stream, ensure_ascii=False, indent=2, allow_nan=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        output = {"report": str(args.report), "sha256": _sha256(args.report),
                  "query_count": report["query_count"],
                  "formal_release_decision": report["formal_release_decision"]}
        if args.acceptance_bundle is not None:
            files = {name: {"path": str(path.resolve()), "sha256": expected[name]}
                     for name, path in paths.items()}
            files["report"] = {"path": str(args.report.resolve()),
                               "sha256": _sha256(args.report)}
            bundle = {"schema_version":
                      "sylph-tr.rag-frozen-retrieval-acceptance-evidence/1.0",
                      "selected_backend": args.selected_backend, "files": files}
            args.acceptance_bundle.parent.mkdir(parents=True, exist_ok=True)
            with args.acceptance_bundle.open("x", encoding="utf-8") as stream:
                json.dump(bundle, stream, ensure_ascii=False, indent=2)
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
            output["acceptance_bundle"] = str(args.acceptance_bundle)
            output["acceptance_bundle_sha256"] = _sha256(args.acceptance_bundle)
        print(json.dumps(output, ensure_ascii=False))
        return 0
    except (OSError, ValueError, KeyError, TypeError, UnicodeError) as exc:
        print(f"frozen retrieval scoring rejected: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
