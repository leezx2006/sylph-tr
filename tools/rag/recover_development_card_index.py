#!/usr/bin/env python3
"""Recover an explicitly pinned development index to an unused destination."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.hashing import canonical_sha256  # noqa: E402
from sylph_tr.rag.card_index_recovery import recover_development_card_index  # noqa: E402
from sylph_tr.rag.card_hierarchy_binding import index_hierarchy_reader_pins
from validate_reviewed_card_index import add_admission_arguments, load_checked  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    add_admission_arguments(parser)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--temporary-parent", type=Path)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    try:
        if args.namespace != "development":
            raise ValueError("recovery supports only development; formal rollback requires the accepted release workflow")
        if not all((args.expected_index_manifest_sha256,
                    args.expected_source_ledger_sha256,
                    args.expected_encoder_fingerprint_sha256)):
            raise ValueError("recovery requires explicit manifest, source ledger and encoder fingerprint SHA-256 pins")
        output = args.output_dir.resolve()
        if output.exists() or output.is_symlink():
            raise ValueError("recovery destination must be unused; existing material is preserved")
        if args.report is not None:
            report_path = args.report.resolve()
            if (report_path.exists() or report_path.is_relative_to(output)
                    or report_path.is_relative_to(args.index_dir.resolve())):
                raise ValueError("recovery report must be unused and outside the input and output indexes")
        snapshot, index = load_checked(args)
        with index:
            fingerprint = index.manifest["binding"]["encoder_fingerprint"]
            hierarchy_pins = index_hierarchy_reader_pins(index.manifest["binding"])
        catalog_sha = canonical_sha256(snapshot.catalog)

        def validate_inputs(path: Path) -> None:
            current_args = argparse.Namespace(**vars(args))
            current_args.index_dir = path
            current_snapshot, current_index = load_checked(current_args)
            with current_index:
                if canonical_sha256(current_snapshot.catalog) != catalog_sha:
                    raise ValueError("current recovery catalog changed from the pinned source")

        result = recover_development_card_index(source_dir=args.index_dir, output_dir=output,
            expected_manifest_sha256=args.expected_index_manifest_sha256,
            expected_catalog_sha256=catalog_sha,
            expected_source_ledger_sha256=args.expected_source_ledger_sha256,
            expected_encoder_fingerprint=fingerprint, temporary_parent=args.temporary_parent,
            validate_current_inputs=validate_inputs, **hierarchy_pins)
        if hierarchy_pins:
            result["knowledge_hierarchy_sha256"] = hierarchy_pins["expected_knowledge_hierarchy_sha256"]
            result["hierarchy_routing_sha256"] = hierarchy_pins["expected_hierarchy_routing_sha256"]
        result["current_source_and_views_revalidated"] = True
        result["expected_encoder_fingerprint_sha256"] = args.expected_encoder_fingerprint_sha256
        payload = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
        if args.report is not None:
            args.report.parent.mkdir(parents=True, exist_ok=True)
            with args.report.open("x", encoding="utf-8") as report:
                report.write(payload)
        print(payload, end="")
        return 0
    except (OSError, ValueError, KeyError, TypeError, RuntimeError) as exc:
        print(f"development card recovery rejected: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
