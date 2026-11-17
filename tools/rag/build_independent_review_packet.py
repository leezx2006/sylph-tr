#!/usr/bin/env python3
"""Export source-bound, unreviewed RAG card and query material for a human reviewer."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT.parent / "output" / "rag-build-implementation-20260928"
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.rag.independent_review_packet import (  # noqa: E402
    build_review_packet, build_source_rights_review_template,
    render_card_review_markdown, render_query_review_markdown,
    render_review_readme, render_source_review_markdown,
)
from sylph_tr.rag.source_ledger import (  # noqa: E402
    validate_card_source_bindings, verify_source_ledger,
)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _write_json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", type=Path,
                        default=ROOT / "knowledge_base/rag_cards/development/candidate-53.json")
    parser.add_argument("--source-ledger", type=Path,
                        default=ROOT / "knowledge_base/rag_sources/source_ledger_candidate-53.json")
    parser.add_argument("--claim-proposals", type=Path,
                        default=OUT / "review-machine-proposals-candidate-53.json")
    parser.add_argument("--queries", type=Path,
                        default=OUT / "evaluation/development-132-queries.json")
    parser.add_argument("--query-dossier", type=Path,
                        default=OUT / "evaluation/development-132-query-evidence-dossier.json")
    parser.add_argument("--repository-root", type=Path, default=ROOT)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.output_dir.exists():
            raise ValueError("review packet output directory already exists")
        input_paths = {"catalog": args.catalog, "source_ledger": args.source_ledger,
                       "claim_proposals": args.claim_proposals, "queries": args.queries,
                       "query_dossier": args.query_dossier}
        loaded = {name: json.loads(path.read_text(encoding="utf-8"))
                  for name, path in input_paths.items()}
        source_report = verify_source_ledger(args.source_ledger,
                                              root=args.repository_root)
        if not source_report["ok"]:
            raise ValueError("fixed source files or passages failed verification")
        binding_report = validate_card_source_bindings(
            loaded["catalog"]["documents"], loaded["source_ledger"])
        if not binding_report["ok"]:
            raise ValueError("candidate cards are not bound to the fixed sources")
        packet = build_review_packet(catalog=loaded["catalog"],
            ledger=loaded["source_ledger"],
            claim_proposals=loaded["claim_proposals"], queries=loaded["queries"],
            query_dossier=loaded["query_dossier"],
            repository_root=args.repository_root)
        args.output_dir.mkdir(parents=True, exist_ok=False)
        (args.output_dir / "cards").mkdir()
        _write_json(args.output_dir / "review-packet.json", packet)
        _write_json(args.output_dir / "source-verification.json", source_report)
        _write_json(args.output_dir / "card-source-bindings.json", binding_report)
        _write_json(args.output_dir / "source-rights-review-template.json",
                    build_source_rights_review_template(loaded["source_ledger"]))
        (args.output_dir / "README.md").write_text(
            render_review_readme(packet, include_source_rights_template=True), encoding="utf-8")
        (args.output_dir / "source-passages.md").write_text(
            render_source_review_markdown(packet), encoding="utf-8")
        (args.output_dir / "queries.md").write_text(
            render_query_review_markdown(packet), encoding="utf-8")
        passages = {row["passage_id"]: row for row in packet["passages"]}
        for index, card in enumerate(packet["cards"], 1):
            (args.output_dir / "cards" / f"card-{index:04d}.md").write_text(
                render_card_review_markdown(card, passages), encoding="utf-8")
        files = sorted(path for path in args.output_dir.rglob("*") if path.is_file())
        manifest = {"schema_version": "sylph-tr.rag-review-packet-files/1.0",
                    "authority": packet["authority"], "counts": packet["counts"],
                    "input_files_sha256": {name: _sha256(path)
                                           for name, path in input_paths.items()},
                    "files_sha256": {path.relative_to(args.output_dir).as_posix(): _sha256(path)
                                     for path in files}}
        _write_json(args.output_dir / "manifest.json", manifest)
        print(json.dumps({"output_dir": str(args.output_dir),
                          "counts": packet["counts"],
                          "manifest_sha256": _sha256(args.output_dir / "manifest.json"),
                          "authority": packet["authority"]}, ensure_ascii=False))
        return 0
    except (OSError, ValueError, KeyError, TypeError, UnicodeError) as exc:
        print(f"review packet rejected: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
