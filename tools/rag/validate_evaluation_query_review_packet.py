"""Validate an isolated multisource evaluation-query review packet.

This checks structural bindings and pending decisions. It does not attest an
independent reviewer, establish gold, or grant OOD/runtime eligibility.
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.hashing import canonical_sha256  # noqa: E402


MODULES = frozenset({"participants", "cryptography", "initial_trust", "interaction",
                     "state_and_threat", "goals"})
HEX_SHA256 = re.compile(r"[0-9a-f]{64}\Z")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def validate(draft_path: Path, worksheet_path: Path, ledger_paths: list[Path],
             *, errata_snapshot: Path | None = None) -> dict:
    draft = json.loads(draft_path.read_text(encoding="utf-8"))
    worksheet = json.loads(worksheet_path.read_text(encoding="utf-8"))
    errors: list[str] = []
    if draft.get("schema_version") != "sylph-tr.rag-unranked-multisource-query-drafts/1.0":
        errors.append("unsupported draft schema")
    if worksheet.get("schema_version") != "sylph-tr.rag-independent-query-review-worksheet/1.0":
        errors.append("unsupported worksheet schema")
    if draft.get("status") != "machine_authored_unranked_unadjudicated_not_gold":
        errors.append("draft is not an unadjudicated machine proposal")
    if worksheet.get("status") != "pending_independent_review_not_gold_or_frozen_spec":
        errors.append("worksheet is not pending independent review")
    if draft.get("strict_ood_eligible") is not False or draft.get("ranking_run_for_these_drafts") is not False:
        errors.append("draft claims OOD eligibility or ranking")
    if draft.get("split", "unassigned") != "unassigned":
        errors.append("draft split was assigned before independent review")
    for field in ("independent_reviewer_id", "frozen_split", "first_formal_ranking_at",
                  "release_allowed_document_ids_sha256"):
        if worksheet.get(field) is not None:
            errors.append(f"worksheet {field} is not pending")
    if worksheet.get("query_draft_file_sha256") != _sha256(draft_path):
        errors.append("worksheet draft hash mismatch")

    expected = draft.get("source_ledger_file_sha256_by_source")
    if not isinstance(expected, dict) or not expected or any(
        not isinstance(key, str) or not key or not isinstance(value, str)
        or HEX_SHA256.fullmatch(value) is None for key, value in expected.items()
    ):
        errors.append("invalid source ledger hash map")
        expected = {}
    if worksheet.get("source_ledger_file_sha256_by_source") != expected:
        errors.append("worksheet source ledger map mismatch")

    passages: set[str] = set()
    found_sources: set[str] = set()
    for path in ledger_paths:
        ledger = json.loads(path.read_text(encoding="utf-8"))
        if ledger.get("schema_version") != "sylph-tr.rag-source-ledger/1.0":
            errors.append(f"unsupported source ledger: {path}")
        if ledger.get("retrieval_admission_granted") is not False:
            errors.append(f"source admitted: {path}")
        sources = ledger.get("sources")
        if not isinstance(sources, list) or len(sources) != 1:
            errors.append(f"expected one source per ledger: {path}")
            continue
        source = sources[0]
        source_id = source.get("source_id")
        if not isinstance(source_id, str) or not source_id:
            errors.append(f"source ID missing: {path}")
            continue
        if source_id in found_sources:
            errors.append(f"duplicate source ID: {source_id}")
        found_sources.add(source_id)
        if expected.get(source_id) != _sha256(path):
            errors.append(f"source ledger hash mismatch: {source_id}")
        source_passages = source.get("passages")
        if not isinstance(source_passages, list) or not source_passages:
            errors.append(f"no source passages: {source_id}")
            continue
        for passage in source_passages:
            passage_id = passage.get("passage_id") if isinstance(passage, dict) else None
            if not isinstance(passage_id, str) or not passage_id:
                errors.append(f"blank source passage ID: {source_id}")
            elif passage_id in passages:
                errors.append(f"duplicate passage ID: {passage_id}")
            else:
                passages.add(passage_id)
    if found_sources != set(expected):
        errors.append("supplied source ledgers do not match the draft source set")

    errata = draft.get("errata_review")
    if errata is not None:
        if worksheet.get("errata_review") != errata:
            errors.append("worksheet errata binding mismatch")
        if errata_snapshot is None or errata.get("raw_html_sha256") != _sha256(errata_snapshot):
            errors.append("errata snapshot hash mismatch")

    queries = draft.get("queries")
    reviews = worksheet.get("queries")
    if not isinstance(queries, list) or not queries or not isinstance(reviews, list):
        errors.append("nonempty draft and worksheet queries required")
        queries, reviews = [], []
    if len(queries) != len(reviews):
        errors.append("draft and worksheet query counts differ")
    seen_ids: set[str] = set()
    module_counts: Counter[str] = Counter()
    for index, query in enumerate(queries):
        if not isinstance(query, dict):
            errors.append(f"query {index} is not an object")
            continue
        query_id = query.get("query_id")
        if not isinstance(query_id, str) or not query_id or query_id in seen_ids:
            errors.append(f"duplicate or blank query ID: {query_id}")
            continue
        seen_ids.add(query_id)
        module = query.get("module")
        module_counts[module] += 1
        if module not in MODULES:
            errors.append(f"invalid module: {query_id}")
        if any(key in query for key in ("answer_in_corpus", "relevant_document_ids",
                                         "applicable_document_ids", "gold")):
            errors.append(f"draft contains gold fields: {query_id}")
        text = query.get("query_text")
        if not isinstance(text, str) or not text.strip():
            errors.append(f"blank query text: {query_id}")
            continue
        refs = query.get("source_passage_ids")
        if not isinstance(refs, list) or not refs or any(
            not isinstance(ref, str) or ref not in passages for ref in refs
        ):
            errors.append(f"unregistered source passage: {query_id}: {refs}")
        if index >= len(reviews) or not isinstance(reviews[index], dict):
            errors.append(f"worksheet query missing: {query_id}")
            continue
        review = reviews[index]
        if review.get("query_id") != query_id or review.get("query_sha256") != canonical_sha256(text):
            errors.append(f"worksheet query identity mismatch: {query_id}")
        if review.get("module") != module or review.get("source_passage_ids") != refs:
            errors.append(f"worksheet query source/module mismatch: {query_id}")
        decision = review.get("decision")
        if review.get("decision_status") != "pending_independent_review" or not isinstance(
            decision, dict
        ) or not decision or any(value is not None for value in decision.values()):
            errors.append(f"filled decision or invalid pending state: {query_id}")
    if set(module_counts) != MODULES:
        errors.append("six-module coverage missing")

    return {
        "schema_version": "sylph-tr.rag-multisource-query-draft-validation/1.0",
        "ok": not errors,
        "draft_file_sha256": _sha256(draft_path),
        "worksheet_file_sha256": _sha256(worksheet_path),
        "query_count": len(queries),
        "module_counts": dict(module_counts),
        "source_count": len(found_sources),
        "bound_passage_count": len(passages),
        "decisions_complete": 0,
        "strict_ood_eligible": False,
        "errors": errors,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--draft", type=Path, required=True)
    parser.add_argument("--worksheet", type=Path, required=True)
    parser.add_argument("--ledger", type=Path, action="append", required=True)
    parser.add_argument("--errata-snapshot", type=Path)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--check", action="store_true", help="Compare an existing report without writing")
    args = parser.parse_args()
    report = validate(args.draft, args.worksheet, args.ledger,
                      errata_snapshot=args.errata_snapshot)
    target = args.report.resolve()
    if args.check:
        if json.loads(target.read_text(encoding="utf-8")) != report:
            raise ValueError("evaluation review packet report drifted")
    else:
        with target.open("x", encoding="utf-8") as stream:
            json.dump(report, stream, ensure_ascii=False, indent=2, allow_nan=False)
            stream.write("\n")
    print(json.dumps({"report": str(target), "report_sha256": _sha256(target),
                      "ok": report["ok"], "query_count": report["query_count"],
                      "errors": report["errors"]}, ensure_ascii=False))
    return 0 if report["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
