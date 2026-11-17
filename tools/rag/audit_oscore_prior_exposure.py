"""Record bounded OSCORE/EDHOC prior-exposure evidence for holdout review.

This tool reports literal and catalog evidence. It cannot certify protocol
family independence, source rights, runtime delivery, or gold labels.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


BENCHMARK_README = "benchmark/reproduction/upstream/AutoSM-c0fd243/README.md"
BENCHMARK_EDHOC = "benchmark/reproduction/upstream/AutoSM-c0fd243/benchmark/EDHOC.txt"
ACTIVE_MODELS = "knowledge_base/active/models.jsonl"
ACTIVE_CHUNKS = "knowledge_base/active/chunks.jsonl"
GOVERNANCE = "knowledge_base/governance/documents.jsonl"
SOURCE_ID = "rfc8613-evaluation-ood-candidate"


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _line_evidence(line: str, number: int) -> dict:
    return {"line": number, "line_sha256": hashlib.sha256(line.encode("utf-8")).hexdigest()}


def _literal_file(root: Path, relative: str, marker: str) -> dict:
    path = root / relative
    matches = [
        _line_evidence(line, number)
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
        if marker.casefold() in line.casefold()
    ]
    return {"path": relative, "file_sha256": _sha256(path), "marker": marker,
            "matches": matches}


def _related_catalog(root: Path, relative: str) -> dict:
    path = root / relative
    matches = []
    with path.open(encoding="utf-8") as stream:
        for number, raw_line in enumerate(stream, 1):
            if "edhoc" not in raw_line.casefold():
                continue
            record = json.loads(raw_line)
            source_path = record.get("source_path")
            if not isinstance(source_path, str) or "edhoc" not in source_path.casefold():
                continue
            match = {**_line_evidence(raw_line.rstrip("\r\n"), number),
                     "source_path": source_path}
            if relative == ACTIVE_MODELS:
                match["model_id"] = record.get("model_id")
                match["trusted_for_generation_recorded"] = record.get(
                    "retrieval", {}).get("trusted_for_generation")
            elif relative == ACTIVE_CHUNKS:
                match["chunk_id"] = record.get("chunk_id")
            else:
                match["document_id"] = record.get("document_id")
                match["governance_reasons"] = record.get("governance_reasons", [])
            matches.append(match)
    return {"path": relative, "file_sha256": _sha256(path), "matches": matches}


def build_report(repository_root: Path, candidate_ledger: Path, query_drafts: Path) -> dict:
    ledger = json.loads(candidate_ledger.read_text(encoding="utf-8"))
    sources = ledger.get("sources", [])
    if not any(row.get("source_id") == SOURCE_ID
               and row.get("protocol_family") == "oscore-coap" for row in sources):
        raise ValueError("candidate ledger does not identify the fixed OSCORE source")
    queries = json.loads(query_drafts.read_text(encoding="utf-8"))
    if queries.get("source_id") != SOURCE_ID:
        raise ValueError("query drafts do not identify the fixed OSCORE source")

    evidence = {
        "benchmark_listing": _literal_file(repository_root, BENCHMARK_README, "EDHOC"),
        "benchmark_oscore_reference": _literal_file(repository_root, BENCHMARK_EDHOC, "OSCORE"),
        "active_models": _related_catalog(repository_root, ACTIVE_MODELS),
        "active_chunks": _related_catalog(repository_root, ACTIVE_CHUNKS),
        "governance": _related_catalog(repository_root, GOVERNANCE),
    }
    counts = {
        "edhoc_benchmark_listing_lines": len(evidence["benchmark_listing"]["matches"]),
        "explicit_oscore_benchmark_lines": len(evidence["benchmark_oscore_reference"]["matches"]),
        "related_active_models": len(evidence["active_models"]["matches"]),
        "related_active_chunks": len(evidence["active_chunks"]["matches"]),
        "related_governance_records": len(evidence["governance"]["matches"]),
    }
    related = any(counts.values())
    return {
        "schema_version": "sylph-tr.rag-oscore-prior-exposure-audit/1.0",
        "candidate_ledger_file_sha256": _sha256(candidate_ledger),
        "query_drafts_file_sha256": _sha256(query_drafts),
        "scan_scope": "fixed AutoSM EDHOC benchmark text and active model/chunk/governance catalogs; no semantic or runtime-delivery certification",
        "prior_exposure": counts,
        "evidence": evidence,
        "runtime_delivery_of_related_model_proven": False,
        "disposition": {
            "status": ("near_family_prior_exposure_requires_independent_review" if related
                       else "no_related_exposure_found_in_bounded_scan"),
            "strict_ood_eligible": False,
            "reason": ("EDHOC benchmark and/or active catalog evidence needs independent OSCORE lineage review" if related
                       else "a bounded absence cannot certify family independence"),
        },
        "independent_gold_or_frozen_split_established": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository-root", type=Path, required=True)
    parser.add_argument("--candidate-ledger", type=Path, required=True)
    parser.add_argument("--query-drafts", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--check", action="store_true", help="Compare an existing report without writing")
    args = parser.parse_args()
    report = build_report(args.repository_root.resolve(), args.candidate_ledger.resolve(),
                          args.query_drafts.resolve())
    target = args.report.resolve()
    if args.check:
        if json.loads(target.read_text(encoding="utf-8")) != report:
            raise ValueError("OSCORE prior-exposure audit has drifted")
    else:
        with target.open("x", encoding="utf-8") as stream:
            json.dump(report, stream, ensure_ascii=False, indent=2, allow_nan=False)
            stream.write("\n")
    print(json.dumps({"report": str(target), "report_sha256": _sha256(target),
                      "status": report["disposition"]["status"],
                      "prior_exposure": report["prior_exposure"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
