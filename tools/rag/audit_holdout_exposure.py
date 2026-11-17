"""Audit whether two proposed RFC holdouts were already exposed in project assets.

This is a bounded evidence audit, not certification that unmentioned material is
novel or that an indexed model was actually delivered in a runtime request.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


PKCE_MODEL = "knowledge_base/sources/sylph-tr-phase2-models/oauth_pkce_fixed.spthy"
BENCHMARK = "tools/rag/build_model_retrieval_benchmark.py"
ACTIVE_MODELS = "knowledge_base/active/models.jsonl"
ACTIVE_CHUNKS = "knowledge_base/active/chunks.jsonl"
GOVERNANCE = "knowledge_base/governance/documents.jsonl"
CARD_LEDGER = "knowledge_base/rag_sources/source_ledger_candidate-53.json"
CARDS = "knowledge_base/rag_cards/development/candidate-53.json"
EXACT_MARKERS = ("rfc7636", "rfc 7636", "rfc8628", "rfc 8628", "pkce", "device_code")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _evidence(line: str, number: int) -> dict:
    return {"line": number, "line_sha256": hashlib.sha256(line.encode("utf-8")).hexdigest()}


def _literal_file(root: Path, relative: str, marker: str) -> dict:
    path = root / relative
    matches = [
        _evidence(line, number)
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
        if marker.casefold() in line.casefold()
    ]
    return {"path": relative, "file_sha256": _sha256(path), "marker": marker, "matches": matches}


def _jsonl_file(root: Path, relative: str, source_path: str) -> dict:
    path = root / relative
    matches = []
    with path.open(encoding="utf-8") as stream:
        for number, line in enumerate(stream, 1):
            if source_path not in line:
                continue
            record = json.loads(line)
            if record.get("source_path") != source_path:
                continue
            item = _evidence(line.rstrip("\r\n"), number)
            if relative == ACTIVE_MODELS:
                item["trusted_for_generation_recorded"] = record.get("retrieval", {}).get("trusted_for_generation")
                item["model_id"] = record.get("model_id")
            elif relative == ACTIVE_CHUNKS:
                item["chunk_id"] = record.get("chunk_id")
            elif relative == GOVERNANCE:
                item["governance_reasons"] = record.get("governance_reasons", [])
            matches.append(item)
    return {"path": relative, "file_sha256": _sha256(path), "matches": matches}


def _development_file(root: Path, relative: str) -> dict:
    path = root / relative
    text = path.read_text(encoding="utf-8").casefold()
    return {
        "path": relative,
        "file_sha256": _sha256(path),
        "exact_marker_hits": [marker for marker in EXACT_MARKERS if marker in text],
        "dpop_marker_present": "dpop" in text,
        "rfc9449_marker_present": "rfc9449" in text,
    }


def build_report(repository_root: Path, candidate_ledger: Path, development_queries: Path) -> dict:
    sources = json.loads(candidate_ledger.read_text(encoding="utf-8"))["sources"]
    families = {row["source_id"]: row["protocol_family"] for row in sources}
    if families.get("rfc7636-evaluation-holdout") != "oauth-pkce" or families.get(
        "rfc8628-evaluation-holdout"
    ) != "oauth-device-grant":
        raise ValueError("candidate ledger is not the expected pair of OAuth sources")

    evidence = {
        "source_model": _literal_file(repository_root, PKCE_MODEL, "RFC 7636"),
        "benchmark_queries": _literal_file(repository_root, BENCHMARK, "PKCE"),
        "active_models": _jsonl_file(repository_root, ACTIVE_MODELS, PKCE_MODEL),
        "active_chunks": _jsonl_file(repository_root, ACTIVE_CHUNKS, PKCE_MODEL),
        "governance": _jsonl_file(repository_root, GOVERNANCE, PKCE_MODEL),
    }
    development = [
        _development_file(repository_root, CARD_LEDGER),
        _development_file(repository_root, CARDS),
    ]
    query_text = development_queries.read_text(encoding="utf-8").casefold()
    development.append({
        "path": str(development_queries.resolve()),
        "file_sha256": _sha256(development_queries),
        "exact_marker_hits": [marker for marker in EXACT_MARKERS if marker in query_text],
    })
    counts = {
        "source_derivation_count": len(evidence["source_model"]["matches"]),
        "benchmark_query_count": len(evidence["benchmark_queries"]["matches"]),
        "active_model_count": len(evidence["active_models"]["matches"]),
        "active_chunk_count": len(evidence["active_chunks"]["matches"]),
        "governance_exclusion_count": sum(
            "benchmark_or_oracle_excluded" in match.get("governance_reasons", [])
            for match in evidence["governance"]["matches"]
        ),
    }
    exposed = any(counts[key] for key in (
        "source_derivation_count", "benchmark_query_count", "active_model_count", "active_chunk_count"
    ))
    oauth_near_family = development[0]["rfc9449_marker_present"] and development[1]["dpop_marker_present"]
    return {
        "schema_version": "sylph-tr.rag-holdout-prior-exposure-audit/1.0",
        "candidate_ledger_file_sha256": _sha256(candidate_ledger),
        "scan_scope": "fixed project model, active catalogs, benchmark source, 53-card development files and 132-query file; no semantic or runtime delivery certification",
        "prior_exposure": counts,
        "evidence": evidence,
        "development_scope": development,
        "runtime_delivery_of_prior_model_proven": False,
        "dispositions": {
            "rfc7636-evaluation-holdout": {
                "status": "prior_exposure_confirmed" if exposed else "no_prior_exposure_found_in_limited_scan",
                "eligible_as_unseen_confirmation_or_ood": False,
                "reason": "prior PKCE model/benchmark exposure" if exposed else "bounded absence cannot prove novelty",
            },
            "rfc8628-evaluation-holdout": {
                "status": "oauth_near_family_requires_independent_review" if oauth_near_family else "family_isolation_unverified",
                "strict_ood_eligible": False,
                "reason": "same OAuth parent as existing DPoP" if oauth_near_family else "lineage has not been independently adjudicated",
            },
        },
        "independent_gold_or_frozen_split_established": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository-root", type=Path, required=True)
    parser.add_argument("--candidate-ledger", type=Path, required=True)
    parser.add_argument("--development-queries", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--check", action="store_true", help="Compare existing report without writing")
    args = parser.parse_args()
    report = build_report(args.repository_root.resolve(), args.candidate_ledger.resolve(), args.development_queries.resolve())
    target = args.report.resolve()
    if args.check:
        if json.loads(target.read_text(encoding="utf-8")) != report:
            raise ValueError("prior-exposure audit has drifted")
    else:
        with target.open("x", encoding="utf-8") as stream:
            json.dump(report, stream, ensure_ascii=False, indent=2, allow_nan=False)
            stream.write("\n")
    print(json.dumps({"report": str(target), "report_sha256": _sha256(target),
                      "pkce_status": report["dispositions"]["rfc7636-evaluation-holdout"]["status"],
                      "device_status": report["dispositions"]["rfc8628-evaluation-holdout"]["status"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
