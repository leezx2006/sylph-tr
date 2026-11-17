"""Verify v10 RFC candidate provenance against pinned RFC Editor text.

This is byte and structural provenance, not independent semantic review,
task sufficiency, a correct-input label, or runtime admission.
"""

import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_schema import iter_facts
from sylph_tr.requirements.requirement_outline import build_legacy_outline as build_outline

from tools.evaluation.verify_rfc_v9_sources import check_span, _fetch_parent, RFC_PARENTS


BASE = Path("artifacts/layer1-handoff-20260923")
KINDS = ("request", "proposal", "draft", "audit")


def _read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf8"))


def _check_parent_span(parent: str, row: dict, identity: str) -> None:
    start, end, quote = row["start"], row["end"], row["text"]
    if (type(start) is not int or type(end) is not int or start < 0
            or end <= start or parent[start:end] != quote):
        raise ValueError(f"{identity} parent-source offset differs")


def _check_sources(rows, frozen_input: str, parent: str, identity: str, *,
                   selected_parent_spans: list[dict]) -> int:
    count = 0
    for row in rows:
        source = row["source"]
        if source["document_id"] != "original" or not source["spans"]:
            raise ValueError(f"{identity} source provenance is missing")
        for span in source["spans"]:
            check_span(frozen_input, parent, span)
            if not any(span["quote"] in selected["text"] for selected in selected_parent_spans):
                raise ValueError(f"{identity} source quotation is outside selected parent context")
            count += 1
    return count


def _check_relation_sources(structure: dict, audit: dict, identity: str) -> None:
    facts = {fact["id"]: fact for _, _, fact in iter_facts(structure)}
    statements = {row["id"]: row for row in structure["statements"]}
    relations = {row["id"]: row for row in structure["relations"]}
    if (len(facts) != sum(1 for _ in iter_facts(structure))
            or len(statements) != len(structure["statements"])
            or len(relations) != len(structure["relations"])):
        raise ValueError(f"{identity} duplicate fact, statement, or relation ID")
    for statement in statements.values():
        if not set(statement["fact_ids"]) <= facts.keys():
            raise ValueError(f"{identity} statement has missing fact endpoint")
    relation_audit = {row["relation_id"]: row for row in audit["relation_source_matrix"]}
    if (len(relation_audit) != len(audit["relation_source_matrix"])
            or set(relation_audit) != set(relations)
            or set(audit["new_relations"]) != set(relations)):
        raise ValueError(f"{identity} relation audit does not cover proposal")
    fact_modules = {fact["id"]: module for module, buckets in structure["modules"].items()
                    for rows in buckets.values() for fact in rows}
    for relation_id, relation in relations.items():
        row = relation_audit[relation_id]
        ids = row["source_statement_ids"]
        if (not ids or not set(ids) <= statements.keys()
                or relation["kind"] != "depends_on"
                or relation["source"]["kind"] != "original_explicit"
                or row["review_status"] != "pending_independent_semantic_review"
                or not {relation["from_id"], relation["to_id"]} <= facts.keys()
                or row["cross_module"] != (fact_modules[relation["from_id"]]
                                           != fact_modules[relation["to_id"]])
                or not {relation["from_id"], relation["to_id"]} <= {
                    fact_id for statement_id in ids
                    for fact_id in statements[statement_id]["fact_ids"]}):
            raise ValueError(f"{identity} relation source statement coverage differs")
        expected_spans = []
        for statement_id in ids:
            statement = statements[statement_id]
            if statement["source"]["kind"] != "original_explicit":
                raise ValueError(f"{identity} relation has interpreted source statement")
            for span in statement["source"]["spans"]:
                if span not in expected_spans:
                    expected_spans.append(span)
        if relation["source"]["spans"] != expected_spans:
            raise ValueError(f"{identity} relation spans differ from source statements")


def verify_case(root: Path, identity: str, parent: str) -> dict:
    number, pinned_hash = RFC_PARENTS[identity]
    if text_sha256(parent) != pinned_hash:
        raise ValueError(f"RFC {number} parent bytes differ from pinned version")
    folder = root / BASE / "real-source-review-v10"
    request, proposal, draft, audit = (
        _read(folder / f"{identity}-{kind}.json") for kind in KINDS)
    source = request["natural_language"]
    if (audit["revision"] != 10 or audit["parent_source_sha256"] != pinned_hash
            or text_sha256(source) != audit["source_sha256"]
            or canonical_sha256(proposal) != audit["proposal_sha256"]
            or draft["draft_sha256"] != audit["draft_sha256"]
            or canonical_sha256({key: value for key, value in draft.items()
                                  if key != "draft_sha256"}) != audit["draft_sha256"]):
        raise ValueError(f"{identity} source/proposal/draft binding differs")
    if build_outline(request, proposal) != draft:
        raise ValueError(f"{identity} draft differs from deterministic outline")
    if (any(audit[key] is not False for key in (
            "human_confirmation", "independent_semantic_review",
            "runtime_admission_granted", "normal_generation_eligible",
            "reviewed_correct_label_issued", "machine_enforced"))
            or draft["accepted"] is not False
            or draft["semantic_fidelity_passed"] is not False):
        raise ValueError(f"{identity} v10 candidate is no longer unreviewed")

    previous = audit["previous_files_sha256"]
    expected_names = {f"{identity}-{kind}.json" for kind in KINDS}
    if set(previous) != expected_names:
        raise ValueError(f"{identity} previous candidate lineage is incomplete")
    for name, expected_hash in previous.items():
        path = root / BASE / "real-source-review-v9" / name
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected_hash:
            raise ValueError(f"{identity} previous file hash differs: {name}")
    previous_folder = root / BASE / "real-source-review-v9"
    previous_request = _read(previous_folder / f"{identity}-request.json")
    previous_audit = _read(previous_folder / f"{identity}-audit.json")
    if (request != previous_request
            or audit["source_sha256"] != previous_audit["source_sha256"]
            or audit["parent_spans"] != previous_audit["parent_spans"]):
        raise ValueError(f"{identity} parent-source lineage differs from v9")

    for row in audit["parent_spans"]:
        _check_parent_span(parent, row, identity)
    structure = proposal["structure"]
    facts = [fact for _, _, fact in iter_facts(structure)]
    rows = (structure["objects"] + facts + structure["statements"]
            + structure["relations"])
    source_span_count = _check_sources(rows, source, parent, identity,
                                       selected_parent_spans=audit["parent_spans"])
    _check_relation_sources(structure, audit, identity)

    return {
        "rfc": number,
        "source_url": f"https://www.rfc-editor.org/rfc/rfc{number}.txt",
        "parent_sha256": pinned_hash,
        "frozen_source_sha256": audit["source_sha256"],
        "proposal_sha256": audit["proposal_sha256"],
        "draft_sha256": audit["draft_sha256"],
        "previous_files_sha256": previous,
        "object_count": len(structure["objects"]),
        "fact_count": len(facts),
        "statement_count": len(structure["statements"]),
        "relation_count": len(structure["relations"]),
        "verified_source_span_count": source_span_count,
        "byte_provenance_verified": True,
        "semantic_interpretation_approved": False,
        "runtime_admission_granted": False,
    }


def build_report(root: Path = ROOT, *, parents: dict[str, str] | None = None) -> dict:
    if parents is None:
        parents = {identity: _fetch_parent(number)
                   for identity, (number, _) in RFC_PARENTS.items()}
    cases = {identity: verify_case(root, identity, parents[identity])
             for identity in RFC_PARENTS}
    body = {
        "schema_version": "sylph-tr.rfc-v10-source-verification/1.1",
        "authority": "RFC Editor raw text; pinned SHA-256",
        "scope": "v9 lineage, v10 candidate hashes, quotation offsets within selected parent context, and relation source coverage",
        "cases": cases,
        "independent_semantic_review": False,
        "task_sufficiency_approved": False,
        "runtime_admission_granted": False,
        "model_calls": 0,
        "prover_calls": 0,
    }
    return {**body, "report_sha256": canonical_sha256(body)}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / BASE /
                        "rfc-v10-source-verification-v2.json")
    args = parser.parse_args()
    report = build_report()
    content = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output.exists() and args.output.read_text(encoding="utf8") != content:
        raise ValueError("existing report differs; choose a new versioned output")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    if not args.output.exists():
        args.output.write_text(content, encoding="utf8")
    print(json.dumps({
        "cases": len(report["cases"]),
        "verified_source_spans": sum(case["verified_source_span_count"]
                                     for case in report["cases"].values()),
        "runtime_admission_granted": False,
        "output": str(args.output),
    }, ensure_ascii=False))


if __name__ == "__main__":
    main()
