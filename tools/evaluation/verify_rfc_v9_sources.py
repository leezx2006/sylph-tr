"""Verify v9 RFC candidate quotations against pinned RFC Editor text bytes.

This establishes byte provenance and version binding only. It does not approve
the candidate's interpretation, fill unknown fields, or grant runtime access.
"""

import argparse
import json
from pathlib import Path
import sys
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_schema import iter_facts


FOLDER = Path("artifacts/layer1-handoff-20260923/real-source-review-v9")
RFC_PARENTS = {
    "rfc6238_fragment": (6238, "82947ed9064450850547f55959dc79d2de775f0fa33f7b3f9622fb6c93e69a7a"),
    "rfc9449_fragment": (9449, "3842c58e1f6043389416023b9bb8d765048266024982fbbd90640e05943f4e13"),
}


def check_span(frozen_input: str, rfc_parent: str, span: dict) -> None:
    """Require the same exact quotation in the frozen slice and full RFC."""
    start, end, quote = span["start"], span["end"], span["quote"]
    if (type(start) is not int or type(end) is not int or start < 0 or end <= start
            or frozen_input[start:end] != quote):
        raise ValueError("source span differs from frozen input")
    if quote not in rfc_parent:
        raise ValueError("source quotation is absent from RFC parent")


def _read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf8"))


def _fetch_parent(number: int) -> str:
    with urlopen(f"https://www.rfc-editor.org/rfc/rfc{number}.txt", timeout=30) as response:
        return response.read().decode("utf8")


def verify_case(root: Path, identity: str, parent: str) -> dict:
    number, pinned_hash = RFC_PARENTS[identity]
    if text_sha256(parent) != pinned_hash:
        raise ValueError(f"RFC {number} parent bytes differ from pinned version")
    folder = root / FOLDER
    request = _read(folder / f"{identity}-request.json")
    proposal = _read(folder / f"{identity}-proposal.json")
    draft = _read(folder / f"{identity}-draft.json")
    audit = _read(folder / f"{identity}-audit.json")
    frozen_input = request["natural_language"]
    if (audit["revision"] != 9 or audit["parent_source_sha256"] != pinned_hash
            or text_sha256(frozen_input) != audit["source_sha256"]
            or canonical_sha256(proposal) != audit["proposal_sha256"]
            or canonical_sha256({key: value for key, value in draft.items()
                                  if key != "draft_sha256"}) != audit["draft_sha256"]
            or draft["draft_sha256"] != audit["draft_sha256"]):
        raise ValueError(f"{identity} source/proposal/draft binding differs")
    if any(audit[key] is not False for key in (
            "human_confirmation", "independent_semantic_review",
            "runtime_admission_granted", "normal_generation_eligible")):
        raise ValueError(f"{identity} is no longer an unreviewed v9 candidate")

    for span in audit["parent_spans"]:
        if parent[span["start"]:span["end"]] != span["text"]:
            raise ValueError(f"{identity} parent-source offset differs")

    structure = proposal["structure"]
    facts = {fact["id"]: fact for _, _, fact in iter_facts(structure)}
    statements = {row["id"]: row for row in structure["statements"]}
    relations = {row["id"]: row for row in structure["relations"]}
    source_span_count = 0
    for rows in (facts.values(), statements.values(), relations.values()):
        for row in rows:
            for span in row["source"]["spans"]:
                check_span(frozen_input, parent, span)
                source_span_count += 1
    for row in statements.values():
        if not set(row["fact_ids"]) <= facts.keys():
            raise ValueError(f"{identity} statement has missing fact endpoint")
    relation_audit = {row["relation_id"]: row for row in audit["relation_source_matrix"]}
    if set(relation_audit) != set(relations):
        raise ValueError(f"{identity} relation audit does not cover proposal")
    for relation_id, row in relations.items():
        if not {row["from_id"], row["to_id"]} <= facts.keys():
            raise ValueError(f"{identity} relation has missing fact endpoint")
        ids = relation_audit[relation_id]["source_statement_ids"]
        if not set(ids) <= statements.keys():
            raise ValueError(f"{identity} relation has missing source statement")
        if not {row["from_id"], row["to_id"]} <= {
                fact_id for statement_id in ids for fact_id in statements[statement_id]["fact_ids"]}:
            raise ValueError(f"{identity} relation endpoints lack statement coverage")

    return {
        "rfc": number,
        "source_url": f"https://www.rfc-editor.org/rfc/rfc{number}.txt",
        "parent_sha256": pinned_hash,
        "frozen_source_sha256": audit["source_sha256"],
        "proposal_sha256": audit["proposal_sha256"],
        "draft_sha256": audit["draft_sha256"],
        "fact_count": len(facts),
        "statement_count": len(statements),
        "relation_count": len(relations),
        "verified_source_span_count": source_span_count,
        "statement_ids": list(statements),
        "relation_ids": list(relations),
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
        "schema_version": "sylph-tr.rfc-v9-source-verification/1.0",
        "authority": "RFC Editor raw text; pinned SHA-256",
        "scope": "byte provenance, quotation offsets, candidate hashes and graph endpoint coverage",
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
    parser.add_argument("--output", type=Path, default=ROOT /
                        "artifacts/layer1-handoff-20260923/rfc-v9-source-verification-v1.json")
    args = parser.parse_args()
    report = build_report()
    content = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output.exists() and args.output.read_text(encoding="utf8") != content:
        raise ValueError("existing report differs; choose a new versioned output")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    if not args.output.exists():
        args.output.write_text(content, encoding="utf8")
    print(json.dumps({"cases": len(report["cases"]),
                      "verified_source_spans": sum(case["verified_source_span_count"]
                                                   for case in report["cases"].values()),
                      "runtime_admission_granted": False,
                      "output": str(args.output)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
