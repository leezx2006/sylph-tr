"""Rebuild a v7 TOTP review with only unchanged v6 analyst decisions.

This is a new handoff and review hash. Neither copied decisions nor a valid
review format establish independent semantic review or generation admission.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_bundle import build_handoff, review_structure
from sylph_tr.requirements.layer1_extraction import compile_anchored_extraction
from sylph_tr.requirements.layer1_gaps import validate_source_interpretation_review
from sylph_tr.requirements.layer1_schema import iter_facts
from sylph_tr.requirements.requirement_outline import build_outline


CANDIDATE = ROOT / "tests/fixtures/rfc_v27_totp_delay_window_candidate_v1"
PREVIOUS = ROOT / "tests/fixtures/rfc_v26_totp_partial_source_review_v1"
CANDIDATE_HASHES = {
    "request.json": "42b9aba185349a2a89e6eaa25f5a38994e7a869ab069c217f98933ada32e157b",
    "proposal.json": "917e1714af016fa8db93d227fd4232371862fb6a651b2d17f47ff17cdae69426",
    "draft.json": "d6d7ef927d625966c922c68ae918274a939b41d6d4eef383eaf34097ea1bb351",
    "report.json": "7d28693c9befb4cafdee79597df0a3145d3f4d3cecd609a85d0dd777d1e54fe0",
}
PREVIOUS_HASHES = {
    "handoff.json": "7b330a40c1f070d1bb8ad2c03c478591e21d9b419691675980bf424cb6b9bfe7",
    "review.json": "c341b24b625993bc712e953f52d1749e0d5c827c7f2a8fd0837bce40b9a930e8",
    "report.json": "1384dc39bc51ab39c7437e77c52a6aee3d1589530fd1dbde717eef585eb99629",
}
SOURCE_SHA256 = "fe86330a1ae9eff387756321604baae9eb17a1a177dabf5cc8692dbfe2e4b26b"
PENDING = "v7 候选该目标仍需逐项来源解释审核。"


def _read(path: Path):
    return json.loads(path.read_text(encoding="utf8"))


def _frozen(directory: Path, hashes, label):
    values = {name: _read(directory / name) for name in hashes}
    if any(canonical_sha256(values[name]) != digest for name, digest in hashes.items()):
        raise ValueError(f"v27_review.binding: frozen {label} changed")
    return values


def _save(path: Path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf8")


def build_review(candidate_dir: Path = CANDIDATE, previous_dir: Path = PREVIOUS):
    candidate = _frozen(Path(candidate_dir), CANDIDATE_HASHES, "v7 candidate")
    previous = _frozen(Path(previous_dir), PREVIOUS_HASHES, "v6 review")
    request, proposal, draft, candidate_report = (candidate[name] for name in
                                                   ("request.json", "proposal.json", "draft.json", "report.json"))
    if (hashlib.sha256(request["natural_language"].encode("utf8")).hexdigest() != SOURCE_SHA256
            or candidate_report["source_sha256"] != SOURCE_SHA256
            or candidate_report["proposal_sha256"] != canonical_sha256(proposal)
            or candidate_report["draft_sha256"] != draft["draft_sha256"]
            or previous["report.json"]["review_sha256"] != previous["review.json"]["review_sha256"]
            or previous["report.json"]["handoff_sha256"] != previous["handoff.json"]["content_sha256"]):
        raise ValueError("v27_review.binding: source or review lineage changed")
    compiled, transport = compile_anchored_extraction(proposal, source_text=request["natural_language"])
    if build_outline(request, compiled, section_source_spans=transport["section_source_spans"]) != draft:
        raise ValueError("v27_review.binding: frozen draft changed")
    documents = [{"id": "original", "kind": "original", "text": request["natural_language"]}]
    structured_review = review_structure(draft["structure"], documents,
                                         decisions=[], supplements=[])
    sections = {key: {"text": row["text"], "retain_unknown": bool(row["question"]),
                      "origin": "confirmed_proposal"}
                for key, row in draft["sections"].items()}
    handoff = build_handoff(draft=draft, reviewed_sections=sections,
                            review=structured_review, answers_sha256="0" * 64)

    old_review = previous["review.json"]
    old_accepted = {f"{id_key}/{row[id_key]}": row
                    for id_key, collection in (("statement_id", "statement_decisions"),
                                               ("object_id", "object_decisions"),
                                               ("field_id", "field_decisions"),
                                               ("logic_id", "logic_decisions"))
                    for row in old_review[collection] if row["verdict"] == "accepted"}
    if len(old_accepted) != 29 or previous["report.json"]["accepted_targets"] != sorted(old_accepted):
        raise ValueError("v27_review.scope: old accepted set changed")
    carried = set()

    def decision(id_key, identity, snapshot):
        target = f"{id_key}/{identity}"
        digest = canonical_sha256(snapshot)
        if target in old_accepted:
            prior = old_accepted[target]
            if prior["snapshot_sha256"] != digest:
                raise ValueError("v27_review.scope: previously accepted target changed; review anew")
            carried.add(target)
            verdict, rationale = prior["verdict"], prior["rationale"]
        else:
            verdict, rationale = "revision_required", PENDING
        return {id_key: identity, "snapshot_sha256": digest,
                "verdict": verdict, "rationale": rationale}

    structure = handoff["structure"]
    statements = [decision("statement_id", row["id"], row)
                  for row in structure["statements"]]
    objects = [decision("object_id", row["id"], row)
               for row in structure["objects"]]
    fields = []
    for _, _, fact in iter_facts(structure):
        for name in fact["fields"]:
            identity = f"{fact['id']}/{name}"
            source = handoff.get("field_sources", {}).get(identity, fact["source"])
            fields.append(decision("field_id", identity,
                                   {"fact": fact, "field": name, "field_source": source}))
    logic = [decision("logic_id", row["id"], row)
             for row in structure["logic_groups"]]
    if carried != set(old_accepted):
        raise ValueError("v27_review.scope: accepted target missing in new candidate")
    body = {
        "schema_version": "sylph-tr.source-interpretation-review/1.1",
        "layer1_output_sha256": handoff["content_sha256"],
        "source_sha256": SOURCE_SHA256,
        "reviewer_id": "codex_analyst_carry_forward_not_independent",
        "statement_decisions": statements, "field_decisions": fields,
        "object_decisions": objects, "logic_decisions": logic,
    }
    review = {**body, "review_sha256": canonical_sha256(body)}
    assessed = validate_source_interpretation_review(handoff, review)
    if not assessed["unapproved_targets"]:
        raise ValueError("v27_review.scope: candidate accidentally approved")
    report_body = {
        "schema_version": "sylph-tr.rfc-v27-totp-partial-source-review/1.0",
        "origin": "unchanged_analyst_decisions_bound_to_new_v7_handoff",
        "source_uri": "https://www.rfc-editor.org/rfc/rfc6238.html",
        "source_sha256": SOURCE_SHA256,
        "candidate_proposal_sha256": canonical_sha256(proposal),
        "candidate_draft_sha256": draft["draft_sha256"],
        "candidate_report_sha256": canonical_sha256(candidate_report),
        "previous_review_sha256": old_review["review_sha256"],
        "handoff_sha256": handoff["content_sha256"],
        "review_sha256": review["review_sha256"],
        "carried_forward_unchanged_targets": len(carried),
        "newly_accepted_targets": 0,
        "accepted_targets": sorted(carried),
        "unapproved_count": len(assessed["unapproved_targets"]),
        "independent_semantic_review": False,
        "correct_layer1_label_issued": False,
        "runtime_admission_granted": False,
        "model_calls": 0, "second_layer_calls": 0, "prover_calls": 0,
        "limitations": [
            "Only exact unchanged v6 analyst decisions were carried into a newly hashed review.",
            "The revised delay-window inputs and risk warning remain unapproved.",
            "This handoff is not stored user confirmation or an independently correct Layer1 label.",
        ],
    }
    return handoff, review, {**report_body, "report_sha256": canonical_sha256(report_body)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate-dir", type=Path, default=CANDIDATE)
    parser.add_argument("--previous-review-dir", type=Path, default=PREVIOUS)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    output = args.output_dir.resolve()
    base = args.candidate_dir.resolve()
    if output == base or base in output.parents or output.exists():
        raise ValueError("v27_review.output: refuse modifying candidate or existing output")
    values = build_review(base, args.previous_review_dir.resolve())
    output.mkdir(parents=True, exist_ok=False)
    for name, value in zip(("handoff.json", "review.json", "report.json"), values):
        _save(output / name, value)
    print(json.dumps({"status": "partial_review_not_admitted", "output": str(output)},
                     ensure_ascii=False))


if __name__ == "__main__":
    main()
