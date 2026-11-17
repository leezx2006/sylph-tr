"""Rebase a TOTP task-scope probe onto v7 without admitting generation.

The legacy analyst scope missed the validation-window input field. The
associated risk sentence is tracked as supporting context, not a hard gate.
This does not authenticate the analyst's task-scope choices.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_gaps import (assess_task_sufficiency,
                                               validate_source_interpretation_review)


REVIEW = ROOT / "tests/fixtures/rfc_v27_totp_partial_source_review_v1"
OLD_SCOPE = ROOT / "tests/fixtures/rfc_v25_totp_scope_probe_v1/report.json"
REVIEW_HASHES = {
    "handoff.json": "445206751128faf700e8fb5b72f3d72f13cef2082576e19ca648b53a7b5e159d",
    "review.json": "549b356ceed93703b1cbb4e7b88d036b8297847c2ad9b7bfb45b4eaa6fc7841b",
    "report.json": "9c38bfcada32d4a29ec298ed69d92fa23064b77764fde17a9c0e0a4d18d4fcb3",
}
OLD_SCOPE_HASH = "0d04781093545321faa05bc288090d920a2005b3ffe8c6f55d5a9ea5b9c6fce0"
ADDED_TARGETS = ("fact_local_check_delay_window/inputs",)
SUPPORTING_STATEMENTS = ("stmt_023",)


def _read(path: Path):
    return json.loads(path.read_text(encoding="utf8"))


def build_report(*, review_dir: Path = REVIEW, old_scope_path: Path = OLD_SCOPE):
    review_dir = Path(review_dir)
    values = {name: _read(review_dir / name) for name in REVIEW_HASHES}
    if any(canonical_sha256(values[name]) != digest for name, digest in REVIEW_HASHES.items()):
        raise ValueError("v27_scope.binding: frozen v7 review changed")
    handoff, review, review_report = (values[name] for name in
                                      ("handoff.json", "review.json", "report.json"))
    if (review_report["handoff_sha256"] != handoff["content_sha256"]
            or review_report["review_sha256"] != review["review_sha256"]):
        raise ValueError("v27_scope.binding: review lineage changed")
    assessed = validate_source_interpretation_review(handoff, review)
    old_scope = _read(Path(old_scope_path))
    if canonical_sha256(old_scope) != OLD_SCOPE_HASH:
        raise ValueError("v27_scope.binding: frozen old scope changed")
    prior = old_scope["task_sufficiency"]
    if (old_scope["task_id"] != "totp_validation_core_shared_secret"
            or prior["task_id"] != old_scope["task_id"]
            or set(ADDED_TARGETS) & set(prior["required_targets"])):
        raise ValueError("v27_scope.scope: old target inventory changed")
    source_statements = {row["id"]: row for row in handoff["structure"]["statements"]}
    if (any(identity not in source_statements for identity in SUPPORTING_STATEMENTS)
            or source_statements["stmt_023"]["status"] != "unresolved"):
        raise ValueError("v27_scope.scope: supporting risk statement changed")
    required = sorted([*prior["required_targets"], *ADDED_TARGETS])
    sufficiency = assess_task_sufficiency(
        handoff, task_id=old_scope["task_id"], required_targets=required)
    if (sufficiency["status"] != "incomplete"
            or not set(ADDED_TARGETS) <= set(sufficiency["blocking_targets"])):
        raise ValueError("v27_scope.status: expected newly identified blockers")
    body = {
        "schema_version": "sylph-tr.rfc-v27-totp-scope-probe/1.0",
        "task_id": old_scope["task_id"],
        "task_mode": handoff["binding"]["task_mode"],
        "source_sha256": handoff["binding"]["source_sha256"],
        "layer1_output_sha256": handoff["content_sha256"],
        "partial_source_review_sha256": review["review_sha256"],
        "partial_source_unapproved_count": len(assessed["unapproved_targets"]),
        "old_scope_report_sha256": old_scope["report_sha256"],
        "newly_required_targets": list(ADDED_TARGETS),
        "supporting_source_statements": list(SUPPORTING_STATEMENTS),
        "task_sufficiency": sufficiency,
        "independent_scope_review": False,
        "correct_layer1_label_issued": False,
        "runtime_admission_granted": False,
        "model_calls": 0, "second_layer_calls": 0, "prover_calls": 0,
        "limitations": [
            "This is an analyst extension of the old task target list, not an independent scope review.",
            "The attack-window warning is supporting context, not a hard validation gate.",
            "Mechanical target presence does not establish source fidelity or executable TOTP semantics.",
            "An incomplete reviewed source record and unresolved time, reuse and secret choices block admission.",
        ],
    }
    return {**body, "report_sha256": canonical_sha256(body)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--review-dir", type=Path, default=REVIEW)
    parser.add_argument("--old-scope", type=Path, default=OLD_SCOPE)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    if output.exists():
        raise FileExistsError(output)
    result = build_report(review_dir=args.review_dir, old_scope_path=args.old_scope)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf8")
    print(json.dumps({"status": result["task_sufficiency"]["status"],
                      "blocking_targets": len(result["task_sufficiency"]["blocking_targets"]),
                      "output": str(output)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
