"""Remove unsupported actor and attacker attributions from RFC 6238 v5.

This analyst revision retains the source text and fact identities. It turns
only unsupported field values into explicit unknowns; it does not complete a
TOTP model or transfer the v5 source review to the new candidate.
"""
from __future__ import annotations

import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_extraction import compile_anchored_extraction
from sylph_tr.requirements.layer1_schema import iter_facts
from sylph_tr.requirements.requirement_outline import build_outline


BASE = ROOT / "tests/fixtures/rfc_v25_totp_key_identity_candidate_v1"
BASE_HASHES = {
    "request.json": "42b9aba185349a2a89e6eaa25f5a38994e7a869ab069c217f98933ada32e157b",
    "proposal.json": "52de15d3d08a49ef0c66756d6436eb56a70e2e8e359497eb6bf28ef76446bf6f",
    "draft.json": "9fe5f1f9762f460938765a9bf2cc6bf4fb6e48856052e92c04a777e87785c1b3",
    "report.json": "0e6bfb925326223794427962aa3ffa97dd57d939c11a7cb4be62f0dff080a41e",
}
SOURCE_SHA256 = "fe86330a1ae9eff387756321604baae9eb17a1a177dabf5cc8692dbfe2e4b26b"

ATTRIBUTION_REVISIONS = {
    ("fact_operation_totp", "actor"): (
        "role_prover", "Which participant executes this occurrence? The cited TOTP equation assigns no actor."),
    ("fact_operation_compute_T", "actor"): (
        "role_prover", "Which participant computes this time step? The cited formula assigns no actor."),
    ("fact_function_support_large_T", "subject"): (
        "role_prover", "Which implementation is in scope? The RFC says implementation, not specifically prover."),
    ("fact_function_use_hotp", "subject"): (
        "role_prover", "Which component is in scope? R3 constrains the algorithm, not specifically prover."),
    ("fact_function_default_time_step", "subject"): (
        "role_prover", "Which participant applies this recommendation? The RFC recommends a default X, not an actor."),
    ("fact_function_default_time_step", "peer"): (
        "role_verifier", "Which peer applies this recommendation? The cited sentence names no participant."),
    ("fact_threat_delay_window", "capabilities"): (
        ["exploit larger acceptable delay window"],
        "What exact attacker capability is assumed? The RFC states a larger attack window only."),
}


def read(path: Path):
    return json.loads(path.read_text(encoding="utf8"))


def save(path: Path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf8")


def build_candidate(base_dir: Path):
    base = {name: read(base_dir / name) for name in BASE_HASHES}
    if any(canonical_sha256(base[name]) != digest for name, digest in BASE_HASHES.items()):
        raise ValueError("source_attribution.binding: frozen v5 candidate changed")
    request, proposal, old_draft, old_report = (base[name] for name in
                                               ("request.json", "proposal.json", "draft.json", "report.json"))
    if (hashlib.sha256(request["natural_language"].encode("utf8")).hexdigest() != SOURCE_SHA256
            or old_report["source_sha256"] != SOURCE_SHA256
            or old_report["proposal_sha256"] != canonical_sha256(proposal)
            or old_report["draft_sha256"] != old_draft["draft_sha256"]
            or request.get("outline_format") != "structured_v2_3"):
        raise ValueError("source_attribution.binding: frozen v5 lineage changed")
    old_compiled, old_transport = compile_anchored_extraction(
        proposal, source_text=request["natural_language"])
    if build_outline(request, old_compiled,
                     section_source_spans=old_transport["section_source_spans"]) != old_draft:
        raise ValueError("source_attribution.binding: frozen v5 draft changed")

    revised = deepcopy(proposal)
    facts = {fact["id"]: fact for _, _, fact in iter_facts(revised["structure"])}
    for (identity, field), (expected, question) in ATTRIBUTION_REVISIONS.items():
        if identity not in facts:
            raise ValueError("source_attribution.field: expected fact missing")
        cell = facts[identity]["fields"].get(field)
        if (not isinstance(cell, dict) or cell.get("status") != "specified"
                or cell.get("value") != expected):
            raise ValueError("source_attribution.field: expected unsupported assertion changed")
        facts[identity]["fields"][field] = {
            "status": "not_stated", "value": None, "question": question}

    compiled, transport = compile_anchored_extraction(
        revised, source_text=request["natural_language"])
    draft = build_outline(request, compiled, section_source_spans=transport["section_source_spans"])
    if (any(row["status"] == "conflict" for row in draft["consistency"]["diagnostics"])
            or not any(row["code"] == "logic.alternatives_unselected"
                       for row in draft["consistency"]["diagnostics"])):
        raise ValueError("source_attribution.consistency: source logic or references broken")
    report = {
        "schema_version": "sylph-tr.rfc-v26-totp-source-attribution-candidate/1.0",
        "origin": "partial_analyst_revision_of_unreviewed_v25_candidate",
        "status": "unsupported_actor_and_attacker_attributions_removed_pending_review",
        "source_sha256": SOURCE_SHA256,
        "original_response_sha256": old_report["original_response_sha256"],
        "base_proposal_sha256": old_report["proposal_sha256"],
        "base_draft_sha256": old_report["draft_sha256"],
        "base_report_sha256": canonical_sha256(old_report),
        "proposal_sha256": canonical_sha256(revised),
        "draft_sha256": draft["draft_sha256"],
        "changes": [{"target": f"{identity}/fields/{field}",
                     "action": "replace_unattributed_assertion_with_unknown"}
                    for identity, field in ATTRIBUTION_REVISIONS],
        "remaining_semantic_questions": [
            "R2 deployment alternative or executable abstraction",
            "which participants execute the TOTP and time-step operations in a chosen model",
            "per-prover effective K, verifier time source, and post-success OTP state",
            "all source decisions and task scope must be reviewed against this new proposal hash",
        ],
        "model_calls": 0, "second_layer_calls": 0, "prover_calls": 0,
        "human_confirmation": False, "semantic_fidelity_passed": False,
        "correct_layer1_label_issued": False, "task_sufficiency_approved": False,
        "runtime_admission_granted": False,
        "consistency": draft["consistency"],
        "authority": "mechanically_bound_partial_analyst_revision_not_semantic_approval",
    }
    return request, revised, draft, report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-candidate-dir", type=Path, default=BASE)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    output = args.output_dir.resolve()
    base = args.base_candidate_dir.resolve()
    if output == base or base in output.parents:
        raise ValueError("source_attribution.output: refuse modifying frozen source candidate")
    if output.exists():
        raise FileExistsError(output)
    values = build_candidate(base)
    output.mkdir(parents=True, exist_ok=False)
    for name, value in zip(("request.json", "proposal.json", "draft.json", "report.json"), values):
        save(output / name, value)
    print(json.dumps({"status": values[-1]["status"], "output": str(output)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
