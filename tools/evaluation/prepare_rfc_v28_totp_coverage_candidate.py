"""Preserve three source-backed TOTP facts missing from the v27 structure.

This is an analyst revision of an unapproved candidate. It neither selects
R2's deployment branch nor makes the validation-window operation executable.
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
from sylph_tr.requirements.requirement_outline import build_outline


BASE = ROOT / "tests/fixtures/rfc_v27_totp_delay_window_candidate_v1"
BASE_HASHES = {
    "request.json": "42b9aba185349a2a89e6eaa25f5a38994e7a869ab069c217f98933ada32e157b",
    "proposal.json": "917e1714af016fa8db93d227fd4232371862fb6a651b2d17f47ff17cdae69426",
    "draft.json": "d6d7ef927d625966c922c68ae918274a939b41d6d4eef383eaf34097ea1bb351",
    "report.json": "7d28693c9befb4cafdee79597df0a3145d3f4d3cecd609a85d0dd777d1e54fe0",
}
SOURCE_SHA256 = "fe86330a1ae9eff387756321604baae9eb17a1a177dabf5cc8692dbfe2e4b26b"


def _read(path: Path):
    return json.loads(path.read_text(encoding="utf8"))


def _save(path: Path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf8")


def _cell(status, value, question):
    return {"status": status, "value": value, "question": question}


def _single(rows, identity):
    matches = [row for row in rows if row["id"] == identity]
    if len(matches) != 1:
        raise ValueError(f"totp.coverage: expected exactly one {identity}")
    return matches[0]


def build_candidate(base_dir: Path = BASE):
    base = {name: _read(Path(base_dir) / name) for name in BASE_HASHES}
    if any(canonical_sha256(base[name]) != digest for name, digest in BASE_HASHES.items()):
        raise ValueError("totp.coverage: frozen v27 candidate changed")
    request, proposal, old_draft, old_report = (base[name] for name in
                                                  ("request.json", "proposal.json", "draft.json", "report.json"))
    if (hashlib.sha256(request["natural_language"].encode("utf8")).hexdigest() != SOURCE_SHA256
            or old_report["source_sha256"] != SOURCE_SHA256
            or old_report["proposal_sha256"] != canonical_sha256(proposal)
            or old_report["draft_sha256"] != old_draft["draft_sha256"]):
        raise ValueError("totp.coverage: frozen source lineage changed")
    old_compiled, old_transport = compile_anchored_extraction(
        proposal, source_text=request["natural_language"])
    if build_outline(request, old_compiled,
                     section_source_spans=old_transport["section_source_spans"]) != old_draft:
        raise ValueError("totp.coverage: frozen draft changed")

    revised = deepcopy(proposal)
    structure = revised["structure"]
    keys = structure["modules"]["initial_trust"]["facts"]
    shared = _single(keys, "fact_key_shared_secret")
    unique = _single(keys, "fact_key_unique_secret")
    for fact in (shared, unique):
        if (fact["fields"]["key"]["value"] != "key_shared_secret"
                or fact["fields"]["uses"]["status"] != "not_stated"
                or fact["source"]["kind"] != "original_explicit"
                or "source_0003" in fact["source"]["citation_ids"]):
            raise ValueError("totp.coverage: expected key-use gap changed")
        fact["fields"]["uses"] = _cell(
            "specified", ["K is the HOTP key input in TOTP = HOTP(K, T)"],
            "What is the shared secret used for in TOTP?")
        fact["source"]["citation_ids"].append("source_0003")

    statements = structure["statements"]
    same_step = _single(statements, "stmt_015")
    delay_policy = _single(statements, "stmt_021")
    if any(row["status"] != "unmapped" or row["fact_ids"] for row in (same_step, delay_policy)):
        raise ValueError("totp.coverage: expected unmapped statements changed")

    object_ids = {row["id"] for row in structure["objects"]}
    fact_ids = {row["id"] for module in structure["modules"].values()
                for facts in module.values() for row in facts}
    if ("data_delay_window_policy" in object_ids
            or {"fact_function_same_step_otp", "fact_function_delay_window_policy"} & fact_ids):
        raise ValueError("totp.coverage: revision IDs already exist")

    structure["objects"].append({
        "id": "data_delay_window_policy",
        "kind": "data",
        "name": "acceptable OTP transmission delay window policy",
        "aliases": [],
        "scope": _cell("specified", "protocol", "What is the policy's scope?"),
        "source": {"kind": "original_explicit", "citation_ids": ["source_0021"]},
    })
    functions = structure["modules"]["goals"]["functional_facts"]
    functions.append({
        "id": "fact_function_same_step_otp",
        "kind": "function",
        "fields": {
            "subject": _cell("not_stated", None, "Which actor is specified by this sentence?"),
            "peer": _cell("not_stated", None, "Which peer is specified by this sentence?"),
            "data": _cell("specified", ["data_otp", "data_time_value_T"],
                          "Which OTP and time-step value are related?"),
            "behavior": _cell("specified", "An OTP generated within the same time step will be the same",
                              "What same-step behavior is stated?"),
            "when": _cell("specified", "within the same time step",
                          "When does the equality statement apply?"),
            "exceptions": _cell("not_stated", None, "Does this sentence state exceptions?"),
        },
        "source": {"kind": "original_explicit", "citation_ids": ["source_0015"]},
    })
    functions.append({
        "id": "fact_function_delay_window_policy",
        "kind": "function",
        "fields": {
            "subject": _cell("specified", "role_verifier", "Which system sets the policy?"),
            "peer": _cell("not_stated", None, "Which peer is specified for this policy?"),
            "data": _cell("specified", ["data_delay_window_policy"],
                          "Which policy is involved?"),
            "behavior": _cell("specified",
                              "SHOULD typically set a policy for an acceptable OTP transmission delay window",
                              "What strength and action does the RFC state?"),
            "when": _cell("specified", "for validation", "When is the policy used?"),
            "exceptions": _cell("not_stated", None, "Does this sentence state exceptions?"),
        },
        "source": {"kind": "original_explicit", "citation_ids": ["source_0021"]},
    })
    same_step["fact_ids"] = ["fact_function_same_step_otp"]
    same_step["status"] = "mapped"
    delay_policy["fact_ids"] = ["fact_function_delay_window_policy"]
    delay_policy["status"] = "mapped"

    compiled, transport = compile_anchored_extraction(
        revised, source_text=request["natural_language"])
    draft = build_outline(request, compiled, section_source_spans=transport["section_source_spans"])
    if not draft["consistency"]["consistent"]:
        raise ValueError("totp.coverage: revision introduced structural conflict")
    report = {
        "schema_version": "sylph-tr.rfc-v28-totp-coverage-candidate/1.0",
        "origin": "source_bound_analyst_revision_of_unreviewed_v27_candidate",
        "status": "three_coverage_gaps_revised_other_gaps_retained",
        "source_uri": "https://www.rfc-editor.org/rfc/rfc6238.html",
        "source_sha256": SOURCE_SHA256,
        "original_response_sha256": old_report["original_response_sha256"],
        "base_proposal_sha256": canonical_sha256(proposal),
        "base_draft_sha256": old_draft["draft_sha256"],
        "base_report_sha256": canonical_sha256(old_report),
        "proposal_sha256": canonical_sha256(revised),
        "draft_sha256": draft["draft_sha256"],
        "changes": [
            {"target": "fact_key_shared_secret/uses", "action": "bind_K_use_to_TOTP_formula"},
            {"target": "fact_key_unique_secret/uses", "action": "bind_same_K_use_to_TOTP_formula"},
            {"target": "stmt_015", "action": "map_same_step_otp_fact"},
            {"target": "stmt_021", "action": "map_should_delay_window_policy_fact"},
        ],
        "model_calls": 0,
        "second_layer_calls": 0,
        "prover_calls": 0,
        "human_confirmation": False,
        "independent_semantic_review": False,
        "semantic_fidelity_passed": False,
        "correct_layer1_label_issued": False,
        "task_sufficiency_approved": False,
        "runtime_admission_granted": False,
        "consistency": draft["consistency"],
        "authority": "source_bound_analyst_revision_not_correct_layer1_input",
    }
    return request, revised, draft, report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-candidate-dir", type=Path, default=BASE)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    output = args.output_dir.resolve()
    base = args.base_candidate_dir.resolve()
    if output == base or base in output.parents or output.exists():
        raise ValueError("totp.coverage.output: refuse overwrite of a frozen candidate")
    values = build_candidate(base)
    output.mkdir(parents=True, exist_ok=False)
    for name, value in zip(("request.json", "proposal.json", "draft.json", "report.json"), values):
        _save(output / name, value)
    print(json.dumps({"status": values[-1]["status"], "output": str(output)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
