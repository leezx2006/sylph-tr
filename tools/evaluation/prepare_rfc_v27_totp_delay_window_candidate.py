"""Correct a TOTP delay-window category error in a new analyst candidate.

The RFC's increased-attack-window warning is not an achieved security goal.
The validation-window fact also cannot claim complete typed inputs from an
OTP reference alone. This revision is source-bound analysis, not approval.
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


BASE = ROOT / "tests/fixtures/rfc_v26_totp_source_attribution_candidate_v1"
BASE_HASHES = {
    "request.json": "42b9aba185349a2a89e6eaa25f5a38994e7a869ab069c217f98933ada32e157b",
    "proposal.json": "2fe78c14b17ee3dd32637aabe8c40b777c8a498ff6c55a74f64a8fc161e98762",
    "draft.json": "aee6a285826233ec40f73fa9d35373d08fcd13557696fe4b5a51f68d40cf61c6",
    "report.json": "f285463d5213905318e606bb8aaee8d62179b26efb814d9fb733c5992ab618ab",
}
SOURCE_SHA256 = "fe86330a1ae9eff387756321604baae9eb17a1a177dabf5cc8692dbfe2e4b26b"


def _read(path: Path):
    return json.loads(path.read_text(encoding="utf8"))


def _save(path: Path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf8")


def build_candidate(base_dir: Path = BASE):
    base = {name: _read(Path(base_dir) / name) for name in BASE_HASHES}
    if any(canonical_sha256(base[name]) != digest for name, digest in BASE_HASHES.items()):
        raise ValueError("delay_window.binding: frozen v6 candidate changed")
    request, proposal, old_draft, old_report = (base[name] for name in
                                                   ("request.json", "proposal.json", "draft.json", "report.json"))
    if (hashlib.sha256(request["natural_language"].encode("utf8")).hexdigest() != SOURCE_SHA256
            or old_report["source_sha256"] != SOURCE_SHA256
            or old_report["proposal_sha256"] != canonical_sha256(proposal)
            or old_report["draft_sha256"] != old_draft["draft_sha256"]):
        raise ValueError("delay_window.binding: frozen source lineage changed")
    old_compiled, old_transport = compile_anchored_extraction(
        proposal, source_text=request["natural_language"])
    if build_outline(request, old_compiled,
                     section_source_spans=old_transport["section_source_spans"]) != old_draft:
        raise ValueError("delay_window.binding: frozen draft changed")

    revised = deepcopy(proposal)
    structure = revised["structure"]
    security = structure["modules"]["goals"]["security_facts"]
    warning_goals = [row for row in security if row["id"] == "fact_security_delay_window"]
    checks = [row for row in structure["modules"]["interaction"]["facts"]
              if row["id"] == "fact_local_check_delay_window"]
    statements = [row for row in structure["statements"] if row["id"] == "stmt_023"]
    if (len(warning_goals) != 1 or len(checks) != 1 or len(statements) != 1
            or checks[0]["fields"]["inputs"] != {
                "status": "specified", "value": ["data_otp"], "question": "What are the inputs?"}
            or statements[0]["fact_ids"] != ["fact_threat_delay_window", "fact_security_delay_window"]
            or statements[0]["status"] != "mapped"):
        raise ValueError("delay_window.scope: expected source interpretation changed")
    security.remove(warning_goals[0])
    checks[0]["fields"]["inputs"] = {
        "status": "unsupported", "value": None,
        "question": "The cited validation window requires receiving and past timestamps, but this fact names only the OTP; how are the time inputs and policy represented?",
        "cause": "representation_unsupported",
    }
    statements[0]["fact_ids"] = ["fact_threat_delay_window"]
    statements[0]["status"] = "unresolved"
    statements[0]["note"] = (
        "Larger allowed delay increases exposure; this is a risk warning, not an achieved security goal. "
        "The threat condition remains, while the consequence needs a suitable representation and review.")

    compiled, transport = compile_anchored_extraction(
        revised, source_text=request["natural_language"])
    draft = build_outline(request, compiled, section_source_spans=transport["section_source_spans"])
    if (not draft["consistency"]["consistent"]
            or not any(row["code"] == "coverage.unresolved" and row["fact_ids"] == ["stmt_023"]
                       for row in draft["consistency"]["diagnostics"])):
        raise ValueError("delay_window.consistency: revision lost its explicit unresolved warning")
    report = {
        "schema_version": "sylph-tr.rfc-v27-totp-delay-window-candidate/1.0",
        "origin": "partial_analyst_revision_of_unreviewed_v26_candidate",
        "status": "risk_warning_and_window_inputs_pending_review",
        "source_uri": "https://www.rfc-editor.org/rfc/rfc6238.html#section-5.2",
        "source_sha256": SOURCE_SHA256,
        "original_response_sha256": old_report["original_response_sha256"],
        "base_proposal_sha256": canonical_sha256(proposal),
        "base_draft_sha256": old_draft["draft_sha256"],
        "base_report_sha256": canonical_sha256(old_report),
        "proposal_sha256": canonical_sha256(revised),
        "draft_sha256": draft["draft_sha256"],
        "changes": [
            {"target": "fact_security_delay_window", "action": "remove_risk_warning_from_security_goals"},
            {"target": "fact_local_check_delay_window/inputs", "action": "mark_missing_time_inputs_unsupported"},
            {"target": "stmt_023", "action": "retain_source_as_unresolved_threat_warning"},
        ],
        "model_calls": 0, "second_layer_calls": 0, "prover_calls": 0,
        "human_confirmation": False, "independent_semantic_review": False,
        "semantic_fidelity_passed": False, "correct_layer1_label_issued": False,
        "task_sufficiency_approved": False, "runtime_admission_granted": False,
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
        raise ValueError("delay_window.output: refuse overwrite or modification of frozen candidate")
    values = build_candidate(base)
    output.mkdir(parents=True, exist_ok=False)
    for name, value in zip(("request.json", "proposal.json", "draft.json", "report.json"), values):
        _save(output / name, value)
    print(json.dumps({"status": values[-1]["status"], "output": str(output)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
