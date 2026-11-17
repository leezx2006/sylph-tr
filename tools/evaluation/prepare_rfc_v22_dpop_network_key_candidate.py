"""Move a received DPoP proof JWK out of initial trust in a frozen candidate.

The v1 analyst revision and original model response remain unchanged.
"""
from __future__ import annotations

import argparse
from copy import deepcopy
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_extraction import compile_anchored_extraction
from sylph_tr.requirements.requirement_outline import build_outline


BASE = ROOT / "tests/fixtures/rfc_v21_dpop_analyst_candidate_v1"
FROZEN = {
    "request.json": "e73515f479b4ba4c9d75cef28d47af51b48d2381201d7ae583f59e0d8f9cb3ff",
    "proposal.json": "dc1dbeeb2aaa41cd22867f7c4043d16fd1be423a46af4ff3311586b0f155ae7c",
    "draft.json": "5cb2a8b8ee18133b246679b21faee58a1b1c41562153bbb422dfdbdc9b8f0ed0",
    "report.json": "6d12b18eb2d6f68538a3ee4da764a7294bcf29889777fe15bf02af8d8b938b4c",
}


def read(path: Path):
    return json.loads(path.read_text(encoding="utf8"))


def save(path: Path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf8")


def revise(proposal):
    amended = deepcopy(proposal)
    modules = amended["structure"]["modules"]
    rows = [fact for fact in modules["initial_trust"]["facts"]
            if fact["id"] == "fact_key_client_public"]
    if len(rows) != 1 or any(fact["id"] == "fact_key_client_public"
                             for fact in modules["interaction"]["facts"]):
        raise ValueError("analyst_revision.precondition: proof public key location changed")
    fact = rows[0]
    acquisition = fact["fields"]["acquisition"]
    if (fact["kind"] != "key" or acquisition["status"] != "specified"
            or "jwk JOSE Header Parameter" not in acquisition["value"]
            or fact["fields"]["trust_basis"]["status"] != "not_stated"):
        raise ValueError("analyst_revision.precondition: received-key evidence changed")
    modules["initial_trust"]["facts"].remove(fact)
    modules["interaction"]["facts"].append(fact)
    acquisition["value"] = "network"
    trust_section = amended["sections"]["initial_trust"]
    if ("jwk header parameter" not in trust_section["text"]
            or trust_section["citation_ids"] != ["source_0002", "source_0005"]):
        raise ValueError("analyst_revision.precondition: initial trust summary changed")
    trust_section["text"] = "The client chooses the private key used to sign the DPoP proof JWT."
    trust_section["citation_ids"] = ["source_0002"]
    trust_section["question"] = (
        "What independent trust or verified token binding, if any, authorizes the received proof public key?")
    return amended, [
        {"target": "fact_key_client_public/module", "action": "move_received_key_to_interaction",
         "before": "initial_trust", "after": "interaction",
         "basis": ["source_0005", "source_0022", "source_0031"]},
        {"target": "fact_key_client_public/acquisition", "action": "canonicalize_network_acquisition",
         "before": "Included in the jwk JOSE Header Parameter of the DPoP proof.",
         "after": "network", "basis": ["source_0005", "source_0022"]},
        {"target": "sections/initial_trust", "action": "keep_received_key_out_of_initial_trust_summary",
         "basis": ["source_0002", "source_0005", "source_0022"]},
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-candidate-dir", type=Path, default=BASE)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    base = args.base_candidate_dir.resolve()
    output = args.output_dir.resolve()
    if output == base or base in output.parents or output.exists():
        raise ValueError("analyst_revision.output: refuse overwrite or in-place revision")
    frozen = {name: read(base / name) for name in FROZEN}
    for name, value in frozen.items():
        if canonical_sha256(value) != FROZEN[name]:
            raise ValueError(f"analyst_revision.binding: {name} changed")
    request, proposal, parent = frozen["request.json"], frozen["proposal.json"], frozen["report.json"]
    if (parent["correct_layer1_label_issued"] is not False
            or parent["runtime_admission_granted"] is not False
            or parent["amended_proposal_sha256"] != FROZEN["proposal.json"]
            or parent["source_sha256"] != text_sha256(request["natural_language"])):
        raise ValueError("analyst_revision.binding: parent status or source changed")
    amended, changes = revise(proposal)
    compiled, transport = compile_anchored_extraction(amended, source_text=request["natural_language"])
    draft = build_outline(request, compiled, section_source_spans=transport["section_source_spans"])
    if not draft["consistency"]["consistent"] or draft["consistency"]["status"] != "needs_review":
        raise ValueError("analyst_revision.consistency: unexpected status")
    report = {
        "schema_version": "sylph-tr.rfc-v22-dpop-network-key-candidate/1.0",
        "origin": "analyst_revision_of_v1_candidate",
        "status": "mechanically_consistent_pending_source_review",
        "base_candidate_report_sha256": FROZEN["report.json"],
        "base_candidate_proposal_sha256": FROZEN["proposal.json"],
        "base_run_model_calls": parent["base_run_model_calls"],
        "model_calls": 0, "second_layer_calls": 0, "prover_calls": 0,
        "human_confirmation": False, "semantic_fidelity_passed": False,
        "correct_layer1_label_issued": False, "runtime_admission_granted": False,
        "source_sha256": parent["source_sha256"],
        "request_sha256": parent["request_sha256"],
        "amended_proposal_sha256": canonical_sha256(amended),
        "draft_sha256": draft["draft_sha256"],
        "unmapped_source_statements": parent["unmapped_source_statements"],
        "changes": changes,
        "consistency": draft["consistency"],
        "source_review": "pending_independent_field_and_task_scope_review",
        "limitations": [
            "Moving the proof key to interaction does not authenticate it or validate the access token.",
            "The token-bound key and its independent trust source still require a reviewed task model.",
            "The 24 unmapped source statements and conditional jti tracking remain unresolved.",
        ],
    }
    output.mkdir(parents=True, exist_ok=False)
    for name, value in (("request.json", request), ("proposal.json", amended),
                        ("draft.json", draft), ("report.json", report)):
        save(output / name, value)
    print(json.dumps({"status": report["status"], "output": str(output)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
