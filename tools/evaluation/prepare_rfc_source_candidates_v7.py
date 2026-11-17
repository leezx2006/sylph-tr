"""Extend the DPoP analyst candidate with the omitted Section 7.1 token scheme.

This source revision remains unreviewed and cannot authorize model generation.
Earlier source candidates and original extraction failures remain unchanged.
"""
import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_bundle import unresolved_items
from sylph_tr.requirements.layer1_schema import FIELDS, iter_facts
from sylph_tr.requirements.requirement_outline import build_legacy_outline as build_outline
from prepare_rfc_source_candidates_v6 import prepare_revision as prepare_v6


AUTHORIZATION_SCHEME = (
    "A DPoP-bound access token is sent using the Authorization request\n"
    "   header field per Section 11.6.2 of [RFC9110] with an authentication\n"
    "   scheme of DPoP.  The syntax of the Authorization header field for the\n"
    "   DPoP scheme uses the token68 syntax defined in Section 11.2 of\n"
    "   [RFC9110] for credentials and is repeated below for ease of\n"
    "   reference.  The ABNF notation syntax for DPoP authentication scheme\n"
    "   credentials is as follows:\n\n"
    "   token68    = 1*( ALPHA / DIGIT /\n"
    "                    \"-\" / \".\" / \"_\" / \"~\" / \"+\" / \"/\" ) *\"=\"\n\n"
    "   credentials = \"DPoP\" 1*SP token68\n\n"
    "                 Figure 12: DPoP Authentication Scheme ABNF"
)
FACT_ID = "client_dpop_authorization_scheme"
STATEMENT_ID = "resource_dpop_authorization_scheme"


def _read(path):
    return json.loads(path.read_text(encoding="utf8"))


def _sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _known(value):
    return {"status": "specified", "value": value, "question": ""}


def _unknown(identity, name):
    return {"status": "not_stated", "value": None,
            "question": f"The excerpt does not establish {identity}/{name}.",
            "cause": "source_unspecified"}


def prepare_revision(root=ROOT):
    previous = prepare_v6(root)
    folder = root / "artifacts/layer1-handoff-20260923/real-source-review-v6"
    for identity, case in previous.items():
        if any(case[kind] != _read(folder / f"{identity}-{kind}.json")
               for kind in ("request", "proposal", "draft", "audit")):
            raise ValueError("v7 requires the exact source-bound v6 candidate")
    cases = deepcopy(previous)
    dpop = cases["rfc9449_fragment"]
    request, proposal, audit = (dpop[kind] for kind in ("request", "proposal", "audit"))
    parent = (root / "artifacts/layer1-handoff-20260922/real-source-pilot/rfc9449.txt").read_text(encoding="utf8")
    if (text_sha256(parent) != audit["parent_source_sha256"]
            or parent.count(AUTHORIZATION_SCHEME) != 1
            or AUTHORIZATION_SCHEME in request["natural_language"]):
        raise ValueError("DPoP parent context or new Section 7.1 excerpt differs")
    source = request["natural_language"] + "\n\n" + AUTHORIZATION_SCHEME
    request["natural_language"] = source
    start = source.index(AUTHORIZATION_SCHEME)
    source_binding = {"document_id": "original", "kind": "original_explicit",
                      "spans": [{"start": start, "end": start + len(AUTHORIZATION_SCHEME),
                                 "quote": AUTHORIZATION_SCHEME}]}
    fields = {name: _unknown(FACT_ID, name) for name in FIELDS["function"]}
    fields.update({"subject": _known("Client"),
                   "data": _known(["AccessToken", "HTTPRequest"]),
                   "behavior": _known("A DPoP-bound access token is sent in the Authorization request header using the DPoP authentication scheme."),
                   "when": _known("When presenting a DPoP-bound access token to a protected resource.")})
    fact = {"id": FACT_ID, "kind": "function", "fields": fields,
            "source": deepcopy(source_binding)}
    proposal["structure"]["modules"]["goals"]["functional_facts"].append(fact)
    proposal["structure"]["statements"].append({
        "id": STATEMENT_ID, "source": deepcopy(source_binding), "fact_ids": [FACT_ID],
        "status": "unsupported",
        "note": ("Section 7.1 states the DPoP Authorization scheme for a DPoP-bound access token. "
                 "The current semantic-action compiler does not model the HTTP credential syntax; "
                 "this is separate from the thirteen Section 4.3 proof checks."),
    })
    proposal["sections"]["goals"]["text"] += (
        " A DPoP-bound access token is presented under the DPoP Authorization scheme; "
        "the HTTP credential syntax is not compiled.")
    proposal["sections"]["goals"]["quotes"].append(AUTHORIZATION_SCHEME)
    draft = build_outline(request, proposal)
    if (draft["accepted"] is not False or draft["semantic_fidelity_passed"] is not False
            or any(row["status"] == "conflict" for row in draft["consistency"]["diagnostics"])):
        raise ValueError("v7 analyst revision must remain unaccepted and structurally consistent")
    dpop["draft"] = draft
    parent_start = parent.index(AUTHORIZATION_SCHEME)
    parent_spans = [*audit["parent_spans"], {"start": parent_start,
                    "end": parent_start + len(AUTHORIZATION_SCHEME), "text": AUTHORIZATION_SCHEME}]
    if ("\n\n".join(span["text"] for span in parent_spans) != source
            or any(parent[span["start"]:span["end"]] != span["text"] for span in parent_spans)):
        raise ValueError("v7 source does not reconstruct from parent RFC spans")
    targets = sorted(set(audit["task_sufficiency"]["blocking_targets"]) |
                     {f"fact/{FACT_ID}", f"statement/{STATEMENT_ID}"})
    audit.update({
        "revision": 7,
        "previous_files_sha256": {path.name: _sha256(path) for path in folder.glob("rfc9449_fragment-*.json")},
        "source_sha256": text_sha256(source), "parent_spans": parent_spans,
        "proposal_sha256": canonical_sha256(proposal), "draft_sha256": draft["draft_sha256"],
        "unresolved_fields_and_scopes": unresolved_items(draft["structure"]),
        "field_matrix": [{"fact_id": row["id"], "field": name, "path": f"{path}/fields/{name}",
                          "module": module, "cell": deepcopy(cell), "source": deepcopy(row["source"]),
                          "review_status": "pending_independent_review"}
                         for module, path, row in iter_facts(proposal["structure"])
                         for name, cell in row["fields"].items()],
        "task_sufficiency": {**audit["task_sufficiency"], "required_targets": targets,
                             "blocking_targets": targets, "status": "incomplete"},
        "new_facts": [*audit.get("new_facts", []), FACT_ID],
        "new_source_mappings": [*audit.get("new_source_mappings", []),
                                {"fact_id": FACT_ID, "statement_id": STATEMENT_ID,
                                 "source": deepcopy(source_binding), "machine_enforced": False}],
        "human_confirmation": False, "independent_semantic_review": False,
        "runtime_admission_granted": False, "normal_generation_eligible": False,
        "reviewed_correct_label_issued": False, "machine_enforced": False,
        "model_calls": 0, "prover_calls": 0, "workflow_submissions": 0,
    })
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path,
                        default=ROOT / "artifacts/layer1-handoff-20260923/real-source-review-v7")
    args = parser.parse_args()
    cases = prepare_revision()
    files = {f"{identity}-{kind}.json": json.dumps(value, ensure_ascii=False, indent=2) + "\n"
             for identity, case in cases.items() for kind, value in case.items()}
    for name, content in files.items():
        path = args.output_dir / name
        if path.exists() and path.read_text(encoding="utf8") != content:
            raise ValueError("existing v7 candidate differs; choose a new versioned directory: " + name)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        path = args.output_dir / name
        if not path.exists():
            path.write_text(content, encoding="utf8")
    print(json.dumps({"cases": len(cases), "new_dpop_fact": FACT_ID,
                      "model_calls": 0, "prover_calls": 0, "reviewed_correct_real_cases": 0,
                      "output": str(args.output_dir)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
