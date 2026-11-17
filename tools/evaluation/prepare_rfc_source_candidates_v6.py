"""Add the source-bound client jti generation duty without changing RFC candidate v5.

This is an analyst revision only. It does not authorize normal generation,
issue a reviewed-correct label, or call a model or prover.
"""
import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_bundle import unresolved_items
from sylph_tr.requirements.layer1_schema import FIELDS, iter_facts
from sylph_tr.requirements.requirement_outline import build_legacy_outline as build_outline


CLIENT_CONTEXT = (
    "A DPoP proof is a JWT [RFC7519] that is signed (using JSON Web\n"
    "   Signature (JWS) [RFC7515]) with a private key chosen by the client\n"
    "   (see below)."
)
JTI_DUTY = (
    "jti:  Unique identifier for the DPoP proof JWT.  The value MUST be\n"
    "      assigned such that there is a negligible probability that the same\n"
    "      value will be assigned to any other DPoP proof used in the same\n"
    "      context during the time window of validity."
)
FACT_ID = "client_jti_generation_uniqueness"
STATEMENT_ID = "client_jti_generation_requirement"


def _read(path):
    return json.loads(path.read_text(encoding="utf8"))


def _sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _source(text):
    spans = []
    for quote in (CLIENT_CONTEXT, JTI_DUTY):
        start = text.index(quote)
        spans.append({"start": start, "end": start + len(quote), "quote": quote})
    return {"document_id": "original", "kind": "original_explicit", "spans": spans}


def _known(value):
    return {"status": "specified", "value": value, "question": ""}


def _unknown(name):
    return {"status": "not_stated", "value": None,
            "question": f"No client-side value is specified for {name} by this source sentence.",
            "cause": "source_unspecified"}


def _verified_v5(root):
    folder = root / "artifacts/layer1-handoff-20260923/real-source-review-v5"
    identity = "rfc9449_fragment"
    rows = {kind: _read(folder / f"{identity}-{kind}.json")
            for kind in ("request", "proposal", "draft", "audit")}
    source, audit = rows["request"]["natural_language"], rows["audit"]
    parent = (root / "artifacts/layer1-handoff-20260922/real-source-pilot/rfc9449.txt").read_text(encoding="utf8")
    if (audit["revision"] != 5 or audit["source_sha256"] != text_sha256(source)
            or audit["parent_source_sha256"] != text_sha256(parent)
            or audit["proposal_sha256"] != canonical_sha256(rows["proposal"])
            or audit["draft_sha256"] != rows["draft"]["draft_sha256"]
            or rows["draft"]["draft_sha256"] != canonical_sha256({
                key: value for key, value in rows["draft"].items() if key != "draft_sha256"})
            or rows["draft"]["input"]["natural_language"] != source
            or "\n\n".join(span["text"] for span in audit["parent_spans"]) != source
            or any(parent[span["start"]:span["end"]] != span["text"] for span in audit["parent_spans"])):
        raise ValueError("v6 requires the exact source-bound v5 candidate and parent RFC")
    for quote in (CLIENT_CONTEXT, JTI_DUTY):
        if quote not in source or quote not in parent:
            raise ValueError("jti generation duty is absent from the source-bound candidate")
    return rows, folder


def prepare_revision(root=ROOT):
    old, folder = _verified_v5(root)
    case = deepcopy(old)
    request, proposal, audit = (case[k] for k in ("request", "proposal", "audit"))
    source = request["natural_language"]
    if any(row["id"] == FACT_ID for _, _, row in iter_facts(proposal["structure"])):
        raise ValueError("v5 already contains the proposed client jti generation fact")
    fact_source = _source(source)
    fields = {name: _unknown(f"{FACT_ID}/{name}") for name in FIELDS["function"]}
    fields.update({
        "subject": _known("Client"),
        "data": _known(["JTI", "JWT"]),
        "behavior": _known("Client MUST assign each new DPoP proof a jti with negligible probability of reuse."),
        "when": _known("For DPoP proofs used in the same context during their validity window."),
    })
    fact = {"id": FACT_ID, "kind": "function", "fields": fields, "source": fact_source}
    proposal["structure"]["modules"]["goals"]["functional_facts"].append(fact)
    proposal["structure"]["statements"].append({
        "id": STATEMENT_ID, "source": _source(source), "fact_ids": [FACT_ID],
        "status": "unsupported",
        "note": ("The source requires negligible jti reuse probability for client-generated proofs "
                 "within a context and validity window. The current semantic-action compiler does not "
                 "represent this probabilistic generation property; server-side jti tracking is separate and optional."),
    })
    proposal["sections"]["goals"]["text"] += (
        " Each newly generated DPoP proof needs a jti with negligible reuse probability "
        "in the same context and validity window; the host cannot yet enforce this generation property.")
    proposal["sections"]["goals"]["quotes"].append(JTI_DUTY)
    draft = build_outline(request, proposal)
    if (draft["accepted"] is not False or draft["semantic_fidelity_passed"] is not False
            or any(row["status"] == "conflict" for row in draft["consistency"]["diagnostics"])):
        raise ValueError("v6 analyst revision must remain unaccepted and structurally consistent")
    case["draft"] = draft
    targets = sorted(set(audit["task_sufficiency"]["blocking_targets"]) |
                     {f"fact/{FACT_ID}", f"statement/{STATEMENT_ID}"})
    audit.update({
        "revision": 6,
        "previous_files_sha256": {path.name: _sha256(path) for path in folder.glob("rfc9449_fragment-*.json")},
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
        "new_source_mappings": [{"fact_id": FACT_ID, "statement_id": STATEMENT_ID,
                                 "source": deepcopy(fact_source), "machine_enforced": False}],
        "human_confirmation": False, "independent_semantic_review": False,
        "runtime_admission_granted": False, "normal_generation_eligible": False,
        "reviewed_correct_label_issued": False, "machine_enforced": False,
        "model_calls": 0, "prover_calls": 0, "workflow_submissions": 0,
    })
    return {"rfc6238_fragment": {kind: _read(folder / f"rfc6238_fragment-{kind}.json")
                                 for kind in ("request", "proposal", "draft", "audit")},
            "rfc9449_fragment": case}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path,
                        default=ROOT / "artifacts/layer1-handoff-20260923/real-source-review-v6")
    args = parser.parse_args()
    cases = prepare_revision()
    files = {f"{identity}-{kind}.json": json.dumps(value, ensure_ascii=False, indent=2) + "\n"
             for identity, case in cases.items() for kind, value in case.items()}
    for name, content in files.items():
        path = args.output_dir / name
        if path.exists() and path.read_text(encoding="utf8") != content:
            raise ValueError("existing v6 candidate differs; choose a new versioned directory: " + name)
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
