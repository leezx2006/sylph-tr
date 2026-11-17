"""Add omitted RFC 6238 time, HOTP, and validation-policy source context.

This is an analyst revision of the TOTP candidate only. It preserves v7 and
does not grant semantic review, normal generation, or protocol proof authority.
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
from sylph_tr.requirements.layer1_schema import iter_facts
from sylph_tr.requirements.requirement_outline import build_legacy_outline as build_outline
from prepare_rfc_source_candidates_v5 import fact, source_for, add_statement
from prepare_rfc_source_candidates_v7 import prepare_revision as prepare_v7


EXCERPTS = {
    "r1": ("R1: The prover (e.g., token, soft token) and verifier",
           "\n\n   R2: The prover and verifier"),
    "r3": ("R3: The algorithm MUST use HOTP [RFC4226] as a key building block.", "\n"),
    "delay_window": ("An OTP generated within the same time step will be the same.",
                     "\n\n   The time-step size has an impact"),
    "default_step": ("We RECOMMEND a default time-step size of 30 seconds.",
                     "\n\n   Second, the next different OTP"),
}


def _read(path):
    return json.loads(path.read_text(encoding="utf8"))


def _sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _excerpt(parent, begin, end):
    if parent.count(begin) != 1:
        raise ValueError("RFC 6238 source marker is missing or ambiguous")
    start = parent.index(begin)
    stop = parent.find(end, start + len(begin))
    if stop < 0:
        raise ValueError("RFC 6238 source boundary is missing")
    quote = parent[start:stop].rstrip()
    if parent.count(quote) != 1:
        raise ValueError("RFC 6238 source excerpt is not unique")
    return quote


def prepare_revision(root=ROOT):
    previous = prepare_v7(root)
    folder = root / "artifacts/layer1-handoff-20260923/real-source-review-v7"
    for identity, case in previous.items():
        if any(case[kind] != _read(folder / f"{identity}-{kind}.json")
               for kind in ("request", "proposal", "draft", "audit")):
            raise ValueError("v8 requires the exact source-bound v7 candidate")
    cases = deepcopy(previous)
    totp = cases["rfc6238_fragment"]
    request, proposal, audit = (totp[kind] for kind in ("request", "proposal", "audit"))
    parent = (root / "artifacts/layer1-handoff-20260922/real-source-pilot/rfc6238.txt").read_text(encoding="utf8")
    if text_sha256(parent) != audit["parent_source_sha256"]:
        raise ValueError("RFC 6238 parent source differs from the frozen candidate")
    excerpts = {key: _excerpt(parent, *bounds) for key, bounds in EXCERPTS.items()}
    original = request["natural_language"]
    if any(quote in original for quote in excerpts.values()):
        raise ValueError("v7 already contains a proposed v8 source excerpt")
    source = original + "\n\n" + "\n\n".join(excerpts.values())
    request["natural_language"] = source
    structure = proposal["structure"]
    existing_facts = {row["id"] for _, _, row in iter_facts(structure)}
    new_facts = {
        "current_unix_time_requirement": fact(
            "current_unix_time_requirement", "function", source_for(source, excerpts["r1"]),
            {"subject": "Prover", "peer": "Verifier", "data": ["UnixTime"],
             "behavior": "Prover and verifier MUST know or be able to derive current Unix time for OTP generation.",
             "when": "For OTP generation."}),
        "validation_delay_window_policy": fact(
            "validation_delay_window_policy", "function", source_for(source, excerpts["delay_window"]),
            {"subject": "Verifier", "data": ["TOTP", "UnixTime", "X"],
             "behavior": ("A validation system SHOULD typically set an acceptable transmission-delay window; "
                          "comparison includes receipt time and past times within that policy, with at most one "
                          "time step RECOMMENDED as network delay."),
             "when": "When validating a received OTP."}),
        "default_time_step_recommendation": fact(
            "default_time_step_recommendation", "function", source_for(source, excerpts["default_step"]),
            {"subject": "Prover", "peer": "Verifier", "data": ["X"],
             "behavior": "A default time-step size of 30 seconds is RECOMMENDED, not universally required.",
             "when": "When selecting a default time-step value."}),
    }
    if existing_facts & set(new_facts) or any(row["id"] in {
            "r1_current_unix_time_requirement", "r3_hotp_building_block",
            "validation_delay_window_recommendation", "default_time_step_policy_statement"}
            for row in structure["statements"]):
        raise ValueError("v7 already contains a proposed v8 fact or statement")
    structure["modules"]["goals"]["functional_facts"].extend(new_facts.values())
    statements = (
        ("r1_current_unix_time_requirement", "r1", ["current_unix_time_requirement"],
         "R1 has a know-or-derive alternative; current clock access and its scope are not compiled. "
         "The source also relates prover time precision to clock synchronization frequency; that relation is retained but not modeled."),
        ("r3_hotp_building_block", "r3", ["totp_computation"],
         "The existing TOTP equation fact uses HOTP, but the numeric HOTP building block is not compiled."),
        ("validation_delay_window_recommendation", "delay_window", ["validation_delay_window_policy"],
         "A delay-window policy is SHOULD and the one-step limit is RECOMMENDED; neither is a universal MUST. "
         "The source warns that a larger acceptable delay window increases the attack window; this risk relation is not quantified."),
        ("default_time_step_policy_statement", "default_step", ["default_time_step_recommendation"],
         "Thirty seconds is a recommended default, not a required X for every deployment."),
    )
    for identity, excerpt_key, fact_ids, note in statements:
        add_statement(structure, identity, source_for(source, excerpts[excerpt_key]), fact_ids,
                      status="unsupported", note=note)
    proposal["sections"]["participants"]["text"] += (
        " Both prover and verifier must know or derive current Unix time; clock derivation is not compiled.")
    proposal["sections"]["participants"]["quotes"].append(excerpts["r1"])
    proposal["sections"]["cryptography"]["text"] += (
        " HOTP is a required building block; 30 seconds is a recommended default X, not a universal value.")
    proposal["sections"]["cryptography"]["quotes"].extend(
        [excerpts["r3"], excerpts["default_step"]])
    proposal["sections"]["interaction"]["text"] += (
        " The validation system should set a receipt-delay policy and compare past timestamps within it; "
        "at most one step of network delay is recommended, not mandatory.")
    proposal["sections"]["interaction"]["quotes"].append(excerpts["delay_window"])
    draft = build_outline(request, proposal)
    if (draft["accepted"] is not False or draft["semantic_fidelity_passed"] is not False
            or any(row["status"] == "conflict" for row in draft["consistency"]["diagnostics"])):
        raise ValueError("v8 analyst revision must remain unaccepted and structurally consistent")
    totp["draft"] = draft
    parent_spans = [*audit["parent_spans"], *({"start": parent.index(quote),
        "end": parent.index(quote) + len(quote), "text": quote} for quote in excerpts.values())]
    if ("\n\n".join(span["text"] for span in parent_spans) != source
            or any(parent[span["start"]:span["end"]] != span["text"] for span in parent_spans)):
        raise ValueError("v8 source does not reconstruct from parent RFC spans")
    targets = sorted(set(audit["task_sufficiency"]["blocking_targets"]) |
                     {f"fact/{identity}" for identity in new_facts} |
                     {f"statement/{row[0]}" for row in statements})
    audit.update({
        "revision": 8,
        "previous_files_sha256": {path.name: _sha256(path) for path in folder.glob("rfc6238_fragment-*.json")},
        "source_sha256": text_sha256(source), "parent_spans": parent_spans,
        "proposal_sha256": canonical_sha256(proposal), "draft_sha256": draft["draft_sha256"],
        "unresolved_fields_and_scopes": unresolved_items(draft["structure"]),
        "field_matrix": [{"fact_id": row["id"], "field": name, "path": f"{path}/fields/{name}",
                          "module": module, "cell": deepcopy(cell), "source": deepcopy(row["source"]),
                          "review_status": "pending_independent_review"}
                         for module, path, row in iter_facts(structure)
                         for name, cell in row["fields"].items()],
        "task_sufficiency": {**audit["task_sufficiency"], "required_targets": targets,
                             "blocking_targets": targets, "status": "incomplete"},
        "new_facts": [*audit.get("new_facts", []), *new_facts],
        "new_source_mappings": [*audit.get("new_source_mappings", []),
                                *({"fact_id": row[2][0], "statement_id": row[0],
                                   "source": source_for(source, excerpts[row[1]]),
                                   "machine_enforced": False}
                                  for row in statements)],
        "human_confirmation": False, "independent_semantic_review": False,
        "runtime_admission_granted": False, "normal_generation_eligible": False,
        "reviewed_correct_label_issued": False, "machine_enforced": False,
        "model_calls": 0, "prover_calls": 0, "workflow_submissions": 0,
    })
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path,
                        default=ROOT / "artifacts/layer1-handoff-20260923/real-source-review-v8")
    args = parser.parse_args()
    cases = prepare_revision()
    files = {f"{identity}-{kind}.json": json.dumps(value, ensure_ascii=False, indent=2) + "\n"
             for identity, case in cases.items() for kind, value in case.items()}
    for name, content in files.items():
        path = args.output_dir / name
        if path.exists() and path.read_text(encoding="utf8") != content:
            raise ValueError("existing v8 candidate differs; choose a new versioned directory: " + name)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        path = args.output_dir / name
        if not path.exists():
            path.write_text(content, encoding="utf8")
    print(json.dumps({"cases": len(cases), "new_totp_facts": list(cases["rfc6238_fragment"]["audit"]["new_facts"]),
                      "model_calls": 0, "prover_calls": 0, "reviewed_correct_real_cases": 0,
                      "output": str(args.output_dir)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
