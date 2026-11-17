"""Build source-bound RFC L1 candidate v5 without modifying earlier revisions.

This is an analyst proposal, not an independent semantic review or an
executable protocol model. It makes the previously missing source obligations
visible in typed L1 facts while preserving unsupported machine semantics.
"""
import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_bundle import unresolved_items
from sylph_tr.requirements.layer1_schema import FIELDS, iter_facts
from sylph_tr.requirements.requirement_outline import build_legacy_outline as build_outline


def read(path):
    return json.loads(path.read_text(encoding="utf8"))


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def known(value):
    return {"status": "specified", "value": value, "question": ""}


def unknown(name, *, cause=None):
    if cause is None:
        field = name.rsplit("/", 1)[-1]
        cause = ("representation_unsupported" if field in {"scope", "instance_scope", "execution_scope"}
                 else "source_unspecified")
    return {"status": "not_stated", "value": None,
            "question": f"No reviewed machine representation for {name}.", "cause": cause}


def source_for(text, quote):
    start = text.index(quote)
    return {"document_id": "original", "kind": "original_explicit",
            "spans": [{"start": start, "end": start + len(quote), "quote": quote}]}


def fact(identity, kind, source, specified):
    fields = {name: unknown(f"{identity}/{name}") for name in FIELDS[kind]}
    fields.update({name: known(value) for name, value in specified.items()})
    return {"id": identity, "kind": kind, "fields": fields, "source": source}


def add_object(structure, identity, kind, source):
    structure["objects"].append({"id": identity, "kind": kind, "name": identity,
        "aliases": [], "scope": unknown(f"{identity}/scope"), "source": source})


def add_statement(structure, identity, source, fact_ids, *, status="unsupported", note=""):
    structure["statements"].append({"id": identity, "source": source,
        "fact_ids": fact_ids, "status": status, "note": note})


def _totp(request, proposal, parent):
    original = request["natural_language"]
    r4 = "R4: The prover and verifier MUST use the same time-step value X."
    formula = ("More specifically, T = (Current Unix time - T0) / X, where the\n"
               "   default floor function is used in the computation.")
    assert r4 in parent and formula in parent
    source = original + "\n\n" + r4 + "\n\n" + formula
    request["natural_language"] = source
    structure = proposal["structure"]
    objects = structure["objects"]
    assert "UnixTime" not in {row["id"] for row in objects}
    add_object(structure, "UnixTime", "data", source_for(source, formula))
    time_fact = fact(
        "time_step_computation", "operation", source_for(source, formula),
        {"primitive": "integer floor division", "inputs": ["UnixTime", "T0", "X"],
         "outputs": ["T"], "composition": "T = floor((UnixTime - T0) / X)"})
    time_fact["fields"]["actor"] = unknown("time_step_computation/actor", cause="representation_unsupported")
    time_fact["fields"]["actor"]["question"] = (
        "The source requires prover and verifier time computation, but this operation field accepts one actor.")
    structure["modules"]["cryptography"]["facts"].append(time_fact)
    structure["modules"]["goals"]["functional_facts"].extend([
        fact("same_time_step", "function", source_for(source, r4),
             {"subject": "Prover", "peer": "Verifier", "data": ["X"],
              "behavior": "Prover and verifier MUST use the same time-step value X."}),
        fact("per_prover_key_unique", "function",
             source_for(source, "R5: There MUST be a unique secret (key) for each prover."),
             {"subject": "Prover", "data": ["K"],
              "behavior": "There MUST be a unique secret (key) for each prover."}),
    ])
    statements = {row["id"]: row for row in structure["statements"]}
    statements["r5_per_prover_uniqueness"]["fact_ids"] = ["per_prover_key_unique"]
    statements["r5_per_prover_uniqueness"]["note"] = (
        "Source requirement captured in a fact; per-prover credential uniqueness is not "
        "enforced by the current L1 or semantic-action compiler. It does not mean a new key per session.")
    statements["integer_time_step_count"]["fact_ids"] = ["time_step_computation"]
    statements["integer_time_step_count"]["source"] = source_for(source, formula)
    statements["integer_time_step_count"]["note"] = (
        "Exact floor formula is source-bound in the fact; numeric time arithmetic remains unsupported in the compiler.")
    add_statement(structure, "same_x_requirement", source_for(source, r4), ["same_time_step"],
                  note="Same X is captured as a requirement fact; equal configured numeric values are not compiled.")
    proposal["sections"]["cryptography"]["text"] += " T uses floor((UnixTime - T0) / X); numeric arithmetic is not compiled."
    proposal["sections"]["cryptography"]["quotes"].append(formula)
    proposal["sections"]["initial_trust"]["text"] += " The prover and verifier MUST use the same X."
    proposal["sections"]["initial_trust"]["quotes"].append(r4)
    return {"source_additions": [r4, formula],
            "new_facts": ["time_step_computation", "same_time_step", "per_prover_key_unique"],
            "machine_enforced": False}


GATE_PREDICATES = {
    "1": "The HTTP request has no more than one DPoP header field.",
    "2": "The DPoP header field value is one well-formed JWT.",
    "3": "The JWT contains all claims required by Section 4.2, including claims required by the request context.",
    "4": "The typ JOSE header is dpop+jwt.",
    "5": "The alg JOSE header is a registered asymmetric signature algorithm, is neither none nor symmetric, and is locally supported and allowed.",
    "6": "The JWT signature verifies under the public key in its jwk JOSE header.",
    "7": "The jwk JOSE header contains no private key.",
    "8": "The htm claim equals the current HTTP request method.",
    "9": "The htu claim equals the current request URI after excluding query and fragment parts.",
    "10": "The nonce claim equals the nonce value provided by the server.",
    "11": "The JWT creation time, determined by iat or server-managed nonce timestamp, is inside the acceptable window.",
    "12a": "The ath claim equals the hash of the presented access token.",
    "12b": "The public key to which the access token is bound equals the public key from this DPoP proof.",
}
GATE_INPUTS = {
    "1": ["HTTPRequest"], "2": ["HTTPRequest"], "3": ["JWT"], "4": ["JWT"], "5": ["JWT"],
    "6": ["JWT", "ProofPublicKey"], "7": ["ProofPublicKey"],
    "8": ["JWT", "HTTPMethod"], "9": ["JWT", "HTTPURI"],
    "10": ["JWT", "Nonce"], "11": ["JWT"],
    "12a": ["JWT", "AccessToken"], "12b": ["JWT", "AccessToken", "ProofPublicKey"],
}
CONDITIONS = {"10": "server_provided_nonce", "12a": "protected_resource_with_access_token",
              "12b": "protected_resource_with_access_token"}


def _dpop(request, proposal, parent):
    original = request["natural_language"]
    resource = ("For such an access token, a resource server MUST check that a DPoP\n"
        "   proof was also received in the DPoP header field of the HTTP request,\n"
        "   check the DPoP proof according to the rules in Section 4.3, and check\n"
        "   that the public key of the DPoP proof matches the public key to which\n"
        "   the access token is bound per Section 6.\n\n"
        "   The resource server MUST NOT grant access to the resource unless all\n"
        "   checks are successful.")
    assert resource in parent
    source = original + "\n\n" + resource
    request["natural_language"] = source
    structure = proposal["structure"]
    evidence = lambda quote: source_for(source, quote)
    for identity, kind, quote in [
        ("HTTPRequest", "data", "There is not more than one DPoP HTTP request header field."),
        ("HTTPMethod", "data", "The htm claim matches the HTTP method of the current request."),
        ("HTTPURI", "data", "The htu claim matches the HTTP URI value for the HTTP request in"),
        ("AccessToken", "data", "If presented to a protected resource in conjunction with an")]:
        add_object(structure, identity, kind, evidence(quote))
    checks = source[source.index("4.3.  Checking DPoP Proofs"):source.index("   To reduce the likelihood of false negatives")]
    markers = list(re.finditer(r"(?m)^   (1[0-2]|[1-9])\.\s+", checks))
    assert [int(m.group(1)) for m in markers] == list(range(1, 13))
    passages = {}
    for index, match in enumerate(markers):
        end = markers[index + 1].start() if index + 1 < len(markers) else len(checks)
        passages[match.group(1)] = checks[match.start():end].strip()
    gate_ids = []
    registry = []
    existing = {row["id"]: row for _, _, row in iter_facts(structure)}
    for number in [*(str(i) for i in range(1, 12)), "12a", "12b"]:
        number_source = number.removesuffix("a").removesuffix("b")
        quote = passages[number_source]
        condition = CONDITIONS.get(number, "always")
        identity = "jwt_signature_check" if number == "6" else f"dpop_check_{number}"
        predicate = f"{condition}: {GATE_PREDICATES[number]}"
        if number == "6":
            row = existing[identity]
            row["fields"]["predicate"] = known(predicate)
            row["source"] = evidence(quote)
        else:
            row = fact(identity, "local_check", evidence(quote),
                       {"actor": "Server", "inputs": GATE_INPUTS[number], "predicate": predicate})
            structure["modules"]["interaction"]["facts"].append(row)
            add_statement(structure, f"source_check_{number}", evidence(quote), [identity],
                          status="unsupported" if number in CONDITIONS else "mapped",
                          note="Source check captured in an L1 fact; current compiler does not enforce it. "
                               "Conditional applicability remains text-only." if number in CONDITIONS else
                               "Source check captured in an L1 fact; current compiler does not enforce it.")
        gate_ids.append(identity)
        registry.append({"number": number, "fact_id": identity, "condition": condition,
                         "modality": "MUST", "source": evidence(quote), "machine_enforced": False})
    all_checks = next(row for row in structure["statements"] if row["id"] == "check_order_antecedent")
    all_checks["fact_ids"] = gate_ids
    all_checks["status"] = "unsupported"
    all_checks["note"] = ("All 13 atomic checks are source-bound in facts, but applicability, conjunction and "
                          "per-request evidence binding are not compiled. The source permits any check order.")
    add_statement(structure, "resource_all_checks_required", evidence(resource), gate_ids,
        note="For DPoP-bound resource access, all applicable checks must succeed before granting access; "
             "the L1 schema cannot enforce this conjunction or the token trust boundary.")
    proposal["sections"]["interaction"]["text"] = (
        "The receiving server MUST ensure the thirteen atomic Section 4.3 checks, with nonce and "
        "access-token checks conditional on their stated context. Checks may be performed in any order. "
        "The L1 facts preserve each condition, but no executable conjunction is produced.")
    proposal["sections"]["goals"]["text"] += (
        " For DPoP-bound protected resource access, the resource server MUST NOT grant access unless all checks succeed.")
    proposal["sections"]["goals"]["quotes"].append(resource)
    return {"source_checks": registry, "resource_access_excerpt": resource,
            "machine_enforced": False}


def prepare_revision(root=ROOT):
    base = root / "artifacts/layer1-handoff-20260922"
    previous = base / "real-source-review-v2"
    pilot = base / "real-source-pilot"
    cases = {}
    for identity, rfc in (("rfc6238_fragment", "rfc6238"), ("rfc9449_fragment", "rfc9449")):
        request = deepcopy(read(previous / f"{identity}-request.json"))
        proposal = deepcopy(read(previous / f"{identity}-proposal.json"))
        audit = deepcopy(read(previous / f"{identity}-audit.json"))
        parent = (pilot / f"{rfc}.txt").read_text(encoding="utf8")
        assert text_sha256(parent) == audit["parent_source_sha256"]
        addition = _totp(request, proposal, parent) if rfc == "rfc6238" else _dpop(request, proposal, parent)
        added_passages = (addition["source_additions"] if rfc == "rfc6238"
                          else [addition["resource_access_excerpt"]])
        parent_spans = deepcopy(audit["parent_spans"])
        for passage in added_passages:
            start = parent.index(passage)
            parent_spans.append({"start": start, "end": start + len(passage), "text": passage})
        assert "\n\n".join(row["text"] for row in parent_spans) == request["natural_language"]
        draft = build_outline(request, proposal)
        assert not draft["accepted"] and not draft["semantic_fidelity_passed"]
        assert not [d for d in draft["consistency"]["diagnostics"] if d["status"] == "conflict"]
        source_gaps = {"statement/" + statement["id"] for statement in proposal["structure"]["statements"]
                       if statement["status"] != "mapped"}
        capability_gaps = {"fact/" + fid for fid in addition.get("new_facts", [])}
        capability_gaps.update("fact/" + gate["fact_id"] for gate in addition.get("source_checks", []))
        blockers = sorted(source_gaps | capability_gaps)
        audit.update({"revision": 5, "annotation_kind": "analyst_source_bound_candidate_pending_review",
            "source_sha256": text_sha256(request["natural_language"]),
            "parent_spans": parent_spans,
            "proposal_sha256": canonical_sha256(proposal), "draft_sha256": draft["draft_sha256"],
            "source_context_expanded": True,
            "previous_files_sha256": {p.name: digest(p) for p in previous.glob(identity + "-*.json")},
            "unresolved_fields_and_scopes": unresolved_items(draft["structure"]),
            "field_matrix": [{"fact_id": f["id"], "field": name, "path": f"{path}/fields/{name}",
                              "module": module, "cell": deepcopy(cell), "source": deepcopy(f["source"]),
                              "review_status": "pending_independent_review"}
                             for module, path, f in iter_facts(proposal["structure"])
                             for name, cell in f["fields"].items()],
            "task_sufficiency": {**audit["task_sufficiency"], "required_targets": blockers,
                                 "blocking_targets": blockers, "status": "incomplete",
                                 "basis": "New source facts remain text-only or have unsupported scoped semantics; "
                                          "a complete executable RFC model is not available."},
            "human_confirmation": False, "independent_semantic_review": False,
            "runtime_admission_granted": False, "normal_generation_eligible": False,
            "reviewed_correct_label_issued": False, "model_calls": 0, "prover_calls": 0,
            "workflow_submissions": 0,
            "remaining_scope": "Source-bound L1 analyst candidate only; no executable RFC model, proof, or fidelity certificate.",
            **addition})
        cases[identity] = {"request": request, "proposal": proposal, "draft": draft, "audit": audit}
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path,
        default=ROOT / "artifacts/layer1-handoff-20260923/real-source-review-v5")
    args = parser.parse_args()
    cases = prepare_revision()
    files = {f"{identity}-{kind}.json": json.dumps(value, ensure_ascii=False, indent=2) + "\n"
             for identity, case in cases.items() for kind, value in case.items()}
    for name, content in files.items():
        path = args.output_dir / name
        if path.exists() and path.read_text(encoding="utf8") != content:
            raise ValueError("Existing revision differs; choose a new output directory: " + name)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        path = args.output_dir / name
        if not path.exists():
            path.write_text(content, encoding="utf8")
    print(json.dumps({"cases": len(cases), "dpop_atomic_checks": 13,
        "model_calls": 0, "prover_calls": 0, "reviewed_correct_real_cases": 0,
        "output": str(args.output_dir)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
