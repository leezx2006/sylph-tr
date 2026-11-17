"""Locate the thirteen RFC 9449 section 4.3 checks absent from a frozen candidate.

This is an analyst inventory, not a new extraction, source review, or admission.
The sentence catalog supplies locations only; the gate split is an explicit
analyst interpretation and remains subject to independent review.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_extraction import source_catalog


CATALOG = ROOT / "artifacts/layer1-handoff-20260924/rfc-v22-dpop-source-catalog-v1.json"
CANDIDATE = ROOT / "tests/fixtures/rfc_v22_dpop_network_key_candidate_v1"
CATALOG_SHA256 = "667890d07ff37a82cbc7307ccf6aeb70b8528c3a44eed325753e46e0f290ea23"
PROPOSAL_SHA256 = "43ee4a489a6ee4a823ad5f3c948ba02daae070f9465f186a54580418e1cf5fa6"
REPORT_SHA256 = "ebb143a86a3c2e848a50322fc67d9dd1fc677a78f731ddaed5a0b229207c4291"

# Source IDs below belong to the *new* 2.2 sentence catalog. They are never
# silently substituted into the 2.1 candidate's source references.
GATES = (
    ("single_dpop_header", "source_0037", "There is not more than one DPoP HTTP request header field.", "always"),
    ("well_formed_jwt", "source_0038", "single and well-", "always"),
    ("required_claims", "source_0039", "All required claims per Section 4.2", "always"),
    ("typ", "source_0040", "value dpop+jwt", "always"),
    ("alg_policy", "source_0041", "registered asymmetric", "always"),
    ("jws_signature", "source_0042", "signature verifies with the public key", "always"),
    ("public_jwk_only", "source_0043", "does not contain a private key", "always"),
    ("http_method_binding", "source_0044", "HTTP method of the current request", "always"),
    ("http_uri_binding", "source_0045", "ignoring any query and fragment", "always"),
    ("server_nonce_binding", "source_0046", "If the server provided a nonce", "only_if_server_provided_nonce"),
    ("creation_time_window", "source_0047", "within an acceptable window", "always"),
    ("ath_access_token_hash", "source_0048", "value of the ath claim equals the hash", "protected_resource_with_access_token"),
    ("verified_token_key_binding", "source_0048", "bound matches the public key", "protected_resource_with_access_token"),
)


def read(path: Path):
    return json.loads(path.read_text(encoding="utf8"))


def build_report(*, catalog_path=CATALOG, candidate_dir=CANDIDATE):
    catalog_path, candidate_dir = Path(catalog_path), Path(candidate_dir)
    request = read(candidate_dir / "request.json")
    proposal = read(candidate_dir / "proposal.json")
    parent = read(candidate_dir / "report.json")
    catalog = read(catalog_path)
    if (canonical_sha256(proposal) != PROPOSAL_SHA256
            or canonical_sha256(parent) != REPORT_SHA256
            or parent.get("amended_proposal_sha256") != PROPOSAL_SHA256
            or parent.get("source_sha256") != text_sha256(request["natural_language"])
            or parent.get("runtime_admission_granted") is not False):
        raise ValueError("dpop_gate_probe.candidate: frozen candidate changed")
    if (catalog.get("catalog_sha256") != CATALOG_SHA256
            or catalog != source_catalog(request["natural_language"], granularity="sentence")
            or catalog.get("source_sha256") != parent["source_sha256"]):
        raise ValueError("dpop_gate_probe.catalog: source or sentence slices changed")

    old_catalog = source_catalog(request["natural_language"])
    old = {row["id"]: row for row in old_catalog["segments"]}
    segments = {row["id"]: row for row in catalog["segments"]}
    checklist = old["source_0022"]
    local_checks = {fact["id"]: fact for fact in
                    proposal["structure"]["modules"]["interaction"]["facts"]
                    if fact["kind"] == "local_check"}
    if set(local_checks) != {"fact_local_check_dpop", "fact_local_check_resource_access"}:
        raise ValueError("dpop_gate_probe.candidate: local-check inventory changed")
    whole = local_checks["fact_local_check_dpop"]
    resource = local_checks["fact_local_check_resource_access"]
    verify_ops = [fact for fact in proposal["structure"]["modules"]["cryptography"]["facts"]
                  if fact["id"] == "fact_operation_verify_dpop"]
    if ("source_0022" not in whole["source"]["citation_ids"]
            or "all validation rules in Section 4.3" not in whole["fields"]["predicate"]["value"]
            or "source_0031" not in resource["source"]["citation_ids"]
            or "passes Section 4.3 checks" not in resource["fields"]["predicate"]["value"]
            or len(verify_ops) != 1
            or verify_ops[0]["fields"]["primitive"]["value"] != "JWS signature verification"
            or "source_0022" not in verify_ops[0]["source"]["citation_ids"]):
        raise ValueError("dpop_gate_probe.candidate: aggregate check changed")

    gates = []
    for identity, source_id, anchor, applicability in GATES:
        segment = segments[source_id]
        if not (checklist["start"] <= segment["start"] < segment["end"] <= checklist["end"]
                and anchor in segment["text"]):
            raise ValueError("dpop_gate_probe.crosswalk: gate no longer inside old checklist")
        related = ["fact_local_check_dpop"]
        if identity in {"ath_access_token_hash", "verified_token_key_binding"}:
            related.append("fact_local_check_resource_access")
        atomic_operation = ["fact_operation_verify_dpop"] if identity == "jws_signature" else []
        gates.append({
            "id": identity,
            "source_catalog_version": "2.2",
            "source_segment_id": source_id,
            "source_span": {"start": segment["start"], "end": segment["end"]},
            "source_text": segment["text"],
            "analyst_clause_anchor": anchor,
            "applicability": applicability,
            "old_catalog_aggregate_segment_id": "source_0022",
            "related_aggregate_fact_ids": related,
            "related_atomic_operation_fact_ids": atomic_operation,
            "atomic_check_fact_ids": [],
            "grant_guard_verified": False,
            "status": ("atomic_operation_present_grant_guard_unverified" if atomic_operation
                       else "source_present_atomic_representation_missing"),
            "semantic_mapping_reviewed": False,
        })
    body = {
        "schema_version": "sylph-tr.rfc-v22-dpop-atomic-gate-probe/1.0",
        "task_id": "dpop_bound_resource_access",
        "source_sha256": parent["source_sha256"],
        "source_catalog_sha256": CATALOG_SHA256,
        "old_source_catalog_sha256": old_catalog["catalog_sha256"],
        "candidate_proposal_sha256": PROPOSAL_SHA256,
        "candidate_report_sha256": REPORT_SHA256,
        "gates": gates,
        "summary": {"source_gates": len(gates), "atomic_check_facts": 0,
                    "atomic_operation_facts": 1,
                    "gates_with_verified_grant_guard": 0,
                    "gates_missing_check_or_guard_evidence": len(gates),
                    "whole_checklist_fact_is_not_per_gate_evidence": True},
        "next_host_obligation": "Each applicable gate needs separately traceable evidence that its failure prevents resource grant; verify same-request and trusted-token dependencies.",
        "scope": "analyst_crosswalk_not_semantic_entailment_or_executable_guard_check",
        "independent_source_review": False,
        "correct_layer1_label_issued": False,
        "runtime_admission_granted": False,
        "model_calls": 0, "second_layer_calls": 0, "prover_calls": 0,
    }
    return {**body, "report_sha256": canonical_sha256(body)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", type=Path, default=CATALOG)
    parser.add_argument("--candidate-dir", type=Path, default=CANDIDATE)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    if output.exists():
        raise FileExistsError(output)
    report = build_report(catalog_path=args.catalog, candidate_dir=args.candidate_dir)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf8")
    print(json.dumps({"status": "incomplete", "atomic_gates_missing": len(report["gates"]),
                      "output": str(output)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
