"""Build a source-bound, non-executable RFC model-gate review matrix."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.requirement_outline import source_bound_draft


DPOP_GATES = (
    ("1", "parse_http", "SingleDPoPHeader", "more than one DPoP request header"),
    ("2", "parse_jwt", "WellFormedSingleJWT", "header is not one well-formed JWT"),
    ("3", "parse_jwt", "RequiredClaimsPresent", "any currently required claim is absent"),
    ("4", "check_header", "ProofTypeValid", "typ differs from dpop+jwt"),
    ("5", "check_header", "SignatureAlgorithmAllowed", "alg is none, symmetric, unsupported or disallowed"),
    ("6", "check_signature", "ProofSignatureValid", "signature fails under the received jwk public key"),
    ("7", "check_header", "PublicJWKOnly", "jwk contains private key material"),
    ("8", "check_request", "HTTPMethodBound", "htm differs from this HTTP request method"),
    ("9", "check_request", "TargetURIBound", "htu differs from this request URI after allowed comparison"),
    ("10", "check_freshness", "ServerNonceBound", "server provided a nonce and claim is missing or different"),
    ("11", "check_freshness", "ProofCreationTimeAcceptable", "iat or server-managed nonce time is outside the configured window"),
    ("12a", "check_token", "AccessTokenHashBound", "ath differs from the submitted access token hash"),
    ("12b", "check_token", "TokenBindingValid", "verified token bound key differs from proof jwk"),
)

TOTP_GATES = (
    ("secret_alternatives", "shared_secret_requirement", "r2_secret_alternatives", "or", "provisioning", "both alternatives asserted as simultaneous facts"),
    ("same_x", "same_time_step", "same_x_requirement", "equality", "credential_pair", "prover and verifier use different X"),
    ("per_prover_unique_secret", "per_prover_key_unique", "r5_per_prover_uniqueness", "uniqueness", "per_prover", "distinct provers share the same secret"),
    ("time_formula", "time_step_computation", "integer_time_step_count", "floor_formula", "configured_credential", "derived T differs from floor((UnixTime-T0)/X)"),
    ("successful_otp_single_use", "reject_second_acceptance", "otp_second_acceptance_forbidden", "prohibition_after_success", "verifier_credential_otp", "same OTP is accepted again after a successful validation"),
)

TOTP_V8_SOURCE_OBLIGATIONS = (
    ("current_unix_time", "current_unix_time_requirement", "r1_current_unix_time_requirement",
     "MUST", "know_or_derive", "", "TimeAvailable(prover, verifier, unix_time)",
     "prover or verifier lacks current Unix time or a derivation of it"),
    ("hotp_building_block", "totp_computation", "r3_hotp_building_block",
     "MUST", "use_hotp", "", "HOTPComputed(secret, time_step, otp)",
     "OTP computation omits the HOTP building block"),
    ("validation_delay_window", "validation_delay_window_policy", "validation_delay_window_recommendation",
     "SHOULD", "configured_receipt_and_past_time_window", "at_most_one_step",
     "WindowDecision(verifier, receipt_time, candidate_step, policy)",
     "a model silently treats the recommendation as an unconditional MUST or accepts outside its chosen window"),
    ("default_time_step", "default_time_step_recommendation", "default_time_step_policy_statement",
     "RECOMMENDED", "default_if_not_otherwise_configured", "", "TimeStepConfigured(credential, x)",
     "a model claims that all conforming deployments must use X=30 seconds"),
)


def _read(path):
    return json.loads(path.read_text(encoding="utf8"))


def _facts(structure):
    return {fact["id"]: fact for buckets in structure["modules"].values()
            for members in buckets.values() for fact in members}


def _source_quote(source, binding):
    quotes = []
    for span in binding["spans"]:
        if source[span["start"]:span["end"]] != span["quote"]:
            raise ValueError("source span differs from the frozen candidate")
        quotes.append(span["quote"])
    if not quotes:
        raise ValueError("each gate needs a source span")
    return "\n\n".join(quotes)


def _case(root, case_id, candidate_revision="v5"):
    folder = root / f"artifacts/layer1-handoff-20260923/real-source-review-{candidate_revision}"
    rows = {kind: _read(folder / f"{case_id}-{kind}.json")
            for kind in ("request", "proposal", "draft", "audit")}
    source = rows["request"]["natural_language"]
    parent_name = "rfc6238.txt" if case_id == "rfc6238_fragment" else "rfc9449.txt"
    parent = (root / "artifacts/layer1-handoff-20260922/real-source-pilot" / parent_name).read_text(encoding="utf8")
    if (rows["draft"]["accepted"] is not False
            or rows["audit"]["runtime_admission_granted"] is not False
            or rows["audit"]["source_sha256"] != text_sha256(source)
            or rows["draft"]["input"]["natural_language"] != source
            or rows["audit"]["proposal_sha256"] != canonical_sha256(rows["proposal"])
            or rows["audit"]["draft_sha256"] != rows["draft"]["draft_sha256"]
            or rows["draft"]["draft_sha256"] != canonical_sha256({
                key: value for key, value in rows["draft"].items() if key != "draft_sha256"})
            or rows["audit"]["parent_source_sha256"] != text_sha256(parent)):
        raise ValueError("matrix requires the exact unreviewed source candidate")
    source_bound_draft(rows["request"], rows["proposal"], rows["draft"], allow_legacy_consistency=True)
    spans = rows["audit"]["parent_spans"]
    if ("\n\n".join(span["text"] for span in spans) != source
            or any(parent[span["start"]:span["end"]] != span["text"] for span in spans)):
        raise ValueError("matrix parent source positions differ from the candidate")
    return rows, source


def build_matrix(root=ROOT, *, candidate_revision="v5"):
    if candidate_revision not in {"v5", "v6", "v7", "v8", "v9", "v10", "v11", "v12"}:
        raise ValueError("unknown RFC source candidate revision")
    totp, totp_source = _case(root, "rfc6238_fragment", candidate_revision)
    dpop, dpop_source = _case(root, "rfc9449_fragment", candidate_revision)
    totp_facts = _facts(totp["proposal"]["structure"])
    totp_statements = {row["id"]: row for row in totp["proposal"]["structure"]["statements"]}
    totp_rows = []
    for identity, fact_id, statement_id, logic, scope, reject_when in TOTP_GATES:
        fact, statement = totp_facts[fact_id], totp_statements[statement_id]
        if fact_id not in statement["fact_ids"]:
            raise ValueError("TOTP model gate lacks its source-to-fact link")
        totp_rows.append({"id": identity, "fact_id": fact_id, "statement_id": statement_id,
                          "source_quote": _source_quote(totp_source, statement["source"]),
                          "source_status": statement["status"], "logic": logic, "scope": scope,
                          "reject_when": reject_when, "machine_enforced": False,
                          "proposed_modeling_not_source_fact": True})
    dpop_facts = _facts(dpop["proposal"]["structure"])
    checklist = dpop["audit"]["source_checks"]
    if [row["number"] for row in checklist] != [spec[0] for spec in DPOP_GATES]:
        raise ValueError("DPoP source checklist differs from the proposed gate map")
    dpop_rows = []
    for source_check, (number, stage, evidence, reject_when) in zip(checklist, DPOP_GATES):
        fact_id = source_check["fact_id"]
        fact = dpop_facts[fact_id]
        predicate = fact["fields"]["predicate"]
        if (fact["kind"] != "local_check" or predicate["status"] != "specified"
                or source_check["condition"] not in predicate["value"]
                or fact["source"] != source_check["source"]
                or source_check["machine_enforced"] is not False):
            raise ValueError("DPoP gate lost its source predicate or condition")
        dpop_rows.append({"number": number, "fact_id": fact_id,
                          "condition": source_check["condition"], "modality": source_check["modality"],
                          "source_quote": _source_quote(dpop_source, source_check["source"]),
                          "predicate": predicate["value"], "stage": stage,
                          "proposed_evidence": evidence, "reject_when": reject_when,
                          "machine_enforced": False, "proposed_modeling_not_source_fact": True})
    client_generation_obligations = []
    if candidate_revision in {"v6", "v7", "v8", "v9", "v10", "v11", "v12"}:
        fact_id, statement_id = "client_jti_generation_uniqueness", "client_jti_generation_requirement"
        statement = next((row for row in dpop["proposal"]["structure"]["statements"]
                          if row["id"] == statement_id), None)
        fact = dpop_facts.get(fact_id)
        mappings = dpop["audit"].get("new_source_mappings", [])
        if (statement is None or fact is None or fact["kind"] != "function"
                or statement["fact_ids"] != [fact_id] or statement["status"] != "unsupported"
                or fact["fields"]["subject"] != {"status": "specified", "value": "Client", "question": ""}
                or not any(row["fact_id"] == fact_id and row["statement_id"] == statement_id
                           and row["source"] == fact["source"] and row["machine_enforced"] is False
                           for row in mappings)):
            raise ValueError("v6 client jti duty lost its source-to-fact link")
        quote = _source_quote(dpop_source, statement["source"])
        normalized_quote = " ".join(quote.split())
        if "negligible probability" not in normalized_quote or "same context" not in normalized_quote:
            raise ValueError("v6 client jti scope differs from RFC source")
        client_generation_obligations.append({
            "id": "honest_client_jti_generation", "fact_id": fact_id,
            "statement_id": statement_id, "owner": "Client", "source_status": statement["status"],
            "source_quote": quote, "scope": "same_context_and_validity_window",
            "normative_requirement": "negligible_probability_of_reuse",
            "proposed_action": "GenerateProof(client, context, window, jti, proof)",
            "proposed_evidence": "HonestProofGenerated(client, context, window, jti, proof)",
            "symbolic_assumption": "fresh_jti_per_honest_proof_in_context_window",
            "probability_proven_by_symbolic_model": False,
            "reject_when": "honest client reuses jti for a new proof in the same context and validity window",
            "machine_enforced": False, "proposed_modeling_not_source_fact": True,
        })
    resource_submission_obligations = []
    if candidate_revision in {"v7", "v8", "v9", "v10", "v11", "v12"}:
        fact_id, statement_id = "client_dpop_authorization_scheme", "resource_dpop_authorization_scheme"
        statement = next((row for row in dpop["proposal"]["structure"]["statements"]
                          if row["id"] == statement_id), None)
        fact = dpop_facts.get(fact_id)
        mappings = dpop["audit"].get("new_source_mappings", [])
        if (statement is None or fact is None or fact["kind"] != "function"
                or statement["fact_ids"] != [fact_id] or statement["status"] != "unsupported"
                or fact["fields"]["subject"] != {"status": "specified", "value": "Client", "question": ""}
                or not any(row["fact_id"] == fact_id and row["statement_id"] == statement_id
                           and row["source"] == fact["source"] and row["machine_enforced"] is False
                           for row in mappings)):
            raise ValueError("v7 Authorization scheme lost its source-to-fact link")
        quote = _source_quote(dpop_source, statement["source"])
        if "Authorization request" not in quote or 'credentials = "DPoP"' not in quote:
            raise ValueError("v7 Authorization scheme differs from parent RFC source")
        resource_submission_obligations.append({
            "id": "dpop_bound_token_authorization_scheme", "fact_id": fact_id,
            "statement_id": statement_id, "owner": "Client", "source_status": statement["status"],
            "source_quote": quote, "scope": "protected_resource_with_dpop_bound_token",
            "proposed_action": "SubmitResourceRequest(req, token, proof, authorization_scheme)",
            "proposed_evidence": "DPoPAuthorizationScheme(req, token)",
            "reject_when": "a DPoP-bound access token is submitted outside the DPoP Authorization scheme",
            "separate_from_section_4_3_checks": True,
            "machine_enforced": False, "proposed_modeling_not_source_fact": True,
        })
    body = {
        "schema_version": ("sylph-tr.rfc-model-gate-matrix/8.0" if candidate_revision == "v12"
                           else "sylph-tr.rfc-model-gate-matrix/7.0" if candidate_revision == "v11"
                           else "sylph-tr.rfc-model-gate-matrix/6.0" if candidate_revision == "v10"
                           else "sylph-tr.rfc-model-gate-matrix/5.0" if candidate_revision == "v9"
                           else "sylph-tr.rfc-model-gate-matrix/4.0" if candidate_revision == "v8"
                           else "sylph-tr.rfc-model-gate-matrix/3.0" if candidate_revision == "v7"
                           else "sylph-tr.rfc-model-gate-matrix/2.0" if candidate_revision == "v6"
                           else "sylph-tr.rfc-model-gate-matrix/1.0"),
        "review_status": "analyst_proposal_pending_independent_review",
        "purpose": "source_to_fact_to_proposed_gate_review_not_executable_ir",
        "cases": {
            "rfc6238_fragment": {
                "source_sha256": totp["audit"]["source_sha256"],
                "parent_source_sha256": totp["audit"]["parent_source_sha256"],
                "draft_sha256": totp["audit"]["draft_sha256"],
                "gates": totp_rows,
                "model_profiles": {
                    "T1": {"scope": "ideal_otp_per_time_step", "status": "proposed_not_implemented",
                           "collision_claim": "not_proven"},
                    "T2": {"scope": "bounded_numeric_otp_collision_aware", "status": "proposed_not_implemented",
                           "collision_claim": "requires_concrete_validation"},
                },
            },
            "rfc9449_fragment": {
                "source_sha256": dpop["audit"]["source_sha256"],
                "parent_source_sha256": dpop["audit"]["parent_source_sha256"],
                "draft_sha256": dpop["audit"]["draft_sha256"],
                "acceptance_rule": "all_applicable_gates_and_valid_token",
                "acceptance_rule_status": "proposed_not_compiled",
                "gates": dpop_rows,
            },
        },
        "runtime_admission_granted": False,
        "semantic_fidelity_verified": False,
        "proof_authority": "none",
        "model_calls": 0,
        "prover_calls": 0,
    }
    if candidate_revision in {"v6", "v7", "v8", "v9", "v10", "v11", "v12"}:
        body["candidate_revision"] = candidate_revision
        body["cases"]["rfc9449_fragment"]["client_generation_obligations"] = client_generation_obligations
    if candidate_revision in {"v7", "v8", "v9", "v10", "v11", "v12"}:
        body["cases"]["rfc9449_fragment"]["resource_submission_obligations"] = resource_submission_obligations
    if candidate_revision in {"v8", "v9", "v10", "v11", "v12"}:
        source_obligations = []
        mappings = totp["audit"].get("new_source_mappings", [])
        for (identity, fact_id, statement_id, modality, logic, nested_recommendation,
             proposed_evidence, reject_when) in TOTP_V8_SOURCE_OBLIGATIONS:
            fact, statement = totp_facts[fact_id], totp_statements[statement_id]
            if (fact_id not in statement["fact_ids"] or statement["status"] != "unsupported"
                    or not any(row["fact_id"] == fact_id and row["statement_id"] == statement_id
                               and row["source"] == statement["source"]
                               and row["machine_enforced"] is False for row in mappings)):
                raise ValueError("v8 TOTP source obligation lost its source-to-fact link")
            source_obligations.append({
                "id": identity, "fact_id": fact_id, "statement_id": statement_id,
                "modality": modality, "logic": logic,
                "nested_recommendation": nested_recommendation,
                "source_quote": _source_quote(totp_source, statement["source"]),
                "source_status": statement["status"],
                "proposed_evidence": proposed_evidence, "reject_when": reject_when,
                "machine_enforced": False, "proposed_modeling_not_source_fact": True,
            })
        body["cases"]["rfc6238_fragment"]["source_obligations"] = source_obligations
    if candidate_revision in {"v9", "v10", "v11", "v12"}:
        for identity, candidate, candidate_source in (
                ("rfc6238_fragment", totp, totp_source),
                ("rfc9449_fragment", dpop, dpop_source)):
            audit = candidate["audit"]
            proposal_relations = candidate["proposal"]["structure"]["relations"]
            statement_map = {row["id"]: row for row in candidate["proposal"]["structure"]["statements"]}
            fact_modules = {row["id"]: module for module, buckets in
                            candidate["proposal"]["structure"]["modules"].items()
                            for members in buckets.values() for row in members}
            relations_by_id = {row["id"]: row for row in proposal_relations}
            matrix_rows = audit["relation_source_matrix"]
            if (audit["revision"] != (12 if candidate_revision == "v12" else
                                      11 if candidate_revision == "v11" else
                                      10 if candidate_revision == "v10" else 9)
                    or audit["independent_semantic_review"] is not False
                    or set(relations_by_id) != set(audit["new_relations"])
                    or {row["relation_id"] for row in matrix_rows} != set(relations_by_id)):
                raise ValueError("v9 matrix relation audit differs from the candidate")
            source_rows = []
            for row in matrix_rows:
                relation = relations_by_id[row["relation_id"]]
                statements = [statement_map[key] for key in row["source_statement_ids"]]
                if (relation["kind"] != "depends_on"
                        or row["review_status"] != "pending_independent_semantic_review"
                        or row["cross_module"] != (
                            fact_modules[relation["from_id"]] != fact_modules[relation["to_id"]])
                        or not {relation["from_id"], relation["to_id"]} <= {
                            fact_id for statement in statements for fact_id in statement["fact_ids"]}
                        or any(statement["source"]["kind"] != "original_explicit"
                               for statement in statements)):
                    raise ValueError("v9 matrix relation lost its source statement coverage")
                expected_spans = []
                for statement in statements:
                    for span in statement["source"]["spans"]:
                        if span not in expected_spans:
                            expected_spans.append(span)
                expected_kind = ("model_interpretation" if candidate_revision in {"v11", "v12"}
                                 else "original_explicit")
                if (relation["source"]["spans"] != expected_spans
                        or relation["source"]["kind"] != expected_kind):
                    raise ValueError("v9 matrix relation source differs from its statements")
                _source_quote(candidate_source, relation["source"])
                source_rows.append({"id": relation["id"], "kind": relation["kind"],
                                    "from_id": relation["from_id"], "to_id": relation["to_id"],
                                    "source": relation["source"],
                                    "source_statement_ids": row["source_statement_ids"],
                                    "cross_module": row["cross_module"],
                                    "review_status": row["review_status"],
                                    "machine_enforced": False})
            body["cases"][identity]["source_relations"] = source_rows
    if candidate_revision in {"v10", "v11", "v12"}:
        fact = dpop_facts["proof_public_key"]
        statements = {row["id"]: row for row in dpop["proposal"]["structure"]["statements"]}
        ids = ["jwt_signature_key", "resource_all_checks_required"]
        if "proof_public_key" not in statements[ids[0]]["fact_ids"]:
            raise ValueError("v10 proof key lost its signature source")
        expected_spans = []
        for identity in ids:
            for span in statements[identity]["source"]["spans"]:
                if span not in expected_spans:
                    expected_spans.append(span)
        if (dpop["audit"].get("source_review_statement_ids") != ids
                or fact["kind"] != "key"
                or fact["fields"]["key_kind"]["value"] != "verification_public"
                or fact["fields"]["acquisition"] != {
                    "status": "specified", "value": "network", "question": ""}
                or fact["fields"]["trust_basis"] != {
                    "status": "not_applicable", "value": None, "question": ""}
                or fact["source"]["kind"] != "model_interpretation"
                or fact["source"]["spans"] != expected_spans):
            raise ValueError("v10 proof JWK trust origin differs from source review")
        proof_key_origin = {
            "fact_id": "proof_public_key", "source_statement_ids": ids,
            "source": fact["source"], "source_quote": _source_quote(dpop_source, fact["source"]),
            "acquisition": "network", "trust_basis_status": "not_applicable",
            "separately_validated_token_key_required": True,
            "review_status": "pending_independent_semantic_review",
            "machine_enforced": False,
        }
        if candidate_revision == "v12":
            modules = dpop["proposal"]["structure"]["modules"]
            if (fact not in modules["interaction"]["facts"]
                    or any(row["id"] == fact["id"] for row in modules["initial_trust"]["facts"])):
                raise ValueError("v12 received proof JWK must be an interaction input")
            proof_key_origin["module"] = "interaction"
        body["cases"]["rfc9449_fragment"]["proof_key_origin"] = proof_key_origin
    return {**body, "matrix_sha256": canonical_sha256(body)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate-revision", choices=("v5", "v6", "v7", "v8", "v9", "v10", "v11", "v12"), default="v5")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    result = build_matrix(candidate_revision=args.candidate_revision)
    output = args.output or ROOT / "artifacts/layer1-handoff-20260923" / (
        "rfc-model-gate-matrix-v8.json" if args.candidate_revision == "v12"
        else "rfc-model-gate-matrix-v7.json" if args.candidate_revision == "v11"
        else "rfc-model-gate-matrix-v6.json" if args.candidate_revision == "v10"
        else "rfc-model-gate-matrix-v5.json" if args.candidate_revision == "v9"
        else "rfc-model-gate-matrix-v4.json" if args.candidate_revision == "v8"
        else "rfc-model-gate-matrix-v3.json" if args.candidate_revision == "v7"
        else "rfc-model-gate-matrix-v2.json" if args.candidate_revision == "v6"
        else "rfc-model-gate-matrix-v1.json")
    content = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
    if output.exists() and output.read_text(encoding="utf8") != content:
        raise ValueError("existing gate matrix differs; choose a new versioned output")
    output.parent.mkdir(parents=True, exist_ok=True)
    if not output.exists():
        output.write_text(content, encoding="utf8")
    print(json.dumps({"totp_gates": len(result["cases"]["rfc6238_fragment"]["gates"]),
                      "dpop_gates": len(result["cases"]["rfc9449_fragment"]["gates"]),
                      "output": str(output)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
