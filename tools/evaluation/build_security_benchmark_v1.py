#!/usr/bin/env python3
"""Build the public/private Paper-B security benchmark seed release."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import difflib
import hashlib
import json
from pathlib import Path
import re
import shutil
import sys
from typing import Any

import yaml


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.benchmark.security_benchmark import (  # noqa: E402
    PRIVATE_ORACLE_VERSION,
    PUBLIC_TASK_VERSION,
    SCHEMA_VERSION,
    audit_benchmark,
    canonical_sha256,
    file_sha256,
)


OUTPUT = ROOT / "benchmarks" / "paper-b" / "security-benchmark-v1"
LEGACY = ROOT / "benchmarks" / "sylph_tr_legacy" / "cases"
BOOK = ROOT / "third_party" / "tamarin-book" / "Tamarin Prover book 0.9.5 theories and exercises" / "exercises"


CASE_METADATA: dict[str, dict[str, Any]] = {
    "one_time_challenge": {
        "title": "One-time symmetric challenge-response",
        "family": "replay_resistant_challenge_response",
        "roles": ["initiator", "responder"],
        "flow": ["I -> R: <I,R,n>", "R -> I: senc(<R,I,n>,k_IR)"],
        "crypto": ["fresh nonce", "pre-shared symmetric key", "authenticated symmetric-encryption abstraction"],
        "compromise": ["No key compromise is allowed in the base task."],
        "requirements": ["An honest response and commit must be reachable.", "Each challenge can commit at most once.", "A commit must have a matching responder response."],
        "mutation": "reusable_linear_state",
        "buggy": "buggy_reusable_state.spthy",
        "fault_rules": ["Start", "Finish"],
    },
    "password_challenge": {
        "title": "Password challenge-response",
        "family": "password_authentication",
        "roles": ["client", "server"],
        "flow": ["S -> C: <C,n>", "C -> S: h(<pw_C,n>)"],
        "crypto": ["fresh password", "fresh challenge", "hashing"],
        "compromise": ["No password reveal is allowed in the base task."],
        "requirements": ["The password remains unknown to the Dolev-Yao attacker.", "Every acceptance has a matching client response for the same identity and challenge."],
        "mutation": "direct_secret_leak",
        "buggy": "buggy_password_leak.spthy",
        "fault_rules": ["Register"],
    },
    "public_key_encryption": {
        "title": "Public-key encrypted message",
        "family": "public_key_confidentiality",
        "roles": ["sender", "receiver"],
        "flow": ["S -> R: aenc(<S,R,m>,pk_R)"],
        "crypto": ["fresh application secret", "asymmetric encryption", "receiver long-term key"],
        "compromise": ["Receiver private-key compromise is excluded from the base secrecy claim."],
        "requirements": ["An honest send and receive must be reachable.", "The fresh application message remains secret."],
        "mutation": "private_key_disclosure",
        "buggy": "buggy_private_key_leak.spthy",
        "fault_rules": ["Register"],
    },
    "shared_key_message": {
        "title": "Authenticated shared-key message",
        "family": "symmetric_authenticated_messaging",
        "roles": ["sender", "receiver"],
        "flow": ["S -> R: senc(<S,R,m>,k_SR)"],
        "crypto": ["fresh application secret", "pre-shared symmetric key", "authenticated symmetric-encryption abstraction"],
        "compromise": ["No shared-key compromise is allowed in the base task."],
        "requirements": ["The message remains secret.", "Every receive has a prior send for the same peers and message."],
        "mutation": "plaintext_side_channel",
        "buggy": "buggy_plaintext_leak.spthy",
        "fault_rules": ["Send"],
    },
    "signed_identity_binding": {
        "title": "Signed peer-identity binding",
        "family": "signature_authentication",
        "roles": ["initiator", "responder"],
        "flow": ["I -> R: <I,R,n,sign(<I,R,n>,sk_I)>"],
        "crypto": ["fresh nonce", "digital signature", "initiator long-term signing key"],
        "compromise": ["No signing-key compromise is allowed in the base task."],
        "requirements": ["Both peer identities and the nonce are covered by the signature.", "Every responder commit has a matching initiator run for the same peers and nonce."],
        "mutation": "identity_not_cryptographically_bound",
        "buggy": "buggy_identity_misbinding.spthy",
        "fault_rules": ["Send", "Accept"],
    },
    "signed_dh_binding": {
        "title": "Signed Diffie-Hellman share binding",
        "family": "authenticated_key_exchange",
        "roles": ["initiator", "responder"],
        "flow": ["I -> R: <I,R,g^x>", "R -> I: <R,g^y,sign(<I,R,g^x,g^y>,sk_R)>"],
        "crypto": ["fresh DH exponents", "Diffie-Hellman", "digital signature", "responder long-term signing key"],
        "compromise": ["No signing-key compromise is allowed in the base task."],
        "requirements": ["The responder signature binds both identities and both DH shares.", "Every initiator commit agrees with a responder session on peers and derived key."],
        "mutation": "initiator_dh_share_not_bound",
        "buggy": "buggy_unbound_share.spthy",
        "fault_rules": ["Responder", "Finish"],
    },
}


NSL_METADATA = {
    "title": "Needham-Schroeder-Lowe public-key protocol",
    "family": "named_public_key_authentication",
    "roles": ["initiator", "responder"],
    "flow": [
        "I -> R: aenc(<ni,I>,pk_R)",
        "R -> I: aenc(<ni,nr,R>,pk_I)",
        "I -> R: aenc(nr,pk_R)",
    ],
    "crypto": ["fresh nonces", "public-key encryption", "long-term decryption keys"],
    "compromise": ["Authentication is required only when neither endpoint long-term key is revealed."],
    "requirements": ["An honest initiator/responder completion is reachable.", "Every honest responder completion has a matching initiator completion for the same peers and nonces.", "The responder identity is bound into message 2."],
}

NSL_AUTH_LEMMA = """lemma SylphTR_NSL_ResponderAuthentication:
  \"All I R ni nr #i.
      End_R(I,R,ni,nr) @ i
      & not (Ex #r. Rev(I) @ r)
      & not (Ex #r. Rev(R) @ r)
      ==> (Ex #j. End_I(I,R,ni,nr) @ j)\"
"""


def _write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")


def _write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n" for row in rows), encoding="utf-8", newline="\n")


def _rules(source: str) -> dict[str, dict[str, Any]]:
    starts = list(re.finditer(r"(?m)^\s*rule\s+([A-Za-z][A-Za-z0-9_]*)\s*:", source))
    result: dict[str, dict[str, Any]] = {}
    for index, match in enumerate(starts):
        end = starts[index + 1].start() if index + 1 < len(starts) else len(source)
        tail = source[match.start():end]
        boundary = re.search(r"(?m)^\s*(?:lemma\s+|end\s*$)", tail)
        if boundary:
            end = match.start() + boundary.start()
        start_line = source.count("\n", 0, match.start()) + 1
        end_line = source.count("\n", 0, end) + 1
        result[match.group(1)] = {"start_line": start_line, "end_line": end_line, "source": source[match.start():end].rstrip()}
    return result


def _property_oracle(case_dir: Path) -> dict[str, Any]:
    oracle = yaml.safe_load((case_dir / "oracle.yaml").read_text(encoding="utf-8"))
    rows = []
    for section in ("executability", "properties"):
        include = str(oracle[section]["hidden_lemmas"])
        for item in oracle[section]["obligations"]:
            rows.append({
                "id": str(item["id"]),
                "lemma_name": str(item["lemma"]),
                "category": str(item["category"]),
                "trace_quantifier": "exists-trace" if section == "executability" else "all-traces",
                "expected_reference_verdict": "verified",
                "source_include": include,
            })
    return {"schema_version": "sylph-tr.hidden-property-ast/1.0", "properties": rows}


def _public_task(task_id: str, subset: str, metadata: dict[str, Any], actions: list[dict[str, Any]], **extra: Any) -> dict[str, Any]:
    return {
        "schema_version": PUBLIC_TASK_VERSION,
        "task_id": task_id,
        "subset": subset,
        "title": metadata["title"],
        "family": metadata["family"],
        "requirements": metadata["requirements"],
        "roles": metadata["roles"],
        "message_flow": metadata["flow"],
        "cryptographic_operations": metadata["crypto"],
        "compromise_conditions": metadata["compromise"],
        "visible_event_interface": actions,
        "deliverable": "A complete Tamarin theory satisfying the stated requirements." if subset == "generation" else "A repaired Tamarin theory plus a concise repair rationale.",
        **extra,
    }


def _strip_book_lemmas(source: str) -> str:
    marker = re.search(r"(?m)^// ==========================\n// Lemmas", source)
    if marker is None:
        raise ValueError("book model lemma marker not found")
    return source[:marker.start()].rstrip() + "\n\nend\n"


def build(output: Path) -> dict[str, Any]:
    if output.exists():
        shutil.rmtree(output)
    generation_public: list[dict[str, Any]] = []
    repair_public: list[dict[str, Any]] = []
    repair_index: list[dict[str, Any]] = []

    for case_id, metadata in CASE_METADATA.items():
        source_dir = LEGACY / case_id
        action_doc = yaml.safe_load((source_dir / "action_interface.yaml").read_text(encoding="utf-8"))
        actions = [{"name": row["name"], "arity": int(row["arity"]), "purpose": row["purpose"]} for row in action_doc["actions"]]
        generation_id = f"gen-{case_id.replace('_', '-')}"
        generation_public.append(_public_task(generation_id, "generation", metadata, actions))
        private = output / "generation" / "private" / generation_id
        private.mkdir(parents=True, exist_ok=True)
        for name in ("reference.spthy", "hidden_properties.spthy.inc", "hidden_reachability.spthy.inc", "oracle.yaml", "semantic_contract.yaml"):
            shutil.copy2(source_dir / name, private / name)
        _write_json(private / "property-ast.json", _property_oracle(source_dir))
        _write_json(private / "threat-model.json", {
            "schema_version": "sylph-tr.hidden-threat-model/1.0",
            "attacker": "Dolev-Yao network attacker",
            "compromise_conditions": metadata["compromise"],
            "assumptions": ["Perfect cryptography under the selected symbolic equational theory."],
        })
        _write_json(private / "review.json", {
            "status": "expert_review_pending",
            "independent_reviewers_required": 2,
            "independent_reviewers_completed": 0,
            "provenance": "adapted from the repository legacy benchmark; not claimed as independently expert-authored",
        })

        mutation_id = f"repair-{case_id.replace('_', '-')}-{metadata['mutation'].replace('_', '-')}"
        model_rel = f"repair/public/models/{mutation_id}.spthy"
        buggy_src = source_dir / metadata["buggy"]
        model_dst = output / model_rel
        model_dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(buggy_src, model_dst)
        repair_public.append(_public_task(mutation_id, "repair", metadata, actions, defective_model_path=model_rel))
        mutation_private = output / "repair" / "private" / mutation_id
        mutation_private.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source_dir / "reference.spthy", mutation_private / "reference-fix.spthy")
        shutil.copy2(source_dir / "hidden_properties.spthy.inc", mutation_private / "hidden_properties.spthy.inc")
        shutil.copy2(source_dir / "hidden_reachability.spthy.inc", mutation_private / "hidden_reachability.spthy.inc")
        shutil.copy2(source_dir / "oracle.yaml", mutation_private / "oracle.yaml")
        shutil.copy2(source_dir / "semantic_contract.yaml", mutation_private / "semantic_contract.yaml")
        shutil.copy2(private / "property-ast.json", mutation_private / "property-ast.json")
        shutil.copy2(private / "threat-model.json", mutation_private / "threat-model.json")
        reference_source = (source_dir / "reference.spthy").read_text(encoding="utf-8")
        defective_source = buggy_src.read_text(encoding="utf-8")
        oracle_doc = yaml.safe_load((source_dir / "oracle.yaml").read_text(encoding="utf-8"))
        obligation_to_lemma = {
            str(item["id"]): str(item["lemma"])
            for section in ("executability", "properties")
            for item in oracle_doc[section]["obligations"]
        }
        variant_doc = yaml.safe_load((source_dir / "variants.yaml").read_text(encoding="utf-8"))
        overrides = dict(variant_doc["variants"][0].get("property_overrides", {}))
        expected_verdicts = {lemma: "verified" for lemma in obligation_to_lemma.values()}
        expected_verdicts.update({obligation_to_lemma[key]: value for key, value in overrides.items()})
        reference_rules, defective_rules = _rules(reference_source), _rules(defective_source)
        changed = [name for name in sorted(set(reference_rules) | set(defective_rules)) if reference_rules.get(name, {}).get("source") != defective_rules.get(name, {}).get("source")]
        expected = list(metadata["fault_rules"])
        if set(changed) != set(expected):
            raise ValueError(f"{mutation_id}: detected rules {changed}, expected {expected}")
        patch = "".join(difflib.unified_diff(defective_source.splitlines(True), reference_source.splitlines(True), fromfile="defective.spthy", tofile="reference-fix.spthy"))
        (mutation_private / "fix.patch").write_text(patch, encoding="utf-8", newline="\n")
        ground_truth = {
            "schema_version": "sylph-tr.mutation-ground-truth/1.0",
            "mutation_id": mutation_id,
            "mutation_type": metadata["mutation"],
            "known_vulnerability": metadata["mutation"].replace("_", " "),
            "fault_rule_names": expected,
            "fault_locations": [
                {"rule": name, "defective_start_line": defective_rules[name]["start_line"], "defective_end_line": defective_rules[name]["end_line"]}
                for name in expected
            ],
            "reference_fix_path": "reference-fix.spthy",
            "fix_patch_path": "fix.patch",
            "causal_evaluation_unit": "Tamarin rule",
            "earliest_fault_generation_sequence": None,
            "expected_tamarin_verdicts": expected_verdicts,
            "attack_evidence_artifact": f"artifacts/paper-b-full/v8-security-benchmark-calibration/repair/{mutation_id}.json",
        }
        _write_json(mutation_private / "ground-truth.json", ground_truth)
        _write_json(mutation_private / "review.json", {
            "status": "expert_review_pending",
            "independent_reviewers_required": 2,
            "independent_reviewers_completed": 0,
            "mutation_is_mechanically_diff_bound": True,
        })
        repair_index.append({
            "task_id": mutation_id,
            "public_model_sha256": file_sha256(model_dst),
            "private_oracle_path": f"repair/private/{mutation_id}/ground-truth.json",
            "private_oracle_sha256": file_sha256(mutation_private / "ground-truth.json"),
        })

    # Named NSL calibration task and its classic Lowe-attack predecessor mutation.
    nsl_reference = BOOK / "needham-schroeder-lowe.spthy"
    nspk_defective = BOOK / "needham-schroeder.spthy"
    nsl_actions = [
        {"name": "Claim_Secret", "arity": 3, "purpose": "Claims one endpoint nonce as secret between peers."},
        {"name": "End_I", "arity": 4, "purpose": "Records initiator completion."},
        {"name": "End_R", "arity": 4, "purpose": "Records responder completion."},
        {"name": "Rev", "arity": 1, "purpose": "Records long-term private-key compromise."},
    ]
    generation_id = "gen-needham-schroeder-lowe"
    generation_public.append(_public_task(generation_id, "generation", NSL_METADATA, nsl_actions))
    private = output / "generation" / "private" / generation_id
    private.mkdir(parents=True, exist_ok=True)
    shutil.copy2(nsl_reference, private / "reference.spthy")
    (private / "hidden_properties.spthy.inc").write_text(NSL_AUTH_LEMMA, encoding="utf-8", newline="\n")
    _write_json(private / "property-ast.json", {
        "schema_version": "sylph-tr.hidden-property-ast/1.0",
        "properties": [
            {"lemma_name": "SylphTR_NSL_ResponderAuthentication", "category": "authentication", "trace_quantifier": "all-traces", "expected_reference_verdict": "verified", "source_include": "hidden_properties.spthy.inc"},
            {"lemma_name": "honest_execution_possible", "category": "executability", "trace_quantifier": "exists-trace", "expected_reference_verdict": "verified"},
        ],
    })
    _write_json(private / "threat-model.json", {"schema_version": "sylph-tr.hidden-threat-model/1.0", "attacker": "Dolev-Yao network attacker", "compromise_event": "Rev/1", "secrecy_exception": "either peer private key is revealed at any time"})
    _write_json(private / "review.json", {"status": "expert_review_pending", "independent_reviewers_required": 2, "independent_reviewers_completed": 0, "source_status": "published Tamarin book exercise; benchmark adaptation not independently reviewed"})

    mutation_id = "repair-needham-schroeder-lowe-identity-binding"
    model_rel = f"repair/public/models/{mutation_id}.spthy"
    defective_public = _strip_book_lemmas(nspk_defective.read_text(encoding="utf-8"))
    model_dst = output / model_rel
    model_dst.parent.mkdir(parents=True, exist_ok=True)
    model_dst.write_text(defective_public, encoding="utf-8", newline="\n")
    repair_public.append(_public_task(mutation_id, "repair", NSL_METADATA, nsl_actions, defective_model_path=model_rel))
    mutation_private = output / "repair" / "private" / mutation_id
    mutation_private.mkdir(parents=True, exist_ok=True)
    shutil.copy2(nspk_defective, mutation_private / "defective-with-oracle.spthy")
    shutil.copy2(nsl_reference, mutation_private / "reference-fix.spthy")
    (mutation_private / "hidden_properties.spthy.inc").write_text(NSL_AUTH_LEMMA, encoding="utf-8", newline="\n")
    defective_rules = _rules(nspk_defective.read_text(encoding="utf-8"))
    reference_rules = _rules(nsl_reference.read_text(encoding="utf-8"))
    patch = "".join(difflib.unified_diff(nspk_defective.read_text(encoding="utf-8").splitlines(True), nsl_reference.read_text(encoding="utf-8").splitlines(True), fromfile="NSPK-defective.spthy", tofile="NSLPK-reference-fix.spthy"))
    (mutation_private / "fix.patch").write_text(patch, encoding="utf-8", newline="\n")
    _write_json(mutation_private / "ground-truth.json", {
        "schema_version": "sylph-tr.mutation-ground-truth/1.0",
        "mutation_id": mutation_id,
        "mutation_type": "responder_identity_not_bound_in_message_2",
        "known_vulnerability": "Lowe man-in-the-middle attack against the original Needham-Schroeder public-key protocol",
        "fault_rule_names": ["I_2", "R_1"],
        "fault_locations": [{"rule": name, "defective_start_line": defective_rules[name]["start_line"], "defective_end_line": defective_rules[name]["end_line"]} for name in ("I_2", "R_1")],
        "reference_fix_path": "reference-fix.spthy",
        "fix_patch_path": "fix.patch",
        "causal_evaluation_unit": "Tamarin rule",
        "earliest_fault_generation_sequence": None,
        "expected_tamarin_verdicts": {"SylphTR_NSL_ResponderAuthentication": "falsified", "honest_execution_possible": "verified"},
        "attack_evidence_artifact": f"artifacts/paper-b-full/v8-security-benchmark-calibration/repair/{mutation_id}.json",
    })
    _write_json(mutation_private / "review.json", {"status": "expert_review_pending", "independent_reviewers_required": 2, "independent_reviewers_completed": 0, "source_status": "published Tamarin book model pair"})
    repair_index.append({"task_id": mutation_id, "public_model_sha256": file_sha256(model_dst), "private_oracle_path": f"repair/private/{mutation_id}/ground-truth.json", "private_oracle_sha256": file_sha256(mutation_private / "ground-truth.json")})

    # The published NSL model is valuable as a named-protocol stress case, but
    # its hidden authentication proof does not converge under the seed release's
    # 120-second automatic-proof budget.  Keep it available, never count the
    # timeout as a proof, and exclude its uncalibrated mutation from the primary
    # repair set until a reviewed source lemma/proof strategy is supplied.
    stress_task = generation_public.pop()
    stress_task["scoring_track"] = "stress_nonprimary"
    stress_task["known_calibration_limit"] = "hidden authentication proof exceeds the 120-second automatic Tamarin budget"
    stress_private = output / "stress" / "private" / generation_id
    stress_private.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(private), str(stress_private))
    repair_public.pop()
    repair_index.pop()
    model_dst.unlink()
    shutil.rmtree(mutation_private)
    _write_jsonl(output / "stress" / "public" / "tasks.jsonl", [stress_task])

    _write_jsonl(output / "generation" / "public" / "tasks.jsonl", generation_public)
    _write_jsonl(output / "repair" / "public" / "tasks.jsonl", repair_public)
    _write_jsonl(output / "repair" / "private" / "mutations.jsonl", repair_index)
    _write_json(output / "sources.json", {
        "schema_version": "sylph-tr.security-benchmark-sources/1.0",
        "sources": [
            {"id": "tamarin-nsl-book", "url": "https://tamarin-prover.com/manual/master/book/009_precomputation.html", "local_path": nsl_reference.relative_to(ROOT).as_posix(), "use": "named protocol non-primary stress case"},
            {"id": "rfc8446", "url": "https://www.rfc-editor.org/rfc/rfc8446.html", "use": "future TLS-style task design; no task claimed in seed release"},
            {"id": "noise-spec", "url": "https://noiseprotocol.org/noise.html", "use": "future Noise-style task design; no task claimed in seed release"},
            {"id": "openid4vci", "url": "https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0-final.html", "use": "future holder-binding task design; no task claimed in seed release"},
        ],
    })
    _write_json(output / "schema.json", {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": SCHEMA_VERSION,
        "title": "Paper-B Security Benchmark",
        "description": "A two-subset public/private benchmark. Prompt builders may read only */public/* paths.",
        "review_status_enum": ["expert_review_pending", "expert_reviewed"],
        "private_oracle_schema": PRIVATE_ORACLE_VERSION,
    })
    _write_json(output / "README.json", {
        "name": "Paper-B Security Benchmark v1 seed release",
        "generation_tasks": len(generation_public),
        "repair_tasks": len(repair_public),
        "stress_tasks": 1,
        "publication_gate": "Results are pilot-only until every selected task has two independent expert reviews and contamination audit passes.",
        "prompt_boundary": "Only generation/public and repair/public may be supplied to a model. All private paths are evaluator-only.",
        "primary_endpoints": ["executability_proved", "security_goal_proved", "semantic_fidelity_passed"],
        "repair_endpoints": ["security_goal_proved_after_repair", "semantic_preservation", "fault_rule_precision", "fault_rule_recall", "top_k_fault_hit", "rollback_safe_before_or_at_fault"],
    })
    files = []
    for path in sorted(output.rglob("*")):
        if path.is_file() and path.name != "manifest.json":
            files.append({"path": path.relative_to(output).as_posix(), "sha256": file_sha256(path), "bytes": path.stat().st_size})
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "release_id": "security-benchmark-v1-seed",
        "built_at": datetime.now(timezone.utc).isoformat(),
        "generation_task_count": len(generation_public),
        "repair_task_count": len(repair_public),
        "stress_task_count": 1,
        "expert_reviewed_task_count": 0,
        "expert_review_pending_task_count": len(generation_public) + len(repair_public) + 1,
        "files": files,
        "dataset_sha256": canonical_sha256(files),
    }
    _write_json(output / "manifest.json", manifest)
    audit = audit_benchmark(output)
    _write_json(output / "AUDIT.json", audit)
    if not audit["passed"]:
        raise ValueError(f"benchmark audit failed: {audit['violations']}")
    return {"manifest": manifest, "audit": audit}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args()
    result = build(args.output.resolve())
    print(json.dumps({"output": str(args.output.resolve()), "generation_tasks": result["manifest"]["generation_task_count"], "repair_tasks": result["manifest"]["repair_task_count"], "audit_passed": result["audit"]["passed"], "dataset_sha256": result["manifest"]["dataset_sha256"]}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
