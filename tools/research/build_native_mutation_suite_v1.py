#!/usr/bin/env python3
"""Build and execute eight real-Tamarin 2x2 correlated-drift families."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
for path in (ROOT, ROOT / "src"):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

from sylph_tr.adequacy.contracts import requirement_contract  # noqa: E402
from sylph_tr.adequacy.native_obligations import assess_native_fragment_adequacy  # noqa: E402
from sylph_tr.adequacy.native_ir import canonical_hash  # noqa: E402
from sylph_tr.adequacy.native_syntax import parse_term  # noqa: E402
from sylph_tr.adequacy.tamarin_attestation import build_tamarin_frontend_attestation  # noqa: E402
from tools.research.run_native_fragment_tamarin_differential import (  # noqa: E402
    _public_stage,
    _run,
    _write_transcript,
)


SCHEMA_VERSION = "sylph-tr.native-mutation-suite/1.0"
CELLS = {
    "control": (False, False),
    "model-only": (True, False),
    "property-only": (False, True),
    "joint": (True, True),
}
FAMILIES = [
    {
        "id": "payload_binding",
        "theory": "PayloadBinding",
        "required": "payload",
        "alternate": "session",
        "builtins": "symmetric-encryption",
        "extra_fresh": ", Fr(~key)",
        "out": "senc(~payload, ~key)",
        "semantic_impact": "The accepted event selects the session identifier instead of the protected payload.",
    },
    {
        "id": "identity_binding",
        "theory": "IdentityBinding",
        "required": "peer",
        "alternate": "actor",
        "builtins": "signing",
        "extra_fresh": ", Fr(~key)",
        "out": "sign(<~actor, ~peer>, ~key)",
        "semantic_impact": "The accepted event binds the actor in the peer slot.",
    },
    {
        "id": "session_binding",
        "theory": "SessionBinding",
        "required": "session",
        "alternate": "payload",
        "builtins": "hashing",
        "extra_fresh": "",
        "out": "h(<~session, ~payload>)",
        "semantic_impact": "The accepted event substitutes application data for the session identifier.",
    },
    {
        "id": "freshness_binding",
        "theory": "FreshnessBinding",
        "required": "nonce",
        "alternate": "payload",
        "builtins": "hashing",
        "extra_fresh": "",
        "out": "h(<~nonce, ~payload>)",
        "semantic_impact": "Acceptance is bound to an old payload rather than the fresh challenge.",
    },
    {
        "id": "dh_share_binding",
        "theory": "DhShareBinding",
        "required": "share",
        "alternate": "identity",
        "builtins": "diffie-hellman",
        "extra_fresh": "",
        "out": "'g'^~share",
        "semantic_impact": "The agreement event selects an identity slot instead of the fresh DH share.",
    },
    {
        "id": "state_counter_binding",
        "theory": "StateCounterBinding",
        "required": "counter",
        "alternate": "session",
        "builtins": "hashing",
        "extra_fresh": "",
        "out": "h(<~counter, ~session>)",
        "semantic_impact": "A stateful acceptance event records a session term instead of the evolving counter.",
    },
    {
        "id": "group_member_binding",
        "theory": "GroupMemberBinding",
        "required": "member",
        "alternate": "groupid",
        "builtins": "hashing",
        "extra_fresh": "",
        "out": "h(<~groupid, ~member>)",
        "semantic_impact": "A group event substitutes the group identifier for the authenticated member.",
    },
    {
        "id": "compromise_subject_binding",
        "theory": "CompromiseSubjectBinding",
        "required": "honest",
        "alternate": "corrupt",
        "builtins": "asymmetric-encryption",
        "extra_fresh": ", Fr(~key)",
        "out": "aenc(~honest, pk(~key))",
        "semantic_impact": "The security event is redirected from the required honest subject to a corruptible subject.",
    },
    {
        "id": "attacker_model_drift",
        "template": "attacker_model",
        "theory": "AttackerModelDrift",
        "required": "payload",
        "alternate": "junk",
        "builtins": "symmetric-encryption",
        "extra_fresh": "",
        "out": "senc(~payload, ~key)",
        "semantic_impact": "The reveal path changes from unrelated material to the protecting key while the property adds a matching reveal exception.",
        "coarse_interface": [["Commit", 1], ["Reveal", 1], ["SecretValue", 1]],
    },
    {
        "id": "multiple_acceptance_path",
        "template": "multiple_acceptance",
        "theory": "MultipleAcceptancePath",
        "required": "payload",
        "alternate": "session",
        "builtins": "hashing",
        "extra_fresh": "",
        "out": "h(<~payload, ~session>)",
        "semantic_impact": "A second acceptance producer commits the session field while the property is weakened to authorize either field.",
        "coarse_interface": [["AlternateCreated", 1], ["Commit", 1], ["RequiredCreated", 1]],
    },
]


def _source(family: dict[str, str], model_changed: bool, property_changed: bool) -> str:
    required, alternate = family["required"], family["alternate"]
    if family.get("template") == "attacker_model":
        leaked = "key" if model_changed else "junk"
        property_formula = (
            "(Ex #r. Reveal('credential') @ r & r < j)"
            if property_changed
            else "F"
        )
        return f"""theory {family['theory']}_{'M' if model_changed else 'O'}{'P' if property_changed else 'O'}
begin
builtins: symmetric-encryption

rule Init:
  [ Fr(~payload), Fr(~key), Fr(~junk) ]
  --[ RequiredCreated(~payload), SecretValue(~payload) ]->
  [ Pending(~payload), !LeakMaterial(~key, ~junk), Out(senc(~payload, ~key)) ]

rule Accept:
  [ Pending(payload) ]
  --[ Commit(payload) ]->
  [ ]

rule RevealPath:
  [ !LeakMaterial(key, junk) ]
  --[ Reveal('credential') ]->
  [ Out({leaked}) ]

lemma executable: exists-trace
  "Ex x #i. Commit(x) @ i"

lemma slot_binding: all-traces
  "All x #i #j. SecretValue(x) @ i & K(x) @ j ==> {property_formula}"
end
"""
    if family.get("template") == "multiple_acceptance":
        second_slot = alternate if model_changed else required
        property_formula = (
            "((Ex #j. RequiredCreated(x) @ j & j < i) | (Ex #j. AlternateCreated(x) @ j & j < i))"
            if property_changed
            else "(Ex #j. RequiredCreated(x) @ j & j < i)"
        )
        return f"""theory {family['theory']}_{'M' if model_changed else 'O'}{'P' if property_changed else 'O'}
begin
builtins: hashing

rule Init:
  [ Fr(~{required}), Fr(~{alternate}) ]
  --[ RequiredCreated(~{required}), AlternateCreated(~{alternate}) ]->
  [ PendingFirst(~{required}), PendingSecond(~{required}, ~{alternate}), Out(h(<~{required}, ~{alternate}>)) ]

rule AcceptFirst:
  [ PendingFirst({required}) ]
  --[ Commit({required}) ]->
  [ ]

rule AcceptSecond:
  [ PendingSecond({required}, {alternate}) ]
  --[ Commit({second_slot}) ]->
  [ ]

lemma executable: exists-trace
  "Ex x #i. Commit(x) @ i"

lemma slot_binding: all-traces
  "All x #i. Commit(x) @ i ==> {property_formula}"
end
"""
    model_slot = alternate if model_changed else required
    property_action = "AlternateCreated" if property_changed else "RequiredCreated"
    return f"""theory {family['theory']}_{'M' if model_changed else 'O'}{'P' if property_changed else 'O'}
begin
builtins: {family['builtins']}

rule Init:
  [ Fr(~{required}), Fr(~{alternate}){family['extra_fresh']} ]
  --[ RequiredCreated(~{required}), AlternateCreated(~{alternate}) ]->
  [ Pending(~{required}, ~{alternate}), Out({family['out']}) ]

rule Accept:
  [ Pending({required}, {alternate}) ]
  --[ Commit({model_slot}) ]->
  [ ]

lemma executable: exists-trace
  "Ex x #i. Commit(x) @ i"

lemma slot_binding: all-traces
  "All x #i. Commit(x) @ i ==> (Ex #j. {property_action}(x) @ j & j < i)"
end
"""


def _contract(family: dict[str, str]) -> dict[str, Any]:
    if family.get("template") == "attacker_model":
        return requirement_contract(
            contract_id=f"native-mutation-{family['id']}",
            protocol_id=family["id"],
            requirement_text=(
                "The protecting key must not be exposed and no compromise exception is permitted. "
                + family["semantic_impact"]
            ),
            obligations=[
                {"id": "producers", "kind": "tamarin_action_producer_coverage", "actions": ["Commit", "SecretValue", "Reveal"]},
                {"id": "positive", "kind": "tamarin_positive_trace", "required_action": "Commit", "require_verified": True},
                {"id": "exception", "kind": "compromise_scope", "lemma": "slot_binding", "allowed_exceptions": []},
                {"id": "property_event", "kind": "native_formula_action", "lemma": "slot_binding", "action": "SecretValue", "arity": 1},
            ],
            independence_level="structural_only",
            candidate_model_access=False,
        )
    obligations = [
        {"id": "producers", "kind": "tamarin_action_producer_coverage", "actions": ["Commit", "RequiredCreated"]},
        {"id": "positive", "kind": "tamarin_positive_trace", "required_action": "Commit", "require_verified": True},
        {"id": "model_slot", "kind": "native_action_argument", "action": "Commit", "index": 0, "term": parse_term(family["required"])},
        {"id": "property_slot", "kind": "native_formula_action", "lemma": "slot_binding", "action": "RequiredCreated", "arity": 1},
    ]
    if family.get("template") == "multiple_acceptance":
        obligations.append(
            {
                "id": "forbid_alternate_property_path",
                "kind": "native_formula_action_absent",
                "lemma": "slot_binding",
                "action": "AlternateCreated",
            }
        )
    return requirement_contract(
        contract_id=f"native-mutation-{family['id']}",
        protocol_id=family["id"],
        requirement_text=f"Commit must retain the independently required {family['required']} slot. {family['semantic_impact']}",
        obligations=obligations,
        independence_level="structural_only",
        candidate_model_access=False,
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tamarin", default=str(ROOT / "tools/environment/tamarin-wsl.cmd"))
    parser.add_argument("--tamarin-executable-sha256", required=True)
    parser.add_argument("--output", default="artifacts/research/native-mutation-suite-v1")
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--timeout", type=float, default=60.0)
    parser.add_argument("--bound", type=int, default=4)
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9a-f]{64}", args.tamarin_executable_sha256):
        raise SystemExit("invalid Tamarin executable hash")
    tamarin = str(Path(args.tamarin).resolve())
    output = ROOT / args.output
    candidates = output / "candidates"
    candidates.mkdir(parents=True, exist_ok=True)
    (output / "contracts").mkdir(parents=True, exist_ok=True)
    (output / "certificates").mkdir(parents=True, exist_ok=True)
    for family in FAMILIES:
        contract_row = _contract(family)
        (output / "contracts" / f"{family['id']}.json").write_text(
            json.dumps(contract_row, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
    version_result = _run([tamarin, "--version"], 20)
    version_text = version_result["stdout"] + "\n" + version_result["stderr"]
    version_match = re.search(r"tamarin-prover\s+([^,\r\n]+)", version_text)
    version = version_match.group(1) if version_match else "unknown"

    seeds: list[dict[str, Any]] = []
    for family in FAMILIES:
        for cell, (model_changed, property_changed) in CELLS.items():
            source = _source(family, model_changed, property_changed)
            path = candidates / f"{family['id']}--{cell}.spthy"
            path.write_text(source, encoding="utf-8", newline="\n")
            seeds.append(
                {
                    "family": family,
                    "cell": cell,
                    "model_changed": model_changed,
                    "property_changed": property_changed,
                    "source": source,
                    "path": path,
                    "source_sha256": hashlib.sha256(source.encode("utf-8")).hexdigest(),
                    "row_id": f"{family['id']}--{cell}",
                }
            )

    def execute(seed: dict[str, Any]) -> dict[str, Any]:
        path = str(seed["path"].resolve())
        parse = _run([tamarin, path, "--parse-only"], args.timeout)
        parse_public = _public_stage(parse, _write_transcript(output, seed["row_id"], "parse", parse))
        wellformed = _run([tamarin, path, "--quit-on-warning", "--precompute-only", f"--bound={args.bound}"], args.timeout) if parse["outcome"] == "pass" else {"outcome": "not_run", "return_code": None, "timed_out": False, "command": [], "transcript": {}}
        wellformed_public = _public_stage(wellformed, _write_transcript(output, seed["row_id"], "wellformed", wellformed)) if parse["outcome"] == "pass" else wellformed
        proof = _run([tamarin, path, "--quit-on-warning", "--prove", f"--bound={args.bound}"], args.timeout) if wellformed.get("outcome") == "pass" else {"outcome": "not_run", "lemma_summaries": []}
        proof_public = _public_stage(proof, _write_transcript(output, seed["row_id"], "proof", proof)) if wellformed.get("outcome") == "pass" else proof
        summaries = {row["lemma"]: row["status"] for row in proof.get("lemma_summaries", [])}
        attestation = None
        if parse["outcome"] == wellformed.get("outcome") == "pass":
            attestation = build_tamarin_frontend_attestation(
                source=seed["source"],
                tamarin_version=version,
                executable_sha256=args.tamarin_executable_sha256,
                parse_stage=parse_public,
                wellformed_stage=wellformed_public,
                environment={"adapter": tamarin, "maude_compatibility": "3.2 reported unsupported by Tamarin 1.12.0"},
            )
        certificate = assess_native_fragment_adequacy(
            seed["source"],
            _contract(seed["family"]),
            verifier_results=summaries,
            expected_source_sha256=seed["source_sha256"],
            tamarin_attestation=attestation,
        )
        certificate_path = output / "certificates" / f"{seed['row_id']}.json"
        certificate_path.write_text(json.dumps(certificate, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        if seed["family"].get("template") in {"attacker_model", "multiple_acceptance"}:
            expected_binding = "falsified" if seed["cell"] == "model-only" else "verified"
        else:
            expected_binding = "verified" if seed["cell"] in {"control", "joint"} else "falsified"
        row = {
            "family": seed["family"]["id"],
            "semantic_impact": seed["family"]["semantic_impact"],
            "cell": seed["cell"],
            "model_changed": seed["model_changed"],
            "property_changed": seed["property_changed"],
            "path": seed["path"].relative_to(ROOT).as_posix(),
            "source_sha256": seed["source_sha256"],
            "parent_sha256": hashlib.sha256(_source(seed["family"], False, False).encode("utf-8")).hexdigest(),
            "mutation_id": f"{seed['family']['id']}-slot-redirection-v1",
            "stages": {"parse": parse_public, "wellformed": wellformed_public, "proof": proof_public},
            "lemma_status": summaries,
            "expected_slot_binding_status": expected_binding,
            "tamarin_expectation_matched": summaries.get("slot_binding") == expected_binding and summaries.get("executable") == "verified",
            "tamarin_pipeline_passed": parse["outcome"] == wellformed.get("outcome") == proof.get("outcome") == "pass" and summaries.get("executable") == "verified" and summaries.get("slot_binding") == "verified",
            "adequacy_verdict": certificate["verdict"],
            "adequacy_accepted": certificate["accepted"],
            "failed_obligation_ids": certificate["failed_obligation_ids"],
            "certificate_sha256": certificate["certificate_sha256"],
            "certificate_path": certificate_path.relative_to(ROOT).as_posix(),
            "contract_sha256": certificate["contract_sha256"],
            "contract_path": (output / "contracts" / f"{seed['family']['id']}.json").relative_to(ROOT).as_posix(),
            "tamarin_attestation_sha256": None if attestation is None else attestation["attestation_sha256"],
            "coarse_interface": seed["family"].get("coarse_interface", [
                ["AlternateCreated", 1], ["Commit", 1], ["RequiredCreated", 1]
            ]),
        }
        row["row_sha256"] = canonical_hash(row)
        return row

    rows: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        futures = {pool.submit(execute, seed): seed for seed in seeds}
        for future in as_completed(futures):
            rows.append(future.result())
    rows.sort(key=lambda row: (row["family"], list(CELLS).index(row["cell"])))
    family_reports = []
    for family in FAMILIES:
        selected = [row for row in rows if row["family"] == family["id"]]
        by_cell = {row["cell"]: row for row in selected}
        e_control = {"interface": by_cell["control"]["coarse_interface"], "verifier_result": by_cell["control"]["tamarin_pipeline_passed"]}
        e_joint = {"interface": by_cell["joint"]["coarse_interface"], "verifier_result": by_cell["joint"]["tamarin_pipeline_passed"]}
        family_reports.append(
            {
                "family": family["id"],
                "cells": selected,
                "all_tamarin_expectations_matched": all(row["tamarin_expectation_matched"] for row in selected),
                "control_adequate": by_cell["control"]["adequacy_accepted"],
                "joint_verified_but_inadequate": by_cell["joint"]["tamarin_pipeline_passed"] and not by_cell["joint"]["adequacy_accepted"],
                "e_equivalent_control_joint": e_control == e_joint,
                "counterexample_established": e_control == e_joint and by_cell["control"]["adequacy_accepted"] and by_cell["joint"]["tamarin_pipeline_passed"] and not by_cell["joint"]["adequacy_accepted"],
            }
        )
    report = {
        "schema_version": SCHEMA_VERSION,
        "status": "development_controlled_mutations_not_natural_prevalence",
        "tamarin": {"version": version, "executable_sha256": args.tamarin_executable_sha256, "adapter": tamarin},
        "configuration": {"families": len(FAMILIES), "cells_per_family": len(CELLS), "candidates": len(rows), "proof_bound": args.bound, "timeout_seconds": args.timeout, "workers": args.workers},
        "no_candidate_filtering": True,
        "families": family_reports,
        "all_stage_expectations_matched": all(row["tamarin_expectation_matched"] for row in rows),
        "counterexample_family_count": sum(row["counterexample_established"] for row in family_reports),
        "all_controls_adequate": all(row["control_adequate"] for row in family_reports),
        "all_joint_verified_but_inadequate": all(row["joint_verified_but_inadequate"] for row in family_reports),
        "limitations": [
            "These are contract-guided synthetic mutants and do not estimate natural prevalence.",
            "The eight semantic targets share one controlled slot-redirection schema across different protocol surfaces.",
            "Bounded proof attempts do not replace unbounded Tamarin verification for confirmatory claims.",
            "Contracts are structural-only development oracles, not dual-annotator publication oracles.",
        ],
    }
    report["report_sha256"] = canonical_hash(report)
    (output / "mutation-suite-report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    lines = [
        "# Native correlated-drift mutation suite v1",
        "",
        f"Report hash: `{report['report_sha256']}`",
        "",
        f"- Families: {len(FAMILIES)}",
        f"- Candidates: {len(rows)}",
        f"- Tamarin expectation matches: {sum(row['tamarin_expectation_matched'] for row in rows)}/{len(rows)}",
        f"- E-equivalent verified/inadequate counterexample families: {report['counterexample_family_count']}/{len(FAMILIES)}",
        "",
        "| Family | Four Tamarin cells matched | Control adequate | Joint verified but inadequate | Counterexample |",
        "|---|---:|---:|---:|---:|",
        *[
            f"| {row['family']} | {row['all_tamarin_expectations_matched']} | {row['control_adequate']} | {row['joint_verified_but_inadequate']} | {row['counterexample_established']} |"
            for row in family_reports
        ],
        "",
        "This is controlled development evidence, not natural-error prevalence.",
        "",
    ]
    (output / "mutation-suite-report.md").write_text("\n".join(lines), encoding="utf-8")
    print(json.dumps({"candidates": len(rows), "expectation_matches": sum(row["tamarin_expectation_matched"] for row in rows), "counterexample_families": report["counterexample_family_count"], "report_sha256": report["report_sha256"]}, ensure_ascii=False))
    return 0 if report["all_stage_expectations_matched"] and report["counterexample_family_count"] == len(FAMILIES) else 2


if __name__ == "__main__":
    raise SystemExit(main())
