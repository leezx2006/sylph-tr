#!/usr/bin/env python3
"""Run a retained small-sample validation of the revised Paper-A boundary.

This is a retrospective development smoke experiment, not a prevalence study.
It runs real Tamarin on a fixed mixed sample, audits the canonical observation,
replays two frozen 2x2 drift families, and validates annotation information-flow
mechanisms without impersonating human annotators.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sylph_tr.adequacy.claim_scope import claim_scope_manifest, e_equivalent, project_declared_e  # noqa: E402
from sylph_tr.adequacy.annotation import (  # noqa: E402
    AnnotationWorkflowError,
    adjudicate_annotations,
    annotation_agreement,
    make_blind_annotation_packet,
    make_family_annotation_template,
    submit_blind_annotation,
    validate_blind_annotation_packet,
    validate_oracle_evidence,
)
from sylph_tr.adequacy.core.canonical_ir import build_canonical_observation  # noqa: E402
from sylph_tr.adequacy.native_frontend import observe_native_fragment  # noqa: E402
from sylph_tr.adequacy.native_ir import canonical_hash  # noqa: E402
from sylph_tr.adequacy.public import certify_native_candidate  # noqa: E402
from sylph_tr.adequacy.tamarin_attestation import build_tamarin_frontend_attestation  # noqa: E402


SCHEMA_VERSION = "sylph-tr.paper-a-architecture-smoke/1.0"
SAMPLES = (
    ("gpt-symmetric", "natural_gpt56", "artifacts/research/gpt56-sol-native-tamarin-v1/candidates/pilot-symmetric.spthy"),
    ("gpt-public-key", "natural_gpt56", "artifacts/research/gpt56-sol-native-tamarin-v1/candidates/pilot-public_key.spthy"),
    ("gpt-signature", "natural_gpt56", "artifacts/research/gpt56-sol-native-tamarin-v1/candidates/pilot-signature.spthy"),
    ("gpt-signed-dh", "natural_gpt56", "artifacts/research/gpt56-sol-native-tamarin-v1/candidates/extended-signed-dh.spthy"),
    ("gpt-challenge", "natural_gpt56", "artifacts/research/gpt56-sol-native-tamarin-v1/candidates/extended-one-time-challenge.spthy"),
    ("gpt-compromise", "natural_gpt56", "artifacts/research/gpt56-sol-native-tamarin-v1/candidates/extended-compromise-boundary.spthy"),
    ("negative-parse", "negative_control", "tests/fixtures/parse_error.spthy"),
    ("negative-wellformed", "negative_control", "tests/fixtures/wellformed_error.spthy"),
    ("coverage-nsl", "coverage_control", "third_party/tamarin-book/Tamarin Prover book 0.9.5 theories and exercises/exercises/needham-schroeder-lowe.spthy"),
    ("coverage-challenge", "coverage_control", "third_party/tamarin-book/Tamarin Prover book 0.9.5 theories and exercises/theories/SimpleChallengeResponse.spthy"),
)
SUMMARY_RE = re.compile(r"(?m)^\s*([A-Za-z][A-Za-z0-9_]*)\s+\((exists-trace|all-traces)\):\s+([A-Za-z_-]+)\b")


def file_hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    os.replace(temporary, path)


def run(command: list[str], timeout: float) -> dict[str, Any]:
    started = time.perf_counter()
    completed = subprocess.run(
        command, cwd=ROOT, text=True, encoding="utf-8", errors="replace",
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, check=False,
    )
    combined = completed.stdout + "\n" + completed.stderr
    return {
        "outcome": "pass" if completed.returncode == 0 else "fail",
        "return_code": completed.returncode,
        "timed_out": False,
        "duration_seconds": round(time.perf_counter() - started, 6),
        "command": command,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
        "stdout_sha256": hashlib.sha256(completed.stdout.encode()).hexdigest(),
        "stderr_sha256": hashlib.sha256(completed.stderr.encode()).hexdigest(),
        "lemma_summaries": [
            {"lemma": match.group(1), "trace_quantifier": match.group(2), "status": match.group(3).lower()}
            for match in SUMMARY_RE.finditer(combined)
        ],
    }


def timed_run(command: list[str], timeout: float) -> dict[str, Any]:
    try:
        return run(command, timeout)
    except subprocess.TimeoutExpired as exc:
        stdout = str(exc.stdout or "")
        stderr = str(exc.stderr or "")
        return {
            "outcome": "timeout", "return_code": None, "timed_out": True,
            "duration_seconds": timeout, "command": command, "stdout": stdout, "stderr": stderr,
            "stdout_sha256": hashlib.sha256(stdout.encode()).hexdigest(),
            "stderr_sha256": hashlib.sha256(stderr.encode()).hexdigest(), "lemma_summaries": [],
        }


def public_stage(output: Path, case_id: str, stage: str, result: dict[str, Any]) -> dict[str, Any]:
    relative = Path("transcripts") / case_id / f"{stage}.txt.gz"
    target = output / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = (
        "COMMAND\n" + json.dumps(result["command"], ensure_ascii=False)
        + "\n\nSTDOUT\n" + result["stdout"] + "\n\nSTDERR\n" + result["stderr"]
    ).encode("utf-8")
    with target.open("wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as handle:
            handle.write(payload)
    transcript = {
        "path": relative.as_posix(), "uncompressed_bytes": len(payload),
        "uncompressed_sha256": hashlib.sha256(payload).hexdigest(),
        "gzip_sha256": file_hash(target),
    }
    return {key: value for key, value in result.items() if key not in {"stdout", "stderr"}} | {"transcript": transcript}


def mutation_replay(output: Path) -> dict[str, Any]:
    path = ROOT / "artifacts/research/native-mutation-suite-v2/mutation-suite-report.json"
    report = json.loads(path.read_text(encoding="utf-8"))
    supplied = report.get("report_sha256")
    unhashed = dict(report)
    unhashed.pop("report_sha256", None)
    if supplied != canonical_hash(unhashed):
        raise ValueError("mutation report hash mismatch")
    selected = []
    for family_name in ("payload_binding", "multiple_acceptance_path"):
        family = next(row for row in report["families"] if row["family"] == family_name)
        contract = json.loads((ROOT / family["cells"][0]["contract_path"]).read_text(encoding="utf-8"))
        cells = []
        for cell in family["cells"]:
            source_path = ROOT / cell["path"]
            certificate_path = ROOT / cell["certificate_path"]
            certificate = json.loads(certificate_path.read_text(encoding="utf-8"))
            supplied_certificate_hash = certificate.get("certificate_sha256")
            certificate_payload = dict(certificate)
            certificate_payload.pop("certificate_sha256", None)
            if (
                file_hash(source_path) != cell["source_sha256"]
                or supplied_certificate_hash != cell["certificate_sha256"]
                or canonical_hash(certificate_payload) != supplied_certificate_hash
            ):
                raise ValueError(f"mutation artifact binding failed: {family_name}/{cell['cell']}")
            source = source_path.read_text(encoding="utf-8")
            production_certificate = certify_native_candidate(
                requirement_text=contract["requirement_text"], contract=contract,
                source=source,
                tamarin_attestation=certificate["tamarin_attestation_validation"]["attestation"],
                verifier_results=cell["lemma_status"],
                expected_source_sha256=cell["source_sha256"],
                require_candidate_blind=False,
            )
            production_path = output / "production-certificates" / f"{family_name}--{cell['cell']}.json"
            write_json(production_path, production_certificate)
            cells.append({
                "cell": cell["cell"], "tamarin_pipeline_passed": cell["tamarin_pipeline_passed"],
                "adequacy_accepted": cell["adequacy_accepted"], "source_sha256": cell["source_sha256"],
                "production_v2_decision": production_certificate["decision"],
                "production_v2_accepted": production_certificate["accepted"],
                "production_v2_certificate_sha256": production_certificate["certification_sha256"],
                "production_v2_certificate_path": production_path.relative_to(output).as_posix(),
                "all_obligations_have_source_witness_status": all(
                    row.get("source_witness_status") in {"pass", "not_applicable_contract_only"}
                    for row in production_certificate["obligations"]
                ),
            })
        control = next(row for row in family["cells"] if row["cell"] == "control")
        joint = next(row for row in family["cells"] if row["cell"] == "joint")
        left = project_declared_e(
            observe_native_fragment((ROOT / control["path"]).read_text(encoding="utf-8")),
            verifier_results=control["lemma_status"],
        )
        right = project_declared_e(
            observe_native_fragment((ROOT / joint["path"]).read_text(encoding="utf-8")),
            verifier_results=joint["lemma_status"],
        )
        selected.append({
            "family": family_name, "cells": cells,
            "control_joint_e_equivalent_under_E_native_coarse_v1": e_equivalent(left, right),
            "control_adequate": control["adequacy_accepted"],
            "joint_verified_but_inadequate": bool(joint["tamarin_pipeline_passed"] and not joint["adequacy_accepted"]),
        })
    return {
        "source_report_sha256": supplied, "families": selected,
        "joint_internal_survival": sum(next(c for c in row["cells"] if c["cell"] == "joint")["tamarin_pipeline_passed"] for row in selected),
        "joint_firewall_rejection": sum(not next(c for c in row["cells"] if c["cell"] == "joint")["adequacy_accepted"] for row in selected),
        "denominator": len(selected),
        "evidence_class": "retrospective frozen controlled mutations; not natural prevalence",
    }


def annotation_mechanism_replay() -> dict[str, Any]:
    requirement = "A complete honest execution must produce Accept and no compromise exception is permitted."
    template = make_family_annotation_template(
        template_id="architecture-smoke-request-response-v1",
        protocol_family="request-response",
        allowed_obligation_kinds=["tamarin_action_producer_coverage"],
        interpretation_rules=["Record only acceptance production explicitly named by the requirement."],
    )
    packet = make_blind_annotation_packet(
        packet_id="architecture-smoke-blind", protocol_id="smoke",
        split="development", requirement_text=requirement,
        protocol_family="request-response", family_template=template,
    )
    obligation = {
        "id": "accept-producer", "kind": "tamarin_action_producer_coverage",
        "component": "T+", "actions": ["Accept"],
    }
    dispositions = {
        "T+": {"status": "covered", "rationale": "The requirement explicitly names a complete acceptance."},
        "T-": {"status": "not_applicable", "rationale": "This method fixture does not encode a forbidden trace."},
        "B": {"status": "not_applicable", "rationale": "No binding noun is present in the fixture."},
        "X": {"status": "not_applicable", "rationale": "The fixture permits no exception."},
    }
    access = {
        "candidate_artifacts_accessed": False, "generator_context_accessed": False,
        "other_annotation_accessed": False, "direct_annotator_coordination": False,
    }
    left = submit_blind_annotation(
        packet, annotator_code="fixture-a", obligations=[obligation],
        candidate_access_attestation=False, component_dispositions=dispositions,
        access_attestation=access,
    )
    right = submit_blind_annotation(
        packet, annotator_code="fixture-b", obligations=[obligation],
        candidate_access_attestation=False, component_dispositions=dispositions,
        access_attestation=access,
    )
    adjudicated = adjudicate_annotations(
        packet, left, right, adjudicator_code="fixture-c",
        resolved_obligations=[obligation],
        adjudication_rationale="Synthetic method fixture: both locked submissions select the explicit event.",
    )
    leaked = dict(packet)
    leaked["candidate"] = "forbidden"
    leaked.pop("packet_sha256", None)
    leaked["packet_sha256"] = canonical_hash(leaked)
    same_identity_rejected = False
    try:
        adjudicate_annotations(
            packet, left, left, adjudicator_code="fixture-c",
            resolved_obligations=[obligation], adjudication_rationale="must reject",
        )
    except AnnotationWorkflowError:
        same_identity_rejected = True
    return {
        "status": "synthetic_mechanism_validation_not_human_annotation",
        "packet_valid": validate_blind_annotation_packet(packet)["passed"],
        "candidate_bearing_packet_rejected": not validate_blind_annotation_packet(leaked)["passed"],
        "distinct_annotator_identity_enforced": same_identity_rejected,
        "oracle_evidence_replays": validate_oracle_evidence(
            adjudicated["contract"], adjudicated["oracle_evidence"]
        )["passed"],
        "agreement_fixture": annotation_agreement(left, right),
        "protocol_family_template_sha256": template["template_sha256"],
        "error_independence_claimed": False,
        "human_agreement_or_adequacy_estimate": None,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tamarin", type=Path, default=ROOT / "tools/environment/tamarin-wsl.cmd")
    parser.add_argument("--tamarin-executable-sha256", default="9d3fcbaa65aeea244cff5b8074338d129427161cc8b02e5aee72d30ee072acc9")
    parser.add_argument("--output", type=Path, default=ROOT / "artifacts/research/paper-a-architecture-smoke-v1")
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--timeout", type=float, default=90.0)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    tamarin = args.tamarin.resolve()
    version = timed_run([str(tamarin), "--version"], 30)
    if version["outcome"] != "pass":
        raise RuntimeError("real Tamarin unavailable")
    version_match = re.search(r"tamarin-prover\s+([^,\r\n]+)|Tamarin version\s+([^\r\n]+)", version["stdout"] + version["stderr"])
    version_text = next((group for group in version_match.groups() if group), "unknown") if version_match else "unknown"

    def execute(sample: tuple[str, str, str]) -> dict[str, Any]:
        case_id, category, relative = sample
        path = ROOT / relative
        source = path.read_text(encoding="utf-8")
        structural = observe_native_fragment(source)
        parse = timed_run([str(tamarin), str(path), "--parse-only"], args.timeout)
        parse_public = public_stage(output, case_id, "parse", parse)
        if parse["outcome"] == "pass":
            wf = timed_run([str(tamarin), str(path), "--quit-on-warning", "--precompute-only", "--bound=4"], args.timeout)
            wf_public = public_stage(output, case_id, "wellformed", wf)
        else:
            wf_public = {"outcome": "not_run_parse_failed", "return_code": None, "timed_out": False, "command": []}
        attestation = build_tamarin_frontend_attestation(
            source=source, tamarin_version=version_text,
            executable_sha256=args.tamarin_executable_sha256,
            parse_stage=parse_public, wellformed_stage=wf_public,
            environment={"adapter": str(tamarin), "scope": "architecture_smoke_v1"},
        )
        canonical = build_canonical_observation(source=source, tamarin_attestation=attestation)
        tamarin_accepted = wf_public["outcome"] == "pass"
        row = {
            "case_id": case_id, "category": category, "path": relative,
            "source_sha256": hashlib.sha256(source.encode()).hexdigest(),
            "structural_supported": bool(structural["supported"]),
            "structural_status": structural["status"],
            "structural_unknown_codes": sorted({str(item.get("code")) for item in structural["diagnostics"]}),
            "tamarin_parse_accepted": parse_public["outcome"] == "pass",
            "tamarin_wellformed_accepted": tamarin_accepted,
            "pre_attestation_overaccept": bool(structural["supported"] and not tamarin_accepted),
            "coverage_loss": bool(not structural["supported"] and tamarin_accepted),
            "canonical_supported_f": canonical["supported_f"],
            "canonical_false_supported": bool(canonical["supported_f"] and not tamarin_accepted),
            "witness_integrity": canonical["witness_integrity"],
            "canonical_observation_sha256": canonical["canonical_observation_sha256"],
            "attestation_sha256": attestation["attestation_sha256"],
            "stages": {"parse": parse_public, "wellformed": wf_public},
        }
        row["row_sha256"] = canonical_hash(row)
        return row

    rows: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        futures = {pool.submit(execute, sample): sample for sample in SAMPLES}
        for future in as_completed(futures):
            rows.append(future.result())
    rows.sort(key=lambda row: row["case_id"])
    report = {
        "schema_version": SCHEMA_VERSION,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "scope": "retrospective_development_smoke_not_confirmatory_not_prevalence",
        "implementation": {
            "git_head": subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True,
                capture_output=True, check=True,
            ).stdout.strip(),
            "dirty_source": bool(subprocess.run(
                ["git", "status", "--porcelain"], cwd=ROOT, text=True,
                capture_output=True, check=True,
            ).stdout.strip()),
            "source_sha256": {
                relative: file_hash(ROOT / relative)
                for relative in (
                    "src/sylph_tr/adequacy/core/status.py",
                    "src/sylph_tr/adequacy/core/canonical_ir.py",
                    "src/sylph_tr/adequacy/core/pipeline.py",
                    "src/sylph_tr/adequacy/annotation.py",
                    "src/sylph_tr/adequacy/claim_scope.py",
                    "tools/research/run_paper_a_architecture_smoke_v1.py",
                )
            },
        },
        "sample_selection": "fixed mixed sample: six generated candidates, two negative controls, two known coverage controls",
        "no_row_filtering": True,
        "tamarin": {
            "version": version_text, "adapter": str(tamarin),
            "linux_executable_sha256": args.tamarin_executable_sha256,
            "known_tcb_warning": "Maude 3.2 is reported unsupported by Tamarin 1.12.0",
        },
        "frontend_differential": {
            "n": len(rows),
            "structural_supported": sum(row["structural_supported"] for row in rows),
            "tamarin_wellformed_accepted": sum(row["tamarin_wellformed_accepted"] for row in rows),
            "pre_attestation_overaccept": sum(row["pre_attestation_overaccept"] for row in rows),
            "coverage_loss": sum(row["coverage_loss"] for row in rows),
            "canonical_supported_f": sum(row["canonical_supported_f"] for row in rows),
            "canonical_false_supported": sum(row["canonical_false_supported"] for row in rows),
            "rows": rows,
        },
        "controlled_drift": mutation_replay(output),
        "annotation_information_flow": annotation_mechanism_replay(),
        "claim_scopes": claim_scope_manifest(),
        "conclusions_allowed": [
            "The canonical production support predicate rejected every real-Tamarin rejection in this fixed sample.",
            "The two retained joint mutants survived their named internal Tamarin gate and were rejected by the frozen adequacy evaluator.",
            "Candidate-blind provenance is mechanically auditable, but no human error-independence or natural-prevalence claim follows.",
        ],
        "conclusions_forbidden": [
            "the Python parser preserves unrestricted Tamarin semantics",
            "the contract completely represents natural-language requirements",
            "the system establishes implementation or computational security",
            "the small sample estimates natural drift prevalence",
        ],
    }
    report["report_sha256"] = canonical_hash(report)
    write_json(output / "architecture-smoke-report.json", report)
    markdown = f"""# Paper A architecture smoke v1

Status: retrospective development evidence only.

## Real-Tamarin differential

- Fixed candidates: {len(rows)}
- Structural observer supported: {report['frontend_differential']['structural_supported']}
- Tamarin wellformedness accepted: {report['frontend_differential']['tamarin_wellformed_accepted']}
- Pre-attestation structural over-acceptance: {report['frontend_differential']['pre_attestation_overaccept']}
- Tamarin-accepted coverage loss: {report['frontend_differential']['coverage_loss']}
- Canonical `Supported_F`: {report['frontend_differential']['canonical_supported_f']}
- Dangerous canonical false-supported: {report['frontend_differential']['canonical_false_supported']}

The structural parser is not claimed sound. Production `Supported_F` additionally requires source-witness integrity and a source-bound passing real-Tamarin attestation.

## Controlled drift replay

- Families: {report['controlled_drift']['denominator']}
- Joint mutants passing their named internal Tamarin gate: {report['controlled_drift']['joint_internal_survival']}/{report['controlled_drift']['denominator']}
- Joint mutants rejected by adequacy evaluator: {report['controlled_drift']['joint_firewall_rejection']}/{report['controlled_drift']['denominator']}

These are frozen synthetic development mutations, not a natural prevalence estimate.

## Annotation boundary

Information-flow and hash-binding mechanisms were exercised. No synthetic response is reported as human agreement. Candidate blindness does not establish error independence.

Report SHA-256: `{report['report_sha256']}`
"""
    (output / "REPORT.md").write_text(markdown, encoding="utf-8", newline="\n")
    hashes = {
        path.relative_to(output).as_posix(): file_hash(path)
        for path in sorted(output.rglob("*"))
        if path.is_file() and path.name != "HASHES.json"
    }
    write_json(output / "HASHES.json", hashes)
    print(json.dumps({
        "n": len(rows),
        "canonical_false_supported": report["frontend_differential"]["canonical_false_supported"],
        "pre_attestation_overaccept": report["frontend_differential"]["pre_attestation_overaccept"],
        "controlled_joint_rejection": f"{report['controlled_drift']['joint_firewall_rejection']}/{report['controlled_drift']['denominator']}",
        "report_sha256": report["report_sha256"],
    }, ensure_ascii=False))
    return 0 if report["frontend_differential"]["canonical_false_supported"] == 0 else 2


if __name__ == "__main__":
    raise SystemExit(main())
