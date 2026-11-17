"""Current Tamarin template fixture proof binding shared by build and retrieval."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from sylph_tr.verification.checker import CheckStatus, classify_result
from sylph_tr.verification.proofs import classify_proof_output


def is_sha256(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None



def _direct_local_receipt_valid(
    job: dict[str, Any], fixture: dict[str, Any], expected: str,
    tamarin_sha: str, maude_sha: str,
) -> bool:
    """Reparse retained Tamarin output before trusting a local fixture receipt."""
    if job.get("schema_version") != "sylph-tr.template-local-proof-job/1.0":
        return False
    fixture_sha = hashlib.sha256(fixture["model"].encode("utf-8")).hexdigest()
    if job.get("source_sha256") != fixture_sha:
        return False
    fingerprint = job["summary"]["metadata"]["toolchain"].get("fingerprint")
    if (not isinstance(fingerprint, dict) or fingerprint.get("verified_identity") is not True
            or fingerprint.get("runtime", {}).get("tamarin_binary_sha256") != tamarin_sha
            or fingerprint.get("runtime", {}).get("maude_binary_sha256") != maude_sha):
        return False
    stages = job["results"][0]["stages"]
    if (len(stages) != 2 or stages[0].get("name") != "syntax_wellformed"
            or stages[1].get("name") != "targeted_template_proof"):
        return False
    static, proof = stages
    if (static.get("return_code") != 0 or static.get("output_truncated") is not False
            or static.get("details", {}).get("source_sha256") != fixture_sha
            or proof.get("return_code") != 0 or proof.get("output_truncated") is not False
            or proof.get("details", {}).get("source_sha256") != fixture_sha):
        return False
    static_result = classify_result(0, str(static.get("stdout", "")), str(static.get("stderr", "")))
    if (static_result[0] != CheckStatus.PASSED or static_result[1:3] != (True, True)):
        return False
    declaration = re.compile(
        rf"(?im)^[ \t]*lemma[ \t]+{re.escape(fixture['lemma_name'])}"
        rf"(?:[ \t]*\[[^]\r\n]*\])?[ \t]*:[ \t\r\n]*(exists-trace\b)?"
    )
    matches = list(declaration.finditer(fixture["model"]))
    if len(matches) != 1:
        return False
    quantifier = "exists-trace" if matches[0].group(1) else "all-traces"
    command = proof.get("command")
    if (not isinstance(command, list) or len(command) < 3
            or Path(str(command[1])).name != Path(fixture["path"]).name
            or f"--prove={fixture['lemma_name']}" not in command):
        return False
    obligations = proof.get("details", {}).get("obligations")
    if (not isinstance(obligations, list) or len(obligations) != 1
            or obligations[0].get("lemma") != fixture["lemma_name"]
            or obligations[0].get("trace_quantifier") != quantifier
            or obligations[0].get("observed") != expected
            or obligations[0].get("return_code") != 0):
        return False
    status, _steps, _diagnostic = classify_proof_output(
        fixture["lemma_name"], quantifier, 0,
        str(proof.get("stdout", "")), str(proof.get("stderr", "")),
    )
    return status.value == expected


def bound_pair_evidence(template: dict[str, Any], evidence: dict[str, Any] | None, library: Path) -> bool:
    """Accept a pair only when retained proof and current fixture bytes agree."""
    if (not evidence or evidence.get("pair_passed") is not True
            or evidence.get("template_id") != template.get("template_id")):
        return False
    tamarin_sha = evidence.get("tamarin_binary_sha256")
    maude_sha = evidence.get("maude_binary_sha256")
    if not is_sha256(tamarin_sha) or not is_sha256(maude_sha):
        return False
    recorded = evidence.get("fixtures")
    if not isinstance(recorded, dict):
        return False
    for polarity in ("positive", "negative"):
        fixture = dict(template["fixtures"][polarity])
        if "model" not in fixture:
            source = (library / str(fixture.get("path", ""))).resolve()
            if not source.is_relative_to(library.resolve()) or not source.is_file():
                return False
            try:
                fixture["model"] = source.read_bytes().decode("utf-8")
            except UnicodeDecodeError:
                return False
        row = recorded.get(polarity)
        if not isinstance(row, dict):
            return False
        expected = fixture["expected"]
        if any(row.get(key) != value for key, value in (
            ("path", fixture["path"]), ("lemma_name", fixture["lemma_name"]),
            ("expected", expected), ("observed", expected),
        )):
            return False
        if not all(row.get(key) is True for key in ("syntax_ok", "wellformed_ok", "matched")):
            return False
        fixture_sha = hashlib.sha256(fixture["model"].encode("utf-8")).hexdigest()
        if row.get("fixture_sha256") != fixture_sha or not is_sha256(row.get("raw_job_sha256")):
            return False
        raw_relative = row.get("raw_job_path")
        expected_pattern = (
            r"validation_raw/run-[0-9a-f]{32}/"
            + re.escape(template["template_id"])
            + rf"/{polarity}\.json"
        )
        if not isinstance(raw_relative, str) or re.fullmatch(expected_pattern, raw_relative) is None:
            return False
        raw_path = (library / raw_relative).resolve()
        if not raw_path.is_relative_to(library.resolve()) or not raw_path.is_file():
            return False
        raw_bytes = raw_path.read_bytes()
        if hashlib.sha256(raw_bytes).hexdigest() != row["raw_job_sha256"]:
            return False
        try:
            job = json.loads(raw_bytes)
            toolchain = job["summary"]["metadata"]["toolchain"]
            stages = job["results"][0]["stages"]
            details = stages[0]["details"]
            if job.get("state") != "succeeded" or toolchain.get("tamarin_binary_sha256") != tamarin_sha or toolchain.get("maude_binary_sha256") != maude_sha:
                return False
            if details.get("syntax_ok") is not True or details.get("wellformed_ok") is not True:
                return False
            if not any(
                obligation.get("lemma") == fixture["lemma_name"] and obligation.get("observed") == expected
                for stage in stages for obligation in stage.get("details", {}).get("obligations", [])
            ):
                return False
            if (job.get("evidence_origin") != "direct_local_proof"
                    or not _direct_local_receipt_valid(job, fixture, expected, tamarin_sha, maude_sha)):
                return False
        except (AttributeError, KeyError, IndexError, TypeError, ValueError):
            return False
    return True
