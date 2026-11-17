#!/usr/bin/env python3
"""Validate security-property fixture pairs through the API or pinned local Tamarin."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
DEFAULT_LIBRARY = ROOT / "knowledge_base" / "security_property_templates"

from sylph_tr.verification.checker import CheckConfig, check_file  # noqa: E402
from sylph_tr.verification.environment import collect_proof_toolchain_fingerprint  # noqa: E402
from sylph_tr.verification.proofs import ProofConfig, run_proof  # noqa: E402


def _http_json(
    base_url: str,
    path: str,
    *,
    payload: dict[str, Any] | None = None,
    timeout: int = 300,
) -> dict[str, Any]:
    headers = {"Accept": "application/json"}
    data = None
    method = "GET"
    if payload is not None:
        method = "POST"
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers.update(
            {
                "Content-Type": "application/json",
                "X-Sylph-TR-Client": "benchmark-console",
            }
        )
    request = urllib.request.Request(
        base_url.rstrip("/") + path,
        data=data,
        headers=headers,
        method=method,
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        if path == "/api/health" and payload is None and exc.code == 503:
            try:
                health = json.loads(detail)
            except json.JSONDecodeError:
                pass
            else:
                if isinstance(health, dict) and isinstance(health.get("checks"), dict):
                    return health
        raise RuntimeError(f"HTTP {exc.code} for {path}: {detail[:2000]}") from exc


def _run_check(base_url: str, name: str, model: str, timeout_seconds: int) -> dict[str, Any]:
    job = _http_json(
        base_url,
        "/api/checks",
        payload={
            "candidate": {
                "name": name,
                "content_base64": base64.b64encode(model.encode("utf-8")).decode("ascii"),
            },
            "timeout_seconds": timeout_seconds,
        },
    )
    deadline = time.monotonic() + timeout_seconds * 4 + 120
    while job["state"] not in {"succeeded", "failed"}:
        if time.monotonic() > deadline:
            raise TimeoutError(f"generic check {job['job_id']} did not finish")
        time.sleep(0.5)
        job = _http_json(base_url, f"/api/runs/{job['job_id']}", timeout=30)
    return job



def _fixture_trace_quantifier(source: str, lemma: str) -> str:
    without_blocks = re.sub(r"/\*.*?\*/", "", source, flags=re.DOTALL)
    without_comments = re.sub(r"(?m)//.*$", "", without_blocks)
    declaration = re.compile(
        rf"(?im)^[ \t]*lemma[ \t]+{re.escape(lemma)}"
        rf"(?:[ \t]*\[[^]\r\n]*\])?[ \t]*:[ \t\r\n]*(exists-trace\b)?"
    )
    matches = list(declaration.finditer(without_comments))
    if len(matches) != 1:
        raise ValueError(f"fixture must declare exactly one target lemma: {lemma}")
    return "exists-trace" if matches[0].group(1) else "all-traces"


def _run_local_check(tamarin: str, path: Path, lemma: str, timeout_seconds: int) -> dict[str, Any]:
    """Run a single template lemma without generic pipeline's unrelated-lemma gate."""
    source = path.read_text(encoding="utf-8")
    source_sha = hashlib.sha256(path.read_bytes()).hexdigest()
    quantifier = _fixture_trace_quantifier(source, lemma)
    before = collect_proof_toolchain_fingerprint(tamarin)
    if not before.get("verified_identity"):
        raise RuntimeError(f"local proof toolchain identity unavailable: {before.get('diagnostics')}")
    check = check_file(path, CheckConfig(tamarin=tamarin, timeout_seconds=timeout_seconds))
    proof = run_proof(path, lemma, quantifier,
                      ProofConfig(tamarin=tamarin, timeout_seconds=timeout_seconds))
    after = collect_proof_toolchain_fingerprint(tamarin)
    if not after.get("verified_identity") or before != after:
        raise RuntimeError("local Tamarin/Maude toolchain changed during template proof")
    if hashlib.sha256(path.read_bytes()).hexdigest() != source_sha:
        raise RuntimeError(f"fixture changed during local template proof: {path}")
    runtime = before["runtime"]
    toolchain = {
        **runtime,
        "tamarin_version_full": runtime["tamarin_version"],
        "fingerprint": before,
    }
    syntax_ok = check.status == "passed" and check.syntax_ok is True
    wellformed_ok = syntax_ok and check.wellformed_ok is True
    conclusive = (
        wellformed_ok and check.return_code == 0 and not check.output_truncated
        and proof.status in {"verified", "falsified"}
        and proof.return_code == 0 and not proof.output_truncated
    )
    return {
        "schema_version": "sylph-tr.template-local-proof-job/1.0",
        "job_id": f"local-{uuid.uuid4().hex}",
        "state": "succeeded" if conclusive else "failed",
        "evidence_origin": "direct_local_proof",
        "source_sha256": source_sha,
        "summary": {"metadata": {"toolchain": toolchain}},
        "results": [{"stages": [
            {
                "name": "syntax_wellformed",
                "command": list(check.command),
                "return_code": check.return_code,
                "stdout": check.stdout,
                "stderr": check.stderr,
                "output_truncated": check.output_truncated,
                "details": {"syntax_ok": syntax_ok, "wellformed_ok": wellformed_ok,
                            "source_sha256": check.source_sha256},
            },
            {
                "name": "targeted_template_proof",
                "command": list(proof.command),
                "return_code": proof.return_code,
                "stdout": proof.stdout,
                "stderr": proof.stderr,
                "output_truncated": proof.output_truncated,
                "details": {"source_sha256": source_sha, "obligations": [{
                    "lemma": lemma, "trace_quantifier": quantifier,
                    "observed": proof.status, "steps": proof.steps,
                    "return_code": proof.return_code, "diagnostic": proof.diagnostic,
                }]},
            },
        ]}],
    }


def _observed(job: dict[str, Any], lemma_name: str) -> tuple[str, dict[str, Any] | None]:
    for stage in job.get("results", [{}])[0].get("stages", []):
        for obligation in stage.get("details", {}).get("obligations", []):
            if obligation.get("lemma") == lemma_name:
                return str(obligation.get("observed", "unknown")), obligation
    return "not_found", None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:8788")
    parser.add_argument("--tamarin", type=Path, help="Run each fixture through the pinned local Tamarin toolchain")
    parser.add_argument("--library", type=Path, required=True)
    parser.add_argument("--allow-in-place", action="store_true", help="Explicitly permit replacing the repository's historical template library")
    parser.add_argument("--timeout-seconds", type=int, default=120)
    args = parser.parse_args()
    library = args.library.resolve()
    if library == DEFAULT_LIBRARY.resolve() and not args.allow_in_place:
        parser.error("the repository template library requires --allow-in-place; use an isolated copy for proof reruns")
    if args.tamarin is None:
        health = _http_json(args.base_url, "/api/health", timeout=20)
        tamarin = health["checks"]["tamarin"]
        if not tamarin.get("ok"):
            raise RuntimeError(f"Tamarin is unavailable: {tamarin}")
    else:
        tamarin = {"version": None}
        if not args.tamarin.is_file():
            parser.error("--tamarin must point to an existing local launcher")

    templates = [
        json.loads(line)
        for line in (library / "templates.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    run_id = f"run-{uuid.uuid4().hex}"
    raw_root = library / "validation_raw" / run_id
    raw_root.mkdir(parents=True, exist_ok=False)
    records: list[dict[str, Any]] = []
    for index, template in enumerate(templates, start=1):
        print(f"[{index}/{len(templates)}] {template['template_id']}", flush=True)
        fixture_results: dict[str, Any] = {}
        toolchain: dict[str, Any] | None = None
        for polarity in ("positive", "negative"):
            fixture = template["fixtures"][polarity]
            path = library / fixture["path"]
            model = path.read_text(encoding="utf-8")
            fixture_sha = hashlib.sha256(path.read_bytes()).hexdigest()
            job = (
                _run_local_check(str(args.tamarin.resolve()), path,
                                 fixture["lemma_name"], args.timeout_seconds)
                if args.tamarin is not None
                else _run_check(args.base_url, path.name, model, args.timeout_seconds)
            )
            if hashlib.sha256(path.read_bytes()).hexdigest() != fixture_sha:
                raise RuntimeError(f"fixture changed during Tamarin check: {fixture['path']}")
            raw_dir = raw_root / template["template_id"]
            raw_dir.mkdir(parents=True, exist_ok=True)
            raw_path = raw_dir / f"{polarity}.json"
            with raw_path.open("x", encoding="utf-8", newline="\n") as handle:
                handle.write(json.dumps(job, ensure_ascii=False, indent=2))
            observed, obligation = _observed(job, fixture["lemma_name"])
            stage0 = job.get("results", [{}])[0].get("stages", [{}])[0]
            syntax_ok = bool(stage0.get("details", {}).get("syntax_ok"))
            wellformed_ok = bool(stage0.get("details", {}).get("wellformed_ok"))
            matched = job.get("state") == "succeeded" and observed == fixture["expected"] and syntax_ok and wellformed_ok
            metadata = job.get("summary", {}).get("metadata", {})
            current_toolchain = metadata.get("toolchain")
            if not isinstance(current_toolchain, dict) or not all(
                isinstance(current_toolchain.get(key), str) and len(current_toolchain[key]) == 64
                for key in ("tamarin_binary_sha256", "maude_binary_sha256")
            ):
                raise RuntimeError(f"missing proof toolchain identity: {fixture['path']}")
            if toolchain is not None and any(
                current_toolchain.get(key) != toolchain.get(key)
                for key in ("tamarin_binary_sha256", "maude_binary_sha256")
            ):
                raise RuntimeError(f"proof toolchain changed within pair: {template['template_id']}")
            toolchain = current_toolchain
            fixture_results[polarity] = {
                "path": fixture["path"],
                "lemma_name": fixture["lemma_name"],
                "expected": fixture["expected"],
                "observed": observed,
                "syntax_ok": syntax_ok,
                "wellformed_ok": wellformed_ok,
                "matched": matched,
                "fixture_sha256": fixture_sha,
                "raw_job_sha256": hashlib.sha256(raw_path.read_bytes()).hexdigest(),
                "raw_job_path": raw_path.relative_to(library).as_posix(),
                "job_id": job.get("job_id"),
                "obligation": obligation,
            }
            print(
                f"  {polarity}: expected={fixture['expected']} observed={observed} "
                f"syntax={syntax_ok} wellformed={wellformed_ok}",
                flush=True,
            )
        record = {
            "schema_version": "1.0",
            "template_id": template["template_id"],
            "validated_at": datetime.now(timezone.utc).isoformat(),
            "pair_passed": all(item["matched"] for item in fixture_results.values()),
            "fixtures": fixture_results,
            "tamarin_version": toolchain["tamarin_version_full"].splitlines()[0] if toolchain else tamarin.get("version"),
            "tamarin_binary_sha256": toolchain.get("tamarin_binary_sha256") if toolchain else None,
            "maude_binary_sha256": toolchain.get("maude_binary_sha256") if toolchain else None,
            "maude_version": toolchain.get("maude_version") if toolchain else None,
        }
        records.append(record)

    staged = library / f".validation_results.{run_id}.tmp"
    staged.write_text(
        "".join(json.dumps(item, ensure_ascii=False) + "\n" for item in records),
        encoding="utf-8", newline="\n",
    )
    current = library / "validation_results.jsonl"
    if current.is_file():
        previous = current.read_bytes()
        history = library / "validation_history"
        history.mkdir(exist_ok=True)
        historical = history / f"validation_results-{hashlib.sha256(previous).hexdigest()}.jsonl"
        if historical.is_file():
            if historical.read_bytes() != previous:
                raise RuntimeError(f"historical validation evidence changed: {historical}")
        else:
            with historical.open("xb") as handle:
                handle.write(previous)
    staged.replace(current)

    subprocess.run(
        [
            sys.executable,
            str(ROOT / "tools" / "rag" / "build_security_property_templates.py"),
            "--output",
            str(library),
            "--allow-in-place",
        ],
        cwd=ROOT,
        check=True,
    )
    built = [
        json.loads(line)
        for line in (library / "templates.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    accepted_ids = {
        item["template_id"] for item in built
        if item.get("validation", {}).get("status") == "verified_pair"
    }
    bound = sum(record["pair_passed"] and record["template_id"] in accepted_ids for record in records)
    print(f"bound_verified_pairs={bound}/{len(records)}")
    return 0 if bound == len(records) else 2


if __name__ == "__main__":
    raise SystemExit(main())
