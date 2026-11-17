#!/usr/bin/env python3
"""Freeze and independently certify the six verified native Tamarin pilots."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shutil
import sys
from typing import Any


REPO_ROOT = Path(__file__).resolve().parents[2]
SRC = REPO_ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sylph_tr.adequacy.native_observation import (  # noqa: E402
    assess_native_tamarin_adequacy,
    observe_native_tamarin,
)


def _sha_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _sha_file(path: Path) -> str:
    return _sha_bytes(path.read_bytes())


def _canonical_hash(value: Any) -> str:
    return _sha_bytes(
        json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )


def _write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--input-root",
        type=Path,
        default=REPO_ROOT / "artifacts/research/gpt56-sol-native-tamarin-v1",
    )
    parser.add_argument(
        "--private-oracle",
        type=Path,
        default=REPO_ROOT / "artifacts/research/preconfirmatory-main-v2-private.json",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=REPO_ROOT / "artifacts/research/paper-a-native-adequacy-pilot-v1",
    )
    args = parser.parse_args()
    input_root = args.input_root.resolve()
    output = args.output.resolve()
    generation_path = input_root / "generation-manifest.json"
    summary_path = input_root / "tamarin-validation-round2/TAMARIN-SUMMARY.json"
    generation = json.loads(generation_path.read_text(encoding="utf-8"))
    tamarin_summary = json.loads(summary_path.read_text(encoding="utf-8"))
    private = json.loads(args.private_oracle.read_text(encoding="utf-8"))
    candidates = {str(row["case_id"]): row for row in generation["candidates"]}
    if set(candidates) != set(private["contracts"]):
        raise SystemExit("candidate and private-contract case sets differ")

    frozen_dir = output / "frozen"
    certificates_dir = output / "certificates"
    observations_dir = output / "observations"
    frozen_dir.mkdir(parents=True, exist_ok=True)
    records: list[dict[str, Any]] = []
    for case_id in candidates:
        row = candidates[case_id]
        source_path = input_root / "candidates" / f"{case_id}.spthy"
        source_bytes = source_path.read_bytes()
        source_sha256 = _sha_bytes(source_bytes)
        if source_sha256 != row["source_sha256"]:
            raise SystemExit(f"source hash mismatch: {case_id}")
        job_path = input_root / "tamarin-validation-round2/jobs" / f"{case_id}.json"
        job = json.loads(job_path.read_text(encoding="utf-8"))
        contract = private["contracts"][case_id]
        snapshot_path = frozen_dir / f"{case_id}.spthy"
        if snapshot_path.exists() and snapshot_path.read_bytes() != source_bytes:
            raise SystemExit(f"refusing to overwrite changed frozen snapshot: {case_id}")
        if not snapshot_path.exists():
            shutil.copyfile(source_path, snapshot_path)
        observation = observe_native_tamarin(source_bytes.decode("utf-8"))
        certificate = assess_native_tamarin_adequacy(
            case_id=case_id,
            source=source_bytes.decode("utf-8"),
            requirement_contract=contract,
            proof_job=job,
            expected_source_sha256=source_sha256,
        )
        _write_json(observations_dir / f"{case_id}.json", observation)
        _write_json(certificates_dir / f"{case_id}.json", certificate)
        lemma_set = [
            dict(item)
            for item in job.get("summary", {}).get("metadata", {}).get("declared_lemmas", [])
        ]
        transcript_hashes = []
        for result in job.get("results", []):
            for stage in result.get("stages", []):
                transcript_hashes.append(
                    {
                        "stage": stage.get("name"),
                        "stdout_sha256": _sha_bytes(str(stage.get("stdout", "")).encode("utf-8")),
                        "stderr_sha256": _sha_bytes(str(stage.get("stderr", "")).encode("utf-8")),
                        "return_code": stage.get("return_code"),
                        "output_truncated": stage.get("details", {}).get("output_truncated"),
                    }
                )
        records.append(
            {
                "case_id": case_id,
                "family": row["family"],
                "requirement_sha256": contract["requirement_sha256"],
                "public_requirement_packet_sha256": row["public_requirement_sha256"],
                "contract_sha256": _canonical_hash(contract),
                "candidate_source_sha256": source_sha256,
                "frozen_snapshot_path": snapshot_path.relative_to(REPO_ROOT).as_posix(),
                "frozen_snapshot_sha256": _sha_file(snapshot_path),
                "lemma_set": lemma_set,
                "proof_job_path": job_path.relative_to(REPO_ROOT).as_posix(),
                "proof_job_sha256": _sha_file(job_path),
                "transcript_hashes": transcript_hashes,
                "observation_sha256": observation["observation_sha256"],
                "certificate_sha256": certificate["certificate_sha256"],
                "adequacy_verdict": certificate["verdict"],
            }
        )

    manifest = {
        "schema_version": "sylph-tr.frozen-native-benchmark/1.0",
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "status": "development_pilot_not_confirmatory_evidence",
        "immutability_policy": "Frozen snapshots are never edited; every mutation is a derived file with parent and child hashes. Hash verification is authoritative and portable; filesystem read-only bits are not trusted.",
        "generation_manifest_path": generation_path.relative_to(REPO_ROOT).as_posix(),
        "generation_manifest_sha256": _sha_file(generation_path),
        "private_oracle_path": args.private_oracle.resolve().relative_to(REPO_ROOT).as_posix(),
        "private_oracle_sha256": _sha_file(args.private_oracle.resolve()),
        "native_observer_path": "src/sylph_tr/adequacy/native_observation.py",
        "native_observer_sha256": _sha_file(REPO_ROOT / "src/sylph_tr/adequacy/native_observation.py"),
        "tamarin": tamarin_summary["backend"],
        "records": records,
    }
    manifest["manifest_sha256"] = _canonical_hash(manifest)
    _write_json(output / "FROZEN-MANIFEST.json", manifest)

    verdict_counts = {
        verdict: sum(row["adequacy_verdict"] == verdict for row in records)
        for verdict in ("pass", "fail", "unknown", "provenance_error")
    }
    report = {
        "schema_version": "sylph-tr.native-adequacy-pilot-report/1.0",
        "status": "development_pilot_not_confirmatory_evidence",
        "frozen_count": len(records),
        "tamarin_pipeline_passed": tamarin_summary["pipeline_passed"],
        "adequacy_verdict_counts": verdict_counts,
        "natural_verified_but_inadequate": [
            row["case_id"] for row in records if row["adequacy_verdict"] == "fail"
        ],
        "records": records,
        "limitations": [
            "The private contracts have structural-only independence and no dual-annotator oracle evidence.",
            "This is a six-case development pilot and cannot estimate natural prevalence.",
            "Observer soundness is conditional on the declared native fragment and exact source/proof hashes.",
            "Tamarin verifier soundness and SHA-256 collision resistance remain in the trusted computing base.",
        ],
    }
    report["report_sha256"] = _canonical_hash(report)
    _write_json(output / "ADEQUACY-SUMMARY.json", report)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
