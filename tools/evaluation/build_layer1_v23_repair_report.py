"""Summarize frozen replay and bounded live Layer 1 extraction attempts."""
from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.acceptance.host_contracts import HostContractStore
from sylph_tr.hashing import canonical_sha256


BASE = ROOT / "artifacts/layer1-source-repair-20260925"
LATEST = {"totp": "live-totp-v4", "dpop": "live-dpop-v5"}


def read(path):
    return json.loads(path.read_text(encoding="utf8"))


def live_case(name):
    directory = BASE / name
    original_report = read(directory / "report.json")
    trust_root = directory / "runtime/host-trust-v1"
    store = HostContractStore(trust_root, {"schema_version": "sylph-tr.host-task-registry/1.0", "tasks": {}})
    identities = list((trust_root / "clarifications").iterdir())
    if len(identities) != 1:
        raise ValueError("expected one host-authenticated clarification record")
    identity = identities[0].name
    attempts = [store.load_extraction_attempt(identity, index) for index in (0, 1, 2)]
    attempts = [row for row in attempts if row is not None]
    if not attempts or attempts[0]["role"] != "first_pass":
        raise ValueError("missing immutable first pass")
    return {"artifact": directory.relative_to(ROOT).as_posix(),
            "status": original_report["status"],
            "first_pass_json_passed": attempts[0]["inspection"]["json_passed"],
            "first_pass_schema_passed": attempts[0]["inspection"]["schema_passed"],
            "first_pass_structure_passed": bool(attempts[0]["draft_created"]),
            "first_pass_structural_conflicts": len(attempts[0]["inspection"]["structural_conflicts"]),
            "repair_after_structure_passed": any(row["draft_created"] for row in attempts[1:]),
            "last_structural_conflicts": len(attempts[-1]["inspection"]["structural_conflicts"]),
            "first_pass_coverage_conflicts": sum(row["code"].startswith("coverage.")
                for row in attempts[0]["inspection"]["structural_conflicts"]),
            "model_marked_unmapped_statements_first": attempts[0]["inspection"]["unmapped_statements"],
            "model_marked_unmapped_statements_last": attempts[-1]["inspection"]["unmapped_statements"],
            "unresolved_statements_last": attempts[-1]["inspection"]["unresolved_statements"],
            "unclassified_source_segments_last": len(attempts[-1]["inspection"].get(
                "unclassified_source_segment_ids", [])),
            "out_of_scope_patches": sum("layer1.repair.scope" in (row.get("error") or "")
                                       for row in attempts[1:]),
            "rejected_patches": sum(bool(row.get("error")) for row in attempts[1:]),
            "model_calls": original_report["model_calls"],
            "elapsed_seconds": original_report["elapsed_seconds"],
            "attempt_sha256": [row["attempt_sha256"] for row in attempts],
            "original_response_sha256": attempts[0]["original_response_sha256"],
            "draft_sha256": read(directory / "observed-draft.json")["draft_sha256"]
            if (directory / "observed-draft.json").exists() else None,
            "source_locations_traceable": any(row["draft_created"] for row in attempts),
            "semantic_fidelity_passed": False, "security_verified": False,
            "correct_layer1_label_issued": False}


def main():
    cases = {}
    for case, live_name in LATEST.items():
        offline = read(BASE / f"offline-{case}-v2/report.json")
        if offline["report_sha256"] != canonical_sha256({k: v for k, v in offline.items()
                                                         if k != "report_sha256"}):
            raise ValueError("offline replay report hash changed")
        cases[case] = {"frozen_first_pass_replay": {
            "artifact": f"artifacts/layer1-source-repair-20260925/offline-{case}-v2",
            "original_response_sha256": offline["original_response_sha256"],
            "json_passed": offline["json_passed"],
            "structure_passed": offline["first_pass_structure_passed"],
            "model_marked_unmapped_statements": offline["unmapped_source_statements"],
            "model_calls": 0, "elapsed_seconds": offline["elapsed_seconds"],
            "analyst_patch_is_model_success": False},
            "latest_live_run": live_case(live_name)}
    historical = {}
    for directory in sorted(BASE.glob("live-*/")):
        report = read(directory / "report.json")
        historical[directory.name] = {"status": report["status"],
                                      "model_calls": report["model_calls"],
                                      "elapsed_seconds": report["elapsed_seconds"]}
    body = {"schema_version": "sylph-tr.layer1-v23-repair-acceptance/1.0",
            "cases": cases, "historical_live_runs": historical,
            "total_provider_calls_in_historical_live_runs": sum(row["model_calls"]
                for row in historical.values()),
            "interpretation": "format, structure, source position, semantic fidelity and security are separate gates",
            "independent_source_semantic_review_passed": False,
            "correct_layer1_label_issued": False,
            "generated_at": datetime.now(timezone.utc).isoformat()}
    result = {**body, "report_sha256": canonical_sha256(body)}
    path = BASE / "acceptance-summary.json"
    path.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf8")
    print(json.dumps({"path": str(path), "historical_model_calls":
                      result["total_provider_calls_in_historical_live_runs"],
                      "totp_structure_after_repair": cases["totp"]["latest_live_run"]["repair_after_structure_passed"],
                      "dpop_structure_after_repair": cases["dpop"]["latest_live_run"]["repair_after_structure_passed"]},
                     ensure_ascii=False))


if __name__ == "__main__":
    main()
