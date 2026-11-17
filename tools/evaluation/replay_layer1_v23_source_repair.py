"""Replay immutable first-pass Layer 1 failures without a provider call.

This is a host-check replay, never a semantic review or automatic model repair.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import time


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_source_repair import build_repair_context, inspect_candidate


CASES = {
    "totp": "rfc-v23-current-six-module-totp-1",
    "dpop": "rfc-v23-current-six-module-dpop-1",
}
FIXTURES = ROOT / "tests/fixtures/layer1_repair_v23"
ORIGINALS = ROOT / "artifacts/layer1-handoff-20260924"


def read(path):
    return json.loads(path.read_text(encoding="utf8"))


def save(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf8")


def replay(case, output_dir):
    started = time.perf_counter()
    source_dir = ORIGINALS / CASES[case]
    request = read(source_dir / "request.json")
    wire_dir = source_dir / "runtime/model-calls"
    response_paths = list(wire_dir.rglob("response.json"))
    wire_request_paths = list(wire_dir.rglob("request.json"))
    if len(response_paths) != 1 or len(wire_request_paths) != 1:
        raise ValueError("offline replay requires exactly one frozen first-pass provider exchange")
    raw = read(response_paths[0])
    wire_request = read(wire_request_paths[0])
    if wire_request.get("response_format") != {"type": "json_object"}:
        raise ValueError("frozen first-pass wire format differs from json_object")
    if (canonical_sha256(raw) != canonical_sha256(read(FIXTURES / f"{case}_original_response.json"))
            or canonical_sha256(request) != canonical_sha256(read(FIXTURES / f"{case}_request.json"))):
        raise ValueError("fixture differs from immutable observed provider exchange")
    content = raw["choices"][0]["message"]["content"]
    proposal = json.loads(content)
    if canonical_sha256(proposal) != canonical_sha256(read(FIXTURES / f"{case}_original_proposal.json")):
        raise ValueError("parsed proposal differs from frozen fixture")
    inspection = inspect_candidate(proposal, source_text=request["natural_language"])
    context = build_repair_context(request, raw, proposal, inspection, round_index=1)
    output_dir.mkdir(parents=True, exist_ok=False)
    save(output_dir / "original-response.json", raw)
    save(output_dir / "inspection.json", inspection)
    save(output_dir / "repair-context.json", context)
    report = {
        "schema_version": "sylph-tr.layer1-v23-offline-replay/1.0",
        "case": case, "role": "frozen_original_first_pass_only",
        "source_sha256": text_sha256(request["natural_language"]),
        "request_sha256": canonical_sha256(request),
        "original_response_sha256": canonical_sha256(raw),
        "candidate_sha256": canonical_sha256(proposal),
        "context_sha256": context["context_sha256"],
        "wire_mode": wire_request["response_format"]["type"],
        "json_passed": inspection["json_passed"],
        "schema_passed": inspection["schema_passed"],
        "structural_conflicts": len(inspection["structural_conflicts"]),
        "first_pass_structure_passed": bool(inspection["schema_passed"]
                                           and not inspection["structural_conflicts"]),
        "unmapped_source_statements": inspection["unmapped_statements"],
        "unresolved_source_statements": inspection["unresolved_statements"],
        "unclassified_source_segments": len(inspection["unclassified_source_segment_ids"]),
        "automatic_repair_attempts": 0, "over_scope_patches": 0,
        "model_calls_in_replay": 0, "historical_model_calls": 1,
        "elapsed_seconds": time.perf_counter() - started,
        "analyst_revision_counted_as_model_success": False,
        "independent_semantic_review_passed": False,
        "correct_layer1_label_issued": False,
        "security_verified": False,
        "historical_artifact": source_dir.relative_to(ROOT).as_posix(),
        "replayed_at": datetime.now(timezone.utc).isoformat(),
    }
    report["report_sha256"] = canonical_sha256(report)
    save(output_dir / "report.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", choices=CASES, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    report = replay(args.case, args.output_dir)
    print(json.dumps({"case": args.case, "first_pass_structure_passed": report["first_pass_structure_passed"],
                      "unmapped_source_statements": report["unmapped_source_statements"],
                      "model_calls_in_replay": 0, "output": str(args.output_dir)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
