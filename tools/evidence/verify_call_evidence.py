"""Independently recompute persisted DeepSeek call-evidence bundles."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.benchmark.call_evidence import (  # noqa: E402
    model_call_evidence_root,
    verify_model_call_directory,
)
from sylph_tr.hashing import canonical_sha256  # noqa: E402


def verify_workflow(artifacts_root: Path, workflow_id: str) -> dict[str, object]:
    workflow_path = artifacts_root / "generation-workflows" / workflow_id / "workflow.json"
    workflow = json.loads(workflow_path.read_text(encoding="utf-8"))
    result = workflow.get("result", {})
    records = result.get("model_call_records", []) if isinstance(result, dict) else []
    reports = []
    for record in records:
        if not isinstance(record, dict) or record.get("provider_called") is False:
            continue
        relative = record.get("artifact_directory")
        if not isinstance(relative, str):
            reports.append({"passed": False, "model_call_id": record.get("model_call_id"), "error": "artifact_directory missing"})
            continue
        reports.append(verify_model_call_directory(artifacts_root / relative))
    computed_root = model_call_evidence_root(
        [row for row in records if isinstance(row, dict) and row.get("provider_called") is not False]
    )
    bindings = result.get("artifact_bindings", {}) if isinstance(result, dict) else {}
    chain = result.get("certificate_evidence_chain", {}) if isinstance(result, dict) else {}
    chain_checks = {
        "result_root": result.get("model_call_evidence_root_sha256") == computed_root,
        "certificate_binding_root": isinstance(bindings, dict) and bindings.get("model_call_evidence_root_sha256") == computed_root,
        "artifact_bindings_sha256": isinstance(bindings, dict) and result.get("artifact_bindings_sha256") == canonical_sha256(bindings),
        "certificate_chain_sha256": isinstance(chain, dict) and result.get("certificate_evidence_chain_sha256") == canonical_sha256(chain),
    }
    return {
        "schema_version": "sylph-tr.independent-call-evidence-verification/1.0",
        "workflow_id": workflow_id,
        "passed": bool(reports) and all(row.get("passed") is True for row in reports) and all(chain_checks.values()),
        "model_call_count": len(reports),
        "model_call_evidence_root_sha256": computed_root,
        "call_reports": reports,
        "certificate_checks": chain_checks,
        "workflow_artifact_sha256": canonical_sha256(workflow),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("workflow_id")
    parser.add_argument("--artifacts-root", type=Path, default=ROOT / "artifacts")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    report = verify_workflow(args.artifacts_root.resolve(), args.workflow_id)
    rendered = json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
