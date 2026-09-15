"""Collect this repair's isolated artifacts, without reading any protocol oracle."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "src")]
from tools.evaluation.verify_canonical_trust_tamarin import _forbid_oracle
sys.addaudithook(_forbid_oracle)


def main():
    folder = ROOT / "artifacts/authentication-evidence-20260906"
    result = {"git_head": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
        "git_status": subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT, text=True, encoding="utf-8"),
        "tests": {}, "real_runs": {}, "trusted_runs": {}, "source_sha256": {}, "artifact_sha256": {},
        "scope": "repair verification only; no LLM benchmark; diagnostic failures retained separately"}
    for path in folder.glob("*.xml"):
        suite = ET.parse(path).getroot().find("testsuite")
        result["tests"][path.name] = {k: suite.get(k) for k in ["tests", "failures", "errors", "skipped", "time"]}
    for path in folder.glob("*/report.json"):
        raw = json.loads(path.read_text(encoding="utf-8"))
        proofs = [p for c in raw["cases"] for p in c["proofs"]]
        counts = {status: sum(p["actual"] == status for p in proofs) for status in ["verified", "falsified", "timeout", "unknown", "tool_error"]}
        result["real_runs"][path.parent.name] = {"cases": len(raw["cases"]), "calls": len(proofs), "matched": sum(p["matched"] for p in proofs),
            "passed": raw["passed"], "statuses": counts, "cache_reuses": raw["cache_reuses"], "old_output_reparses": raw["old_output_reparses"]}
    for path in folder.glob("trusted-*/summary.json"):
        raw = json.loads(path.read_text(encoding="utf-8"))
        result["trusted_runs"][path.parent.name] = {k: raw.get(k) for k in ["passed", "real_validation_completed", "proof_call_counts", "failure"]}
        result["trusted_runs"][path.parent.name]["checks"] = len(raw["checks"])
    paths = [*sorted((ROOT / "src/sylph_tr").rglob("*.py")),
        *sorted((ROOT / "tests").glob("test_authentication*.py")), ROOT / "tests/unit/test_proof_evidence_binding.py",
        ROOT / "tests/unit/test_semantic_action_plan.py", ROOT / "tests/unit/test_protocol_dsl.py", ROOT / "tests/unit/test_property_formula_hygiene.py",
        *sorted((ROOT / "tools/evaluation").glob("*authentication_evidence*.py")), ROOT / "tools/evaluation/verify_canonical_trust_tamarin.py",
        ROOT / "tools/evaluation/verify_dsl_authentication_hygiene.py",
        ROOT / "tools/evaluation/run_trusted_repair_tests.py"]
    for path in paths:
        result["source_sha256"][str(path.relative_to(ROOT))] = hashlib.sha256(path.read_bytes()).hexdigest()
    # These are only this task's freshly generated files. Never hash the repo's
    # catalogs, frozen benchmarks or existing proof stores; never export keys.
    for path in sorted(folder.rglob("*")):
        if path.is_file() and path.name not in {"aggregate.json", ".proof-evidence-key", ".host-evidence-key", ".proof-run.lock"}:
            result["artifact_sha256"][str(path.relative_to(folder))] = hashlib.sha256(path.read_bytes()).hexdigest()
    (folder / "aggregate.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: result[k] for k in ["tests", "real_runs", "trusted_runs"]}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
