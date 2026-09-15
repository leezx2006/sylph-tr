"""Record this task's enumerated source paths, never scan private data."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    evidence = args.evidence.resolve()
    evidence.relative_to(ROOT / "artifacts")
    target = evidence / "final-manifest.json"
    if target.exists():
        raise SystemExit("final evidence already exists")
    migration = json.loads((evidence / "migration/manifest.json").read_text(encoding="utf-8"))
    test_migration = json.loads((evidence / "test-migration/manifest.json").read_text(encoding="utf-8"))
    paths = {row["path"] for row in migration["files"]}
    paths.update(row["path"] for row in test_migration["before"] if not row["path"].startswith("tests/"))
    paths.update("tests/" + name.replace(".", "/") + ".py" for name in test_migration["test_locations"].values())
    paths.update([
        "README.md", "pyproject.toml", "tests/README.md", "tools/README.md",
        "docs/README.md", "docs/user/README.md", "docs/development/README.md",
        "docs/architecture/repository-layout-zh.md", "research/README.md",
        "tools/maintenance/reorganize_repository.py", "tools/maintenance/organize_test_layout.py",
        "tools/maintenance/check_repository_layout.py", "tools/maintenance/audit_layout_migration.py",
        "tools/maintenance/finalize_layout_evidence.py", "tools/testing/run_test_group.py",
        "tools/testing/test-groups.json", "tools/testing/capture_layout_provider.py",
        "tools/testing/compare_layout_retrieval.py", "tools/testing/runtime_modular_evidence.py",
        "tools/evaluation/verify_canonical_proof_runtime.py",
    ])
    hashes = {}
    for relative in sorted(paths):
        path = (ROOT / relative).resolve()
        path.relative_to(ROOT)
        hashes[relative] = hashlib.sha256(path.read_bytes()).hexdigest()
    xml = ET.parse(evidence / "final-regression.xml")
    failures = [{"class": row.get("classname"), "name": row.get("name"),
                 "message": row.find("failure").get("message")}
                for row in xml.findall(".//testcase") if row.find("failure") is not None]
    proofs = json.loads((evidence / "tamarin/report.json").read_text(encoding="utf-8"))
    result = {
        "recorded_at": datetime.now(timezone.utc).isoformat(),
        "head": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
        "worktree_status": subprocess.check_output(["git", "status", "--short"], cwd=ROOT, text=True, encoding="utf-8"),
        "source_scope": "explicitly enumerated migration, test and documentation paths only",
        "source_sha256": hashes,
        "moved_implementations": len(migration["moves"]), "moved_test_files": len(test_migration["test_locations"]),
        "failures": failures, "full_suite_claim": False,
        "new_tamarin_proof_calls": proofs["new_proof_calls"],
        "retained_proofs": proofs["canonical_resume"]["proof_execution_counts"]["retained_proofs"],
        "strict_acceptance_claim": False, "llm_calls": 0,
        "service_restarted": False, "git_committed_or_pushed": False,
    }
    with target.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2, ensure_ascii=False)
    print(json.dumps({"recorded_source_files": len(hashes), "failures_preserved": len(failures), "path": str(target)}))


if __name__ == "__main__":
    main()
