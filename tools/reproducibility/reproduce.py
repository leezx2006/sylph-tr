"""Explicit, offline reproduction profiles. No model/prover/download dispatch."""
from __future__ import annotations
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from release_support import inspect, verify_snapshot

ROOT = Path(__file__).resolve().parents[2]
AUDITS = ("Audit.lean", "CanonicalV1Audit.lean", "CanonicalV2Audit.lean", "CanonicalV3Audit.lean",
          "CanonicalV4Audit.lean", "SourceAtomicV5Audit.lean", "RefinementV6Audit.lean")


def source_identity(root: Path = ROOT) -> dict:
    if (root / "release-snapshot.json").is_file():
        report = verify_snapshot(root)
    else:
        report = inspect(root)
    if not report["ok"]:
        raise ValueError("Source inventory failed: " + json.dumps(report["errors"]))
    return {key: report[key] for key in ("source_tree_sha256", "file_count", "git_commit", "dirty_source") if key in report}


def audit_axioms(output: str, expected: int) -> dict:
    blocks = re.findall(r"depends on axioms:\s*\[([^]]*)\]", output, re.DOTALL)
    empty = len(re.findall(r"does not depend on any axioms", output))
    names = {name.strip() for block in blocks for name in block.split(",") if name.strip()}
    unexpected = sorted(names - {"propext", "Quot.sound", "Classical.choice"})
    if unexpected or "sorryAx" in output or len(blocks) + empty != expected:
        raise ValueError(f"Axiom audit incomplete or unsafe: expected={expected}, observed={len(blocks)+empty}, unexpected={unexpected}")
    return {"declarations": expected, "axioms": sorted(names)}


def commands(profile: str, output: Path, lake: str | None) -> list[tuple[str, list[str], Path]]:
    py = sys.executable
    if profile == "smoke":
        return [("cli", [py, "-m", "sylph_tr", "--help"], ROOT),
                ("test-manifest", [py, "tools/testing/run_test_group.py", "check"], ROOT),
                ("public-pilot", [py, "tools/evaluation/prepare_public_trace_pilot.py", "--output", str(output / "public-pilot")], ROOT)]
    if profile == "indexes":
        build = "from pathlib import Path; from sylph_tr.rag.semantic_vector import build_semantic_vector_index; build_semantic_vector_index(Path('knowledge_base/active/models.jsonl'), Path('knowledge_base/security_property_templates/templates.jsonl'), Path('knowledge_base/hybrid_retrieval/semantic_vectors.sqlite3'))"
        return [("distribution", [py, "tools/reproducibility/verify_distribution.py", "--allow-untracked"], ROOT),
                ("property-index", [py, "tools/rag/build_property_template_index.py"], ROOT),
                ("semantic-index", [py, "-c", build], ROOT)]
    if profile == "formal":
        executable = lake or os.environ.get("SYLPH_TR_LAKE_PATH") or shutil.which("lake")
        if not executable:
            raise ValueError("Lean is required. Install formal/lean-toolchain separately and supply --lake or SYLPH_TR_LAKE_PATH.")
        modules = sorted({m for name in AUDITS for m in re.findall(
            r'^import\s+(SylphTRFormal[.\w]*)\s*$', (ROOT/'formal'/name).read_text(encoding='utf-8'), re.MULTILINE)})
        return [("build", [executable, "build", *modules], ROOT / "formal")] + [
            (name, [executable, "env", "lean", name], ROOT / "formal") for name in AUDITS]
    return [(profile, [py, "tools/testing/run_test_group.py", profile], ROOT)]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", choices=("smoke", "indexes", "formal", "core", "api", "search"))
    parser.add_argument("--output", required=True, type=Path, help="New local report directory")
    parser.add_argument("--lake", help="Existing Lake executable/adapter; never downloaded here")
    args = parser.parse_args()
    output = args.output.resolve()
    if output.exists():
        parser.error("Output directory exists; choose a new run name")
    output.mkdir(parents=True)
    environment = {**os.environ, "PYTHONUTF8": "1", "PYTHONPATH": str(ROOT / "src"), "HF_HUB_OFFLINE": "1"}
    report = {"schema_version": "sylph-tr.reproduction-run/1", "profile": args.profile,
              "started_utc": datetime.now(timezone.utc).isoformat(), "python": sys.version,
              "status": "running", "steps": [], "research_security_success": False,
              "final_acceptance": False, "model_and_tamarin_dispatch_enabled": False}
    started = time.monotonic()
    try:
        report["source_identity"] = source_identity()
        native_temporary = Path(tempfile.gettempdir()).resolve()
        if native_temporary.is_relative_to(ROOT):
            raise ValueError("TEMP/TMP must point outside the checkout for isolated CLI workspaces; use the system temporary directory. Reports remain in --output.")
        report["native_temp_root"] = str(native_temporary)
        for label, command, cwd in commands(args.profile, output, args.lake):
            log = output / (label + ".log")
            tick = time.monotonic()
            print(f"Running {label}; log={log}", flush=True)
            with log.open("w", encoding="utf-8") as stream:
                process = subprocess.run(command, cwd=cwd, env=environment, stdout=stream, stderr=subprocess.STDOUT, check=False)
            step = {"name": label, "argv": command, "exit_code": process.returncode, "seconds": round(time.monotonic()-tick, 3), "log": log.name}
            report["steps"].append(step)
            if process.returncode:
                raise RuntimeError(f"{label} failed with exit code {process.returncode}")
            if args.profile == "formal" and label in AUDITS:
                expected = len(re.findall(r"^#print axioms\s", (cwd / label).read_text(encoding="utf-8"), re.MULTILINE))
                step["axiom_audit"] = audit_axioms(log.read_text(encoding="utf-8"), expected)
        report["status"] = "passed"
    except KeyboardInterrupt:
        report.update(status="cancelled", error="Interrupted; no success recorded")
    except (ValueError, OSError, RuntimeError) as exc:
        report.update(status="failed", error=str(exc))
    finally:
        report["seconds"] = round(time.monotonic()-started, 3)
        (output / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps({k:v for k,v in report.items() if k != "steps"}, ensure_ascii=False))
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
