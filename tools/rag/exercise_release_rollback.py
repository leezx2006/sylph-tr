"""Exercise two real cohorts and failed publication without restarting services.

Explicit --environment-file selects the pointer file to exercise. Its initial
bytes must be restored by the real rollback sequence before optional selection.
Only hashes and the non-secret RAG pointer are recorded.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from sylph_tr.rag.deployment import load_release


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release-a", type=Path, required=True)
    parser.add_argument("--release-b", type=Path, required=True)
    parser.add_argument("--environment-file", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--select", choices=("a", "b"))
    args = parser.parse_args()
    for name in ("release_a", "release_b", "environment_file", "output"):
        path = getattr(args, name).resolve()
        if not path.is_relative_to(ROOT):
            parser.error("all paths must stay in the repository")
        setattr(args, name, path)
    if args.output.exists():
        parser.error("use a new evidence path")
    releases = {key: load_release(ROOT, filename=str(path)) for key, path in
                (("a", args.release_a), ("b", args.release_b))}
    if (releases["a"]["release_sha256"] == releases["b"]["release_sha256"] or
        releases["a"]["paths"].get("data_root") == releases["b"]["paths"].get("data_root") or
        releases["a"]["artifacts"]["neural:vectors.faiss"]["sha256"] ==
            releases["b"]["artifacts"]["neural:vectors.faiss"]["sha256"]):
        parser.error("two distinct, independently owned release groups are required")
    report = {"schema_version": "sylph-tr.rag-rollback-drill/1.0", "steps": [],
        "initial_environment_sha256": digest(args.environment_file), "external_model_calls": 0,
        "proof_calls": 0, "services_restarted": False,
        "releases": {key: row["release_sha256"] for key, row in releases.items()}}
    def save():
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    def command(action, release, env=args.environment_file, expect_success=True):
        completed = subprocess.run([sys.executable, str(ROOT / "tools/rag/manage_rag_release.py"),
            action, "--release", str(release), "--environment-file", str(env)],
            cwd=ROOT, capture_output=True, text=True)
        row = {"action": action, "release": str(release.relative_to(ROOT)), "exit_code": completed.returncode,
               "environment_sha256": digest(env)}
        if not completed.returncode:
            row["result"] = json.loads(completed.stdout)
        else:
            row["error_tail"] = completed.stderr[-1000:]
        report["steps"].append(row)
        save()
        if (completed.returncode == 0) is not expect_success:
            raise RuntimeError("release drill command did not match the expected outcome; inspect saved evidence")
        return row
    save()
    command("activate", args.release_a)
    command("activate", args.release_b)
    returned = command("rollback", args.release_b)
    if Path(returned["result"]["selected_release_pointer"]).resolve() != args.release_a:
        raise RuntimeError("B rollback did not select A")
    command("rollback", args.release_a)
    report["restored_exact_initial_bytes"] = digest(args.environment_file) == report["initial_environment_sha256"]
    save()
    if not report["restored_exact_initial_bytes"]:
        raise RuntimeError("environment changed during drill; preserve concurrent work and inspect the pointer")
    # Corrupt only an isolated clone of the outgoing manifest, never a real cohort.
    broken = args.output.with_name(args.output.stem + "-corrupt-clone.json")
    isolated = args.output.with_name(args.output.stem + "-isolated.env")
    isolated.write_text("KEEP=isolated\nSYLPH_TR_RAG_RELEASE=" + str(args.release_a) + "\n", encoding="utf-8")
    expected = digest(isolated)
    broken.write_bytes(args.release_b.read_bytes())
    command("activate", broken, isolated)
    broken.write_text('{"interrupted":', encoding="utf-8")
    command("rollback", broken, isolated)
    report["corrupt_outgoing_rollback_restored"] = digest(isolated) == expected
    command("activate", broken, isolated, expect_success=False)
    report["partial_publication_left_pointer_unchanged"] = digest(isolated) == expected
    if not all(report[key] for key in ("corrupt_outgoing_rollback_restored", "partial_publication_left_pointer_unchanged")):
        raise RuntimeError("isolated rollback or partial-publication guard failed")
    if args.select:
        selected = args.release_a if args.select == "a" else args.release_b
        command("activate", selected)
        report["selected_release"] = str(selected.relative_to(ROOT))
        report["selected_release_sha256"] = releases[args.select]["release_sha256"]
    report["status"] = "passed"
    save()
    print(json.dumps({key: value for key, value in report.items() if key != "steps"}, indent=2))


if __name__ == "__main__":
    main()
