"""Import and inspect the frozen V7 Release without executing bundled scripts."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from sylph_tr.training.release_artifacts import install_archive
from sylph_tr.training.v7 import V7_SPEC, audit_candidate, evidence_summary, prepare_candidate_input, release_status, verify_adapters


def write_new(directory: Path, name: str, value: dict) -> None:
    directory.mkdir(parents=True, exist_ok=False)
    (directory / name).write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("status")
    commands.add_parser("results")
    imported = commands.add_parser("import")
    imported.add_argument("--archive", required=True, type=Path)
    imported.add_argument("--output", type=Path, default=ROOT / ".local/lora/v7")
    verify = commands.add_parser("verify")
    verify.add_argument("--root", type=Path, default=ROOT / ".local/lora/v7")
    for name in ("prepare", "audit"):
        entry = commands.add_parser(name)
        entry.add_argument("--request", required=True, type=Path)
        entry.add_argument("--output", required=True, type=Path)
        if name == "audit":
            entry.add_argument("--candidate", required=True, type=Path)
            entry.add_argument("--lean", action="store_true", help="Run the existing real Lean boundary; never Tamarin")
    args = parser.parse_args()
    try:
        if args.command == "status":
            result = release_status()
        elif args.command == "results":
            result = evidence_summary()
        elif args.command == "import":
            receipt = install_archive(args.archive, args.output, V7_SPEC)
            checked = verify_adapters(args.output)
            result = {"imported": True, "output": str(args.output.resolve()), "imported_files": len(receipt["files"]), **checked}
            (args.output / "verification.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        elif args.command == "verify":
            result = verify_adapters(args.root)
        else:
            if args.output.exists():
                raise ValueError("v7.output_exists")
            request = json.loads(args.request.read_text(encoding="utf-8"))
            if args.command == "prepare":
                result = prepare_candidate_input(request)
                write_new(args.output, "prepared.json", result)
            else:
                result = audit_candidate(request, args.candidate.read_text(encoding="utf-8"), run_lean=args.lean)
                write_new(args.output, "audit.json", result)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        if args.command == "audit" and result["status"] not in {"preflight_passed_not_accepted", "kernel_checked_not_accepted"}:
            return 2
        return 0
    except (ValueError, OSError, KeyError, TypeError) as exc:
        print(json.dumps({"status": "failed", "error": str(exc), "accepted": False}, ensure_ascii=False))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
