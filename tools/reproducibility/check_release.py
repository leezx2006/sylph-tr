"""Check upload candidates or verify an exported snapshot; never publish."""
import argparse
import json
from pathlib import Path
from release_support import inspect, verify_snapshot


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--snapshot", action="store_true")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    try:
        report = verify_snapshot(args.root) if args.snapshot else inspect(args.root)
    except (ValueError, OSError, KeyError, TypeError) as exc:
        report = {"ok": False, "errors": [{"code": type(exc).__name__, "message": str(exc)}]}
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps({k: v for k, v in report.items() if k != "files"}, ensure_ascii=False))
    return 0 if report["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
