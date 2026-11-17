"""Check one bounded signature result with fresh Lean evidence; no model/Tamarin calls."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

# Direct execution must use this checkout, even if another installed Sylph-TR
# version is present or the command starts outside the repository directory.
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from sylph_tr.verification.signature_certificate_runner import run_signature_certificate


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--requirement", type=Path, required=True)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--compiled", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--lean", default=None)
    args = parser.parse_args()
    try:
        requirement, plan, compiled = [json.loads(path.read_text(encoding="utf-8"))
                                       for path in (args.requirement, args.plan, args.compiled)]
        if not all(isinstance(value, dict) for value in (requirement, plan, compiled)):
            raise ValueError("requirement, plan and compiled inputs must be JSON objects")
        result = run_signature_certificate(requirement, plan, compiled, args.output, lean=args.lean)
    except (OSError, ValueError) as exc:
        parser.exit(2, f"certificate run rejected: {exc}\n")
    print(json.dumps({"status": result["status"], "summary": str(args.output.resolve() / "summary.json"),
                      "full_refinement_proved": False, "certification_unlocked": False},
                     ensure_ascii=False))
    return 0 if result["status"] == "checked_fragment" else 1


if __name__ == "__main__":
    raise SystemExit(main())
