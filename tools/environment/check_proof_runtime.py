"""Probe strict proof runtime identity and memory containment; launch no proof."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from sylph_tr.verification.bounded_process import execution_runtime_identity, _require_memory_capability


def check_runtime(tamarin: str | None) -> dict:
    if not tamarin:
        return {"ready": False, "code": "proof.runtime_not_configured", "proof_calls": 0}
    try:
        runtime = execution_runtime_identity(tamarin)
        _require_memory_capability(runtime)
        return {"ready": True, "runtime": runtime, "proof_calls": 0,
                "scope": "runtime identity and enforced memory only; no proof or fidelity claim"}
    except (ValueError, RuntimeError, OSError) as exc:
        return {"ready": False, "code": "proof.runtime_unsupported", "message": str(exc), "proof_calls": 0}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tamarin", default=os.environ.get("TAMARIN_PROVER") or shutil.which("tamarin-prover"))
    args = parser.parse_args()
    report = check_runtime(args.tamarin)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["ready"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
