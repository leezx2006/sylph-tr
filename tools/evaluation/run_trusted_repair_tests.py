"""Pytest entrypoint with workspace precedence and a hard oracle-read guard."""
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "src"), str(ROOT), str(ROOT / "tests")]
os.chdir(ROOT)
from tools.evaluation.verify_canonical_trust_tamarin import _forbid_oracle
sys.addaudithook(_forbid_oracle)

if __name__ == "__main__":
    import pytest
    raise SystemExit(pytest.main(sys.argv[1:]))
