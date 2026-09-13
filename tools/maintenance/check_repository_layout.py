"""Offline regression runner with an explicit hidden-oracle read guard."""
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]


def no_hidden_oracle(event, args):
    if event == "open" and args and isinstance(args[0], (str, bytes, os.PathLike)):
        if Path(os.fsdecode(args[0])).name.lower() == "blind-oracle.json":
            raise RuntimeError("hidden oracle is outside the repository-layout task")


if __name__ == "__main__":
    sys.addaudithook(no_hidden_oracle)
    sys.path[:0] = [str(ROOT), str(ROOT / "src"), str(ROOT / "tests")]
    import pytest
    raise SystemExit(pytest.main(sys.argv[1:]))
