#!/usr/bin/env python3
"""Windows executable adapter for the repository's WSL Tamarin installation."""

from __future__ import annotations

from pathlib import Path
import re
import subprocess
import sys


def _wsl_path(value: str) -> str:
    match = re.match(r"^([A-Za-z]):[\\/](.*)$", value)
    if not match:
        return value
    drive, tail = match.groups()
    return f"/mnt/{drive.lower()}/{tail.replace(chr(92), '/')}"


def main() -> int:
    command = ["wsl.exe", "--", "tamarin-prover", *[_wsl_path(item) for item in sys.argv[1:]]]
    completed = subprocess.run(command, check=False)
    return completed.returncode


if __name__ == "__main__":
    raise SystemExit(main())
