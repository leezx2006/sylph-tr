"""Run reproducible Sylph-TR test layers without cross-layer imports.

Vector modules run in separate subprocesses so native ONNX/FAISS allocations
are returned to the operating system between modules.  Pytest is used because
the repository intentionally contains both unittest classes and pytest-style
test functions.  A failure in any child is propagated; this runner does not
skip or soften assertions.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]

with (Path(__file__).with_name("test-groups.json")).open(encoding="utf-8") as stream:
    GROUPS = {name: tuple(modules) for name, modules in json.load(stream).items()}

def _test_modules_on_disk() -> set[str]:
    return {
        ".".join(path.relative_to(ROOT).with_suffix("").parts)
        for path in (ROOT / "tests").glob("*/test_*.py")
    }


def check_manifest() -> None:
    assigned = [module for modules in GROUPS.values() for module in modules]
    duplicates = sorted({module for module in assigned if assigned.count(module) > 1})
    missing = sorted(_test_modules_on_disk() - set(assigned))
    stale = sorted(set(assigned) - _test_modules_on_disk())
    if duplicates or missing or stale:
        raise SystemExit(
            "invalid test-group manifest: "
            f"duplicates={duplicates}, unassigned={missing}, missing_files={stale}"
        )


def run_group(name: str) -> int:
    check_manifest()
    modules = GROUPS[name]
    paths = [module.replace(".", "/") + ".py" for module in modules]
    existing_pythonpath = os.environ.get("PYTHONPATH", "")
    environment = {
        **os.environ,
        "PYTHONPATH": str(ROOT / "src")
        + (os.pathsep + existing_pythonpath if existing_pythonpath else ""),
    }
    if name == "vector":
        local_model_cache = ROOT / "knowledge_base" / "vector_store" / "model_cache"
        if (
            not environment.get("SYLPH_TR_VECTOR_MODEL_CACHE")
            and local_model_cache.is_dir()
        ):
            environment["SYLPH_TR_VECTOR_MODEL_CACHE"] = str(local_model_cache)
        for path in paths:
            completed = subprocess.run(
                [sys.executable, "-m", "pytest", "-q", path],
                cwd=ROOT,
                env=environment,
                check=False,
            )
            if completed.returncode:
                return completed.returncode
        return 0
    return subprocess.run(
        [sys.executable, "-m", "pytest", "-q", *paths],
        cwd=ROOT,
        env=environment,
        check=False,
    ).returncode


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("group", choices=(*GROUPS, "check"))
    args = parser.parse_args()
    if args.group == "check":
        check_manifest()
        print("test group manifest covers every categorized test module exactly once")
        return 0
    return run_group(args.group)


if __name__ == "__main__":
    raise SystemExit(main())
