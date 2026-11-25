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


def _core_test_dependencies_ready(environment: dict[str, str]) -> bool:
    """Fail before collection rather than silently skipping schema oracles."""
    pins = {}
    for line in (ROOT / "constraints/test.txt").read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            package, version = line.split("==")
            pins[package] = version
    probe = subprocess.run(
        [sys.executable, "-c",
         "import importlib.metadata as m, json, jsonschema, sys; "
         "expected=json.loads(sys.argv[1]); "
         "actual={name:m.version(name) for name in expected}; "
         "print(json.dumps({'expected':expected,'actual':actual})); "
         "sys.exit(0 if expected == actual else 2)", json.dumps(pins)],
        cwd=ROOT, env=environment, capture_output=True, text=True, check=False,
    )
    if probe.returncode:
        print("Core requires the pinned independent test dependencies; schema collection skips are not accepted.", flush=True)
        print('Install with: python -m pip install -c constraints/core.txt -c constraints/test.txt -e ".[test]"', flush=True)
        print((probe.stdout or "") + (probe.stderr or ""), flush=True)
        return False
    return True


def run_group(name: str) -> int:
    check_manifest()
    if name == "historical-resources":
        if str(ROOT) not in sys.path:
            sys.path.insert(0, str(ROOT))
        from tools.testing.check_historical_resources import verify_resources
        report = verify_resources()
        if set(report["modules"]) != set(GROUPS[name]):
            raise ValueError("historical resource contract and formal test group disagree")
        print(json.dumps(report, ensure_ascii=False), flush=True)
        if not report["ready"]:
            return 2
    modules = GROUPS[name]
    paths = [module.replace(".", "/") + ".py" for module in modules]
    existing_pythonpath = os.environ.get("PYTHONPATH", "")
    environment = {
        **os.environ,
        "PYTHONUTF8": "1",
        "PYTHONIOENCODING": "utf-8",
        "PYTHONPATH": str(ROOT / "src")
        + (os.pathsep + existing_pythonpath if existing_pythonpath else ""),
    }
    if name == "core":
        # Optional local isolation used by the repair workspace. Only the test
        # subprocess sees this path; production site-packages stay untouched.
        local_test_deps = ROOT / ".local" / "test-deps"
        if local_test_deps.is_dir():
            environment["PYTHONPATH"] = str(local_test_deps) + os.pathsep + environment["PYTHONPATH"]
        if not _core_test_dependencies_ready(environment):
            return 2
    if name == "vector":
        local_model_cache = ROOT / "knowledge_base" / "vector_store" / "model_cache"
        if (
            not environment.get("SYLPH_TR_VECTOR_MODEL_CACHE")
            and local_model_cache.is_dir()
        ):
            environment["SYLPH_TR_VECTOR_MODEL_CACHE"] = str(local_model_cache)
        failures = []
        for path in paths:
            completed = subprocess.run(
                [sys.executable, "-m", "pytest", "-q", path],
                cwd=ROOT,
                env=environment,
                check=False,
            )
            if completed.returncode:
                failures.append((path, completed.returncode))
        if failures:
            print("vector module failures: " + json.dumps(failures), flush=True)
        return 1 if failures else 0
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
