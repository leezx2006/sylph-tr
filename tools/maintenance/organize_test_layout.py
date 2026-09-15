"""Mechanical test-path migration; fixtures and historical artifacts stay put."""
import argparse
import ast
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]


def category(path):
    name = path.stem
    if re.search(r"legacy|autosm|paper_b|crypform|phase[2345]|verified_sketch|semantic_v3|novel_blind|ablation|effectiveness", name):
        return "regression"
    text = path.read_text(encoding="utf-8-sig")
    if re.search(r"server|runtime|pipeline|provider|cli$|workflow|proof_queue|repository_layout|test_groups|distribution|real_tamarin", name) or re.search(r"\b(import subprocess|from subprocess|import socket|import multiprocessing)\b", text):
        return "integration"
    return "unit"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    evidence = args.evidence.resolve()
    evidence.relative_to(ROOT / "artifacts")
    if evidence.exists():
        raise SystemExit("Use a new evidence directory")
    paths = sorted((ROOT / "tests").glob("test_*.py"))
    mapping = {p.stem: category(p) + "." + p.stem for p in paths}
    inputs = paths + sorted((ROOT / "tools").rglob("*.py"))
    output = {}
    originals = {}
    for path in inputs:
        if path == Path(__file__).resolve():
            continue
        raw = path.read_bytes()
        source = raw.decode("utf-8-sig")
        new = source
        for old, target in mapping.items():
            new = new.replace("tests/" + old + ".py", "tests/" + target.replace(".", "/") + ".py")
            new = new.replace('"tests.' + old + '"', '"tests.' + target + '"')
            # Keep tests/ on PYTHONPATH; import its category namespace explicitly.
            new = re.sub(r"\bfrom " + re.escape(old) + r" import\b", "from " + target + " import", new)
            new = re.sub(r"\bimport " + re.escape(old) + r"(?=\s+as\b)", "import " + target, new)
            new = re.sub(r"\bimport " + re.escape(old) + r"(?=\s*(?:\n|$))", "from " + target.split(".")[0] + " import " + old, new)
        if path in paths:
            # Fix only repository/test-helper location expressions, not model ASTs.
            new = new.replace("Path(__file__).resolve().parents[1]", "Path(__file__).resolve().parents[2]")
            new = new.replace('Path(__file__).resolve().parent / "fake_tamarin.py"', 'Path(__file__).resolve().parents[1] / "fake_tamarin.py"')
            target = ROOT / "tests" / (mapping[path.stem].replace(".", "/") + ".py")
            if target.exists():
                raise SystemExit(f"destination exists: {target}")
        else:
            target = path
        if new != source or target != path:
            ast.parse(new)
            output[target] = new.encode("utf-8")
            originals[path] = raw
    evidence.mkdir(parents=True)
    rows = []
    for path, raw in originals.items():
        relative = path.relative_to(ROOT)
        snapshot = evidence / "before" / relative
        snapshot.parent.mkdir(parents=True, exist_ok=True)
        snapshot.write_bytes(raw)
        rows.append({"path": relative.as_posix(), "sha256": hashlib.sha256(raw).hexdigest()})
    (evidence / "manifest.json").write_text(json.dumps({"test_locations": mapping, "before": rows}, indent=2), encoding="utf-8")
    for path, raw in output.items():
        path.resolve().relative_to(ROOT)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    # Exact, validated single files; originals remain recoverable in evidence.
    for path in paths:
        path.resolve().relative_to((ROOT / "tests").resolve())
        path.unlink()
    print(json.dumps({"moved_tests": len(paths), "categories": {g: sum(v.startswith(g + ".") for v in mapping.values()) for g in ("unit", "integration", "regression")}}))


if __name__ == "__main__":
    main()
