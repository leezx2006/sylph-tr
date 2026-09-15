"""Compare implementation ASTs against this migration's explicit snapshots."""
import argparse
import ast
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class WithoutImports(ast.NodeTransformer):
    def visit_Import(self, node):
        return None

    def visit_ImportFrom(self, node):
        return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--migration", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        raise SystemExit("new report required")
    manifest = json.loads((args.migration / "manifest.json").read_text(encoding="utf-8"))
    rows = []
    for old, new in manifest["moves"].items():
        old_path = args.migration / "before/src" / (old.replace(".", "/") + ".py")
        new_path = ROOT / "src" / (new.replace(".", "/") + ".py")
        before, after = old_path.read_bytes(), new_path.read_bytes()
        b = WithoutImports().visit(ast.parse(before.decode("utf-8-sig")))
        a = WithoutImports().visit(ast.parse(after.decode("utf-8-sig")))
        rows.append({"old": old, "new": new, "before_sha256": hashlib.sha256(before).hexdigest(),
            "after_sha256": hashlib.sha256(after).hexdigest(),
            "non_import_ast_identical": ast.dump(b, include_attributes=False) == ast.dump(a, include_attributes=False)})
    result = {"scope": "AST comparison excluding import statements; not a refinement theorem",
              "rows": rows, "identical": sum(row["non_import_ast_identical"] for row in rows),
              "different": [row["new"] for row in rows if not row["non_import_ast_identical"]]}
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2)
    print(json.dumps({k: v for k, v in result.items() if k != "rows"}))


if __name__ == "__main__":
    main()
