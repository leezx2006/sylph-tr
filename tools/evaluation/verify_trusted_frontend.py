"""Record local frontend build and tests without starting or reconfiguring services."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--node", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = {"commands": [], "scope": "build, rendered HTTP and transport tests; not browser clicking or LLM evaluation"}
    for command in ([args.node, "node_modules/vinext/dist/cli.js", "build"],
                    [args.node, "--experimental-strip-types", "--test", "tests/local-proxy-auth.test.mjs", "tests/strict-verdict.test.mjs", "tests/frozen-document-model.test.mjs", "tests/rendered-html.test.mjs"]):
        result = subprocess.run(command, cwd=ROOT / "apps/benchmark-web", capture_output=True, timeout=180)
        report["commands"].append({"command": command, "return_code": result.returncode,
            "stdout": result.stdout.decode("utf-8", errors="replace"), "stderr": result.stderr.decode("utf-8", errors="replace"),
            "stdout_sha256": hashlib.sha256(result.stdout).hexdigest(), "stderr_sha256": hashlib.sha256(result.stderr).hexdigest()})
    report["passed"] = all(row["return_code"] == 0 for row in report["commands"])
    with args.output.open("x", encoding="utf-8") as handle:
        json.dump(report, handle, ensure_ascii=False, indent=2)
    print(json.dumps({"passed": report["passed"], "output": str(args.output)}))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
