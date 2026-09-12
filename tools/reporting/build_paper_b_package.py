"""Regenerate Paper-B result tables and a hash-bound package manifest."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
PAPER = ROOT / "paper" / "paper-b-tacas"


def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def tex_escape(value: str) -> str:
    return value.replace("_", "\\_").replace("%", "\\%")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--experiment",
        type=Path,
        default=ROOT / "benchmarks" / "paper-b" / "full-experiment-v6-security-proof.json",
    )
    parser.add_argument(
        "--provider-summary",
        type=Path,
        default=(
            ROOT
            / "artifacts"
            / "paper-b-full"
            / "v6-security-proof"
            / "analysis"
            / "summary.json"
        ),
    )
    args = parser.parse_args()
    experiment_path = args.experiment.resolve()
    local_path = ROOT / "artifacts" / "paper-b-full" / "prefix-benchmark-v4.json"
    lean_path = ROOT / "artifacts" / "paper-b-full" / "prefix-benchmark-lean-v4.json"
    cert_path = ROOT / "artifacts" / "paper-b-full" / "certificate-benchmark-v4.json"
    tamarin_path = ROOT / "artifacts" / "paper-b-full" / "gold-tamarin-v4.json"
    provider_path = args.provider_summary.resolve()
    experiment = read_json(experiment_path)
    local = read_json(local_path)
    lean = read_json(lean_path)
    cert = read_json(cert_path)
    tamarin = read_json(tamarin_path)
    provider = read_json(provider_path)
    expected_workflows = int(experiment.get("workflow_count", 720))
    completed_workflows = int(provider.get("record_count", 0))
    if completed_workflows != expected_workflows:
        raise RuntimeError(
            "refusing to build a paper-level provider table from an incomplete "
            f"matrix ({completed_workflows}/{expected_workflows})"
        )

    inference_label = (
        "exploratory"
        if str(experiment.get("status", "")).startswith("exploratory")
        else "confirmatory"
    )
    lines = [
        "\\subsection{Deterministic validation}",
        (
            f"The local implementation preserves {local.get('schema_covered_prefixes', 'TBD')}/"
            f"{local.get('prefix_count', 'TBD')} model-visible gold prefixes across "
            f"{local.get('passed', 'TBD')}/{local.get('task_count', 40)} held-out tasks."
        ),
        (
            f"The Lean replay passes {lean.get('passed', 'TBD')}/{lean.get('task_count', 40)} "
            f"tasks with {lean.get('lean_checks', 'TBD')} checked boundaries."
        ),
        (
            f"Stable certificate replay passes {cert.get('passed', 'TBD')}/"
            f"{cert.get('case_count', 9)} classes, and real Tamarin accepts "
            f"{tamarin.get('passed', 'TBD')}/{tamarin.get('task_count', 40)} canonical outputs."
        ),
        "\\subsection{Provider matrix}",
        f"All {expected_workflows} frozen workflows have hash-validated records.",
        "\\begin{table}[t]",
        "\\centering",
        f"\\caption{{{inference_label.title()} proof-endpoint results under the frozen resource ceilings.}}",
        "\\begin{tabular}{lrrrr}",
        "\\toprule",
        "Method & Complete & Proof & Calls & Tokens \\\\",
        "\\midrule",
    ]
    for method in experiment.get("methods", []):
        row = provider.get("methods", {}).get(method, {})
        lines.append(
            f"{tex_escape(method)} & {row.get('n', 0)} & "
            f"{row.get('primary_successes', 0)} & "
            f"{row.get('model_calls', {}).get('median', 0) or 0:.1f} & "
            f"{row.get('total_tokens', {}).get('median', 0) or 0:.1f} \\\\"
        )
    lines.extend(["\\bottomrule", "\\end{tabular}", "\\end{table}"])
    (PAPER / "generated" / "results.tex").write_text(
        "\n".join(lines) + "\n", encoding="utf-8", newline="\n"
    )

    results_md = [
        "# Current result snapshot",
        "",
        f"Experiment: `{experiment.get('experiment_sha256', 'missing')}`",
        f"Provider completion: {provider.get('record_count', 0)}/{experiment.get('workflow_count', 720)}",
        "",
        "Deterministic evidence:",
        "",
        f"- Local gold prefixes: {local.get('passed', 'TBD')}/{local.get('task_count', 40)} tasks; {local.get('schema_covered_prefixes', 'TBD')}/{local.get('prefix_count', 'TBD')} prefixes.",
        f"- Lean gold replay: {lean.get('passed', 'TBD')}/{lean.get('task_count', 40)} tasks; {lean.get('lean_checks', 'TBD')} boundaries.",
        f"- Stable certificates: {cert.get('passed', 'TBD')}/{cert.get('case_count', 9)}.",
        f"- Real Tamarin canonical checks: {tamarin.get('passed', 'TBD')}/{tamarin.get('task_count', 40)}.",
        "",
        f"Provider results ({inference_label} proof endpoint):",
        "",
    ]
    for method in experiment.get("methods", []):
        row = provider.get("methods", {}).get(method, {})
        results_md.append(
            f"- `{method}`: {row.get('primary_successes', 0)}/{row.get('n', 0)} proof-endpoint successes; "
            f"median {row.get('total_tokens', {}).get('median', 'TBD')} tokens."
        )
    (PAPER / "artifact" / "RESULTS.md").write_text(
        "\n".join(results_md) + "\n", encoding="utf-8", newline="\n"
    )

    files = sorted(
        path
        for path in PAPER.rglob("*")
        if path.is_file() and path.name != "MANIFEST.json"
    )
    manifest = {
        "schema_version": "sylph-tr.paper-package/1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "experiment_sha256": experiment.get("experiment_sha256"),
        "analysis_sha256": provider.get("analysis_sha256"),
        "provider_completed_workflows": provider.get("record_count", 0),
        "files": [
            {"path": path.relative_to(PAPER).as_posix(), "sha256": sha256(path), "bytes": path.stat().st_size}
            for path in files
        ],
    }
    manifest["package_sha256"] = hashlib.sha256(
        json.dumps(manifest, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    (PAPER / "MANIFEST.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(json.dumps({"paper": str(PAPER), "package_sha256": manifest["package_sha256"], "files": len(files), "provider_completed": provider.get("record_count", 0)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
