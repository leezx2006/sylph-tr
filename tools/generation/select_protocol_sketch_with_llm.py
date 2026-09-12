"""Use a structured-output LLM only to select and complete a finite host sketch."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.benchmark.codex_cli_provider import CodexCliProvider  # noqa: E402
from sylph_tr.generation.protocol_sketch_library import (  # noqa: E402
    build_llm_sketch_request,
    canonical_sketch_workflow_payload,
    compile_llm_sketch_selection,
)


def _default_codex_cli() -> Path:
    active_cli = shutil.which("codex")
    if active_cli:
        return Path(active_cli)
    candidates = [
        ROOT / "tools" / "environment" / "codex-app-cli.exe",
        Path.home() / ".codex" / "bin" / "codex.exe",
        Path.home() / "AppData" / "Local" / "Programs" / "Codex" / "codex.exe",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return Path("codex.exe")


def main() -> int:
    parser = argparse.ArgumentParser(description="Select a verified finite-hole sketch with an LLM")
    parser.add_argument("requirement")
    parser.add_argument("--security-goal", action="append", default=[])
    parser.add_argument("--threat-model", default="Dolev-Yao network attacker; no compromise unless explicitly stated")
    parser.add_argument("--model", default="gpt-5.6-sol")
    parser.add_argument("--reasoning-effort", default="low")
    parser.add_argument("--codex-cli", type=Path, default=_default_codex_cli())
    parser.add_argument("--timeout", type=int, default=600)
    parser.add_argument("--selection-file", type=Path, help="reuse a previously returned selection or Codex result envelope")
    parser.add_argument("--evaluation-case-id", default="development")
    parser.add_argument("--exclude-sketch", action="append", default=[])
    parser.add_argument("--exclude-source", action="append", default=[])
    parser.add_argument("--output", type=Path, default=ROOT / "artifacts" / "llm-sketch-selection")
    args = parser.parse_args()
    isolation = {
        "evaluation_case_id": args.evaluation_case_id,
        "excluded_sketch_ids": args.exclude_sketch,
        "excluded_source_ids": args.exclude_source,
    }
    request = build_llm_sketch_request(
        args.requirement,
        security_goals=args.security_goal,
        threat_model=args.threat_model,
        isolation=isolation,
    )
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    if args.selection_file:
        loaded = json.loads(args.selection_file.read_text(encoding="utf-8"))
        selection = loaded.get("result", loaded) if isinstance(loaded, dict) else loaded
    else:
        provider = CodexCliProvider(
            cli_path=args.codex_cli,
            artifacts_root=output / "provider-runtime",
            model=args.model,
            reasoning_effort=args.reasoning_effort,
        )
        workflow_id = "finite-sketch-selection"
        provider._model_call_ledgers[workflow_id] = []
        provider._model_call_context.workflow_id = workflow_id
        provider._model_call_context.model_call_budget = 1
        provider._model_call_context.node = "protocol_sketch_selection"
        provider._model_call_context.purpose = "select_and_fill_finite_holes"
        selection = provider.call_json(
            messages=request["messages"],
            response_schema=request["response_schema"],
            timeout_seconds=args.timeout,
        )
    result = compile_llm_sketch_selection(selection, isolation=isolation)
    canonical_payload = canonical_sketch_workflow_payload(
        result["selection"], isolation=isolation, timeout_seconds=min(args.timeout, 600)
    )
    (output / "request.json").write_text(json.dumps(request, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (output / "selection.json").write_text(json.dumps(result["selection"], ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (output / "protocol.dsl.json").write_text(json.dumps(result["compiled"]["protocol_dsl"], ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (output / "model.spthy").write_text(result["compiled"]["model_spthy"], encoding="utf-8", newline="\n")
    (output / "canonical_workflow_request.json").write_text(
        json.dumps(canonical_payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    summary = {
        "sketch_id": result["selection"]["sketch_id"],
        "selection_sha256": result["selection"]["selection_sha256"],
        "model_sha256": result["compiled"]["model_sha256"],
        "uncovered_requirements": result["selection"]["uncovered_requirements"],
        "proof_authority": result["proof_authority"],
        "next_gate": "submit canonical_workflow_request.json to /api/generation-workflows for real Tamarin verification",
        "output": str(output),
    }
    (output / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
