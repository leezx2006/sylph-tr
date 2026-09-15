"""Ask Codex App for a v3 Semantic Decision AST, then validate and elaborate it."""

from __future__ import annotations

import argparse
from dataclasses import asdict
import json
from pathlib import Path
import shutil
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.benchmark.codex_cli_provider import CodexCliProvider  # noqa: E402
from sylph_tr.generation.semantic_protocol_sketch import (  # noqa: E402
    build_semantic_decision_request,
    compile_semantic_protocol_sketch,
    elaborate_semantic_selection,
)
from sylph_tr.generation.protocol_rule_sealer import RuleSealConfig, seal_compiled_protocol_rules  # noqa: E402
from sylph_tr.verification.checker import CheckConfig, check_file, resolve_tamarin_binary  # noqa: E402
from sylph_tr.verification.proofs import ProofConfig, run_proof  # noqa: E402


def _default_cli() -> Path:
    active = shutil.which("codex")
    candidates = [
        Path(active) if active else Path(""),
        ROOT / "tools" / "environment" / "codex-app-cli.exe",
        Path.home() / ".codex" / "bin" / "codex.exe",
        Path.home() / "AppData" / "Local" / "Programs" / "Codex" / "codex.exe",
    ]
    for candidate in candidates:
        if str(candidate) and candidate.is_file():
            return candidate
    return Path("codex.exe")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pilot_id")
    parser.add_argument("--requirement", default="Generate the reviewed protocol-family core while preserving every declared security goal.")
    parser.add_argument("--model", default="gpt-5.6-sol")
    parser.add_argument("--reasoning-effort", default="low")
    parser.add_argument("--codex-cli", type=Path, default=_default_cli())
    parser.add_argument("--timeout", type=int, default=600)
    parser.add_argument("--decision-file", type=Path, help="replay a previously returned decision without another model call")
    parser.add_argument("--verify", action="store_true", help="run fresh Rule Seal and all Tamarin lemmas")
    parser.add_argument("--tamarin", default=str(ROOT / "tools/environment/tamarin-wsl.cmd"))
    parser.add_argument("--proof-timeout", type=float, default=180.0)
    parser.add_argument("--exclude-family", action="append", default=[])
    parser.add_argument(
        "--blind-benchmark",
        action="store_true",
        help="hide target labels and retrieve only from other protocol families",
    )
    parser.add_argument("--output", type=Path, default=ROOT / "artifacts" / "semantic-sketch-v3-llm-smoke")
    args = parser.parse_args()
    request = build_semantic_decision_request(
        args.pilot_id,
        excluded_family_ids=args.exclude_family,
        blind_benchmark=args.blind_benchmark,
    )
    messages = [
        {"role": "system", "content": request["system_instruction"]},
        {
            "role": "user",
            "content": json.dumps(
                {
                    "requirement": args.requirement,
                    "requirement_ast": request["target_requirement_ast"],
                    "threat_model": request["target_threat_model"],
                    "target_unlabeled_semantic_space": request["target_unlabeled_semantic_space"],
                    "intent": "generation",
                    "artifact_id": "CodexSolSemanticDecisionV3",
                    "retrieved_knowledge": request["retrieved_knowledge"],
                    "instruction": (
                        "Fill every response field and choose every typed semantic decision. "
                        "Do not repeat or modify the host-owned protocol skeleton."
                    ),
                },
                ensure_ascii=False,
            ),
        },
    ]
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    if args.decision_file:
        loaded = json.loads(args.decision_file.read_text(encoding="utf-8"))
        returned = loaded.get("result", loaded) if isinstance(loaded, dict) else loaded
    else:
        provider = CodexCliProvider(
            cli_path=args.codex_cli,
            artifacts_root=output / "provider-runtime",
            model=args.model,
            reasoning_effort=args.reasoning_effort,
        )
        workflow_id = "semantic-decision-v3-smoke"
        provider._model_call_ledgers[workflow_id] = []
        provider._model_call_context.workflow_id = workflow_id
        provider._model_call_context.model_call_budget = 1
        provider._model_call_context.node = "semantic_decision_generation"
        provider._model_call_context.purpose = "typed_semantic_decision_only"
        returned = provider.call_json(
            messages=messages,
            response_schema=request["response_schema"],
            timeout_seconds=args.timeout,
        )
    decision = elaborate_semantic_selection(returned)
    (output / "semantic-selection.json").write_text(
        json.dumps(returned, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    (output / "semantic-decision.json").write_text(
        json.dumps(decision, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    compiled = compile_semantic_protocol_sketch(decision)
    (output / "request.json").write_text(
        json.dumps({**request, "messages": messages}, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    (output / "typed-ir.json").write_text(
        json.dumps(compiled["scoped_ir"], ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    model_path = output / "model.spthy"
    model_path.write_text(compiled["model_spthy"], encoding="utf-8", newline="\n")
    verification = None
    if args.verify:
        tamarin = resolve_tamarin_binary(args.tamarin)
        extra_args = ("--derivcheck-timeout=120",)
        seals = seal_compiled_protocol_rules(
            compiled,
            RuleSealConfig(
                tamarin=tamarin,
                artifact_dir=output / "rule-seals",
                timeout_seconds=args.proof_timeout,
                extra_args=extra_args,
            ),
        )
        static = check_file(
            model_path,
            CheckConfig(tamarin=tamarin, timeout_seconds=args.proof_timeout, extra_args=extra_args),
        )
        proofs = []
        if seals["passed"] and static.status == "passed":
            for prop in compiled["property_ast"]["properties"]:
                lemma = str(prop.get("tamarin_lemma") or prop.get("id"))
                quantifier = "exists-trace" if prop.get("kind") == "exists_trace" else "all-traces"
                proofs.append(asdict(run_proof(
                    model_path,
                    lemma,
                    quantifier,
                    ProofConfig(tamarin=tamarin, timeout_seconds=args.proof_timeout, extra_args=extra_args),
                )))
        verification = {
            "rule_seals": seals,
            "static_check": asdict(static),
            "proofs": proofs,
            "passed": (
                seals["passed"]
                and static.status == "passed"
                and len(proofs) == len(compiled["property_ast"]["properties"])
                and all(row["status"] == "verified" for row in proofs)
            ),
        }
        (output / "verification-report.json").write_text(
            json.dumps(verification, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
    summary = {
        "pilot_id": args.pilot_id,
        "model": args.model,
        "reasoning_effort": args.reasoning_effort,
        "blind_benchmark": args.blind_benchmark,
        "semantic_validation_passed": compiled["semantic_validation"]["accepted"],
        "variant": compiled["variant"],
        "decision_sha256": compiled["semantic_validation"]["decision_sha256"],
        "typed_ir_sha256": compiled["scoped_ir"]["ir_sha256"],
        "model_sha256": compiled["model_sha256"],
        "proof_authority": compiled["proof_authority"],
        "fresh_tamarin_verification_passed": verification["passed"] if verification else False,
        "next_gate": "none for this exact symbolic instance" if verification and verification["passed"] else "fresh Rule Seal and Tamarin proof; this smoke does not inherit prior proof authority",
    }
    (output / "summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
