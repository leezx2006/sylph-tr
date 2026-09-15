#!/usr/bin/env python3
"""Run one live two-stage Protocol-IR-to-Tamarin backend smoke test."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sylph_tr.benchmark.server import (  # noqa: E402
    BenchmarkApiRuntime,
    DeepSeekIntegrationError,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "benchmark/reproduction/evaluation/two_stage_smoke",
    )
    parser.add_argument("--model")
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    packet = {
        "natural_language": (
            "Alice creates a fresh nonce and sends it to Bob. Bob returns the nonce. "
            "Alice accepts only after receiving the returned nonce."
        ),
        "threat_model": "Dolev-Yao network attacker; no long-term key compromise.",
        "security_goals": [
            "At least one complete honest execution reaches Alice's acceptance."
        ],
        "modeling_notes": "Use explicit send, return, and accept action facts.",
    }
    runtime = BenchmarkApiRuntime(
        repository_root=ROOT,
        cases_path=ROOT / "benchmarks/sylph_tr_legacy/cases",
        artifacts_root=output / "runtime",
        tamarin="tamarin-prover",
    )
    retrieval = runtime._rag.retrieve(
        query="\n".join(
            [packet["natural_language"], packet["threat_model"], *packet["security_goals"]]
        ),
        obligation_ids=["O_sim", "O_live_theta", "O_pres_snd", "O_proof"],
        top_k_per_obligation=1,
        max_total_hits=6,
    )
    try:
        result = runtime._two_stage_deepseek_result(
            input_packet=packet,
            retrieval_context=retrieval,
            model=args.model or str(runtime.deepseek_model),
            temperature=0,
            max_tokens=8_000,
            timeout_seconds=180,
            extra_instruction="Generate the smallest faithful model.",
            enforce_source_gate=True,
        )
    except DeepSeekIntegrationError as exc:
        failure = {"error": str(exc), "debug": exc.debug}
        (output / "failure.json").write_text(
            json.dumps(failure, ensure_ascii=False, indent=2),
            encoding="utf-8",
            newline="\n",
        )
        violations = exc.debug.get("codegen_validation", {}).get("violations", [])
        print(
            json.dumps(
                {
                    "error": str(exc),
                    "violation_codes": [item.get("code") for item in violations],
                    "output": str(output),
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return 2
    (output / "candidate.spthy").write_text(
        result["model_spthy"], encoding="utf-8", newline="\n"
    )
    (output / "result.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8", newline="\n"
    )
    print(
        json.dumps(
            {
                "mode": result["generation_pipeline"]["mode"],
                "ir_validation_passed": result["ir_validation"]["passed"],
                "ir_sha256": result["ir_validation"]["protocol_ir_sha256"],
                "source_gate_passed": result["generation_pipeline"][
                    "source_constraint_report"
                ]["passed"],
                "stages": result["generation_pipeline"]["stages"],
                "output": str(output),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
