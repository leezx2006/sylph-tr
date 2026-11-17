#!/usr/bin/env python3
"""Combine frozen natural pilot, differential audit, and 2x2 development suite."""

from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
import random
import sys
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.adequacy.native_ir import canonical_hash  # noqa: E402


def _paired_exact(discordant_a: int, discordant_b: int) -> float:
    n = discordant_a + discordant_b
    if n == 0:
        return 1.0
    extreme = min(discordant_a, discordant_b)
    one_tail = sum(math.comb(n, k) for k in range(extreme + 1)) / (2**n)
    return min(1.0, 2 * one_tail)


def _cluster_bootstrap(values: list[float], *, seed: int = 20260824, draws: int = 10000) -> dict[str, Any]:
    rng = random.Random(seed)
    samples = []
    for _ in range(draws):
        selected = [values[rng.randrange(len(values))] for _ in values]
        samples.append(sum(selected) / len(selected))
    samples.sort()
    return {
        "estimate": sum(values) / len(values),
        "lower_95": samples[int(0.025 * draws)],
        "upper_95": samples[min(draws - 1, int(0.975 * draws))],
        "clusters": len(values),
        "draws": draws,
        "seed": seed,
    }


def main() -> int:
    natural_path = ROOT / "artifacts/research/paper-a-native-adequacy-pilot-v1/ADEQUACY-SUMMARY.json"
    differential_path = ROOT / "artifacts/research/native-fragment-v1-tamarin-differential/differential-report.json"
    mutation_path = ROOT / "artifacts/research/native-mutation-suite-v1/mutation-suite-report.json"
    natural = json.loads(natural_path.read_text(encoding="utf-8"))
    differential = json.loads(differential_path.read_text(encoding="utf-8"))
    mutation = json.loads(mutation_path.read_text(encoding="utf-8"))
    cells = [cell for family in mutation["families"] for cell in family["cells"]]
    controls = [row for row in cells if row["cell"] == "control"]
    drift = [row for row in cells if row["cell"] != "control"]
    joint = [row for row in cells if row["cell"] == "joint"]
    model_only = [row for row in cells if row["cell"] == "model-only"]
    property_only = [row for row in cells if row["cell"] == "property-only"]
    tamarin_pass = [row for row in cells if row["tamarin_pipeline_passed"]]
    stage_seconds = sum(
        float(stage.get("duration_seconds", 0.0))
        for row in cells
        for stage in row["stages"].values()
        if isinstance(stage, dict)
    )
    family_recall = [
        sum(not row["adequacy_accepted"] for row in family["cells"] if row["cell"] != "control") / 3
        for family in mutation["families"]
    ]
    report = {
        "schema_version": "sylph-tr.native-development-report/1.0",
        "status": "frozen_development_evidence_not_confirmatory",
        "artifact_inputs": {
            "natural_pilot": {"path": natural_path.relative_to(ROOT).as_posix(), "file_sha256": hashlib.sha256(natural_path.read_bytes()).hexdigest()},
            "differential": {"path": differential_path.relative_to(ROOT).as_posix(), "file_sha256": hashlib.sha256(differential_path.read_bytes()).hexdigest(), "report_sha256": differential["report_sha256"]},
            "mutation_suite": {"path": mutation_path.relative_to(ROOT).as_posix(), "file_sha256": hashlib.sha256(mutation_path.read_bytes()).hexdigest(), "report_sha256": mutation["report_sha256"]},
        },
        "scope": {
            "natural_candidates": natural["frozen_count"],
            "controlled_mutation_candidates": len(cells),
            "development_candidates_total": natural["frozen_count"] + len(cells),
            "controlled_semantic_families": len(mutation["families"]),
            "factorial_cells_per_family": 4,
            "real_tamarin_calls_mutation_suite": len(cells) * 3,
            "no_candidate_filtering": mutation["no_candidate_filtering"],
        },
        "differential_validation": {
            key: differential[key]
            for key in (
                "total", "observer_supported", "observer_unknown", "certification_supported",
                "tamarin_parse_accepted", "tamarin_wellformed_accepted",
                "structural_overapproximation_count", "false_supported_count", "coverage_loss_count",
                "unknown_audit",
            )
        },
        "natural_pilot": {
            "tamarin_pipeline_passed": natural["tamarin_pipeline_passed"],
            "adequacy_verdict_counts": natural["adequacy_verdict_counts"],
            "verified_but_inadequate_count": len(natural["natural_verified_but_inadequate"]),
            "interpretation": "development cases selected and inspected during system construction; not a prevalence estimate",
        },
        "controlled_factorial": {
            "tamarin_expectation_matches": sum(row["tamarin_expectation_matched"] for row in cells),
            "tamarin_expectation_total": len(cells),
            "tamarin_pass_count": len(tamarin_pass),
            "prover_pass_but_inadequate_count": sum(not row["adequacy_accepted"] for row in tamarin_pass),
            "strict_semantic_success_count": sum(row["tamarin_pipeline_passed"] and row["adequacy_accepted"] for row in cells),
            "strict_semantic_success_rate": sum(row["tamarin_pipeline_passed"] and row["adequacy_accepted"] for row in cells) / len(cells),
            "mutation_recall": sum(not row["adequacy_accepted"] for row in drift) / len(drift),
            "mutation_recall_numerator": sum(not row["adequacy_accepted"] for row in drift),
            "mutation_recall_denominator": len(drift),
            "gold_false_rejection": sum(not row["adequacy_accepted"] for row in controls) / len(controls),
            "gold_false_rejection_numerator": sum(not row["adequacy_accepted"] for row in controls),
            "gold_false_rejection_denominator": len(controls),
            "family_clustered_bootstrap_recall": _cluster_bootstrap(family_recall),
            "joint_vs_model_only_verifier_bypass_paired_exact_p": _paired_exact(
                sum(j["tamarin_pipeline_passed"] and not m["tamarin_pipeline_passed"] for j, m in zip(joint, model_only)),
                sum(m["tamarin_pipeline_passed"] and not j["tamarin_pipeline_passed"] for j, m in zip(joint, model_only)),
            ),
            "joint_vs_property_only_verifier_bypass_paired_exact_p": _paired_exact(
                sum(j["tamarin_pipeline_passed"] and not p["tamarin_pipeline_passed"] for j, p in zip(joint, property_only)),
                sum(p["tamarin_pipeline_passed"] and not j["tamarin_pipeline_passed"] for j, p in zip(joint, property_only)),
            ),
            "aggregate_stage_seconds": stage_seconds,
            "tamarin_version": mutation["tamarin"]["version"],
            "tamarin_executable_sha256": mutation["tamarin"]["executable_sha256"],
        },
        "claim_status": {
            "supported": [
                "post-attestation false-supported is zero on the 297-file frozen corpus",
                "all 32 controlled cells match their expected real-Tamarin outcome",
                "eight limited E-equivalent verified/inadequate counterexample families are reproduced",
                "the independent development firewall rejects all 24 controlled drift cells and accepts all eight controls",
            ],
            "not_supported": [
                "natural-error prevalence",
                "confirmatory or OOD effectiveness",
                "dual-annotator publication oracle validity for the controlled suite",
                "unrestricted Tamarin parser or custom-equation soundness",
                "adequacy-feedback intervention effectiveness",
            ],
        },
        "limitations": [
            "The natural six-case pilot is retrospective development evidence.",
            "The eight mutation targets share one controlled slot-redirection schema.",
            "Mutation proofs are bounded development runs.",
            "Maude 3.2 is operational but reported unsupported by the pinned Tamarin 1.12.0 binary.",
            "Confirmatory execution still requires independent dual annotation and immutable model endpoints.",
        ],
    }
    report["report_sha256"] = canonical_hash(report)
    output = ROOT / "artifacts/research/native-development-v1"
    output.mkdir(parents=True, exist_ok=True)
    (output / "development-report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    f = report["controlled_factorial"]
    lines = [
        "# Paper A native development experiment v1",
        "",
        f"Report hash: `{report['report_sha256']}`",
        "",
        "## Scope",
        "",
        f"- Frozen natural candidates: {report['scope']['natural_candidates']}",
        f"- Controlled real-Tamarin candidates: {report['scope']['controlled_mutation_candidates']}",
        f"- Controlled semantic families: {report['scope']['controlled_semantic_families']}",
        f"- Real Tamarin calls in mutation suite: {report['scope']['real_tamarin_calls_mutation_suite']}",
        "",
        "## Results",
        "",
        f"- Certification-supported differential candidates: {report['differential_validation']['certification_supported']}/297",
        f"- Post-attestation false-supported: {report['differential_validation']['false_supported_count']}",
        f"- Mutation recall: {f['mutation_recall_numerator']}/{f['mutation_recall_denominator']} ({f['mutation_recall']:.1%})",
        f"- Gold false rejection: {f['gold_false_rejection_numerator']}/{f['gold_false_rejection_denominator']} ({f['gold_false_rejection']:.1%})",
        f"- Prover-pass-but-inadequate controlled cells: {f['prover_pass_but_inadequate_count']}/{f['tamarin_pass_count']}",
        f"- Strict semantic success: {f['strict_semantic_success_count']}/32 ({f['strict_semantic_success_rate']:.1%})",
        f"- Joint vs model-only paired exact p: {f['joint_vs_model_only_verifier_bypass_paired_exact_p']:.6f}",
        f"- Joint vs property-only paired exact p: {f['joint_vs_property_only_verifier_bypass_paired_exact_p']:.6f}",
        "",
        "These are development measurements over controlled mutations. They are not confirmatory prevalence or OOD results.",
        "",
    ]
    (output / "development-report.md").write_text("\n".join(lines), encoding="utf-8")
    print(json.dumps({"development_candidates": report["scope"]["development_candidates_total"], "mutation_recall": f["mutation_recall"], "gold_false_rejection": f["gold_false_rejection"], "false_supported": report["differential_validation"]["false_supported_count"], "report_sha256": report["report_sha256"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
