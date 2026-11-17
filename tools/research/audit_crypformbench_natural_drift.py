"""Retrospective semantic-drift audit of persisted CrypFormBench generations.

This never calls an LLM.  It combines immutable natural-language tasks,
persisted generated Tamarin candidates, real Tamarin replay logs, and
independently authored reference models.  The audit is retrospective and is
therefore reported separately from confirmatory candidate-blind evaluation.
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
from typing import Any

from sylph_tr.rag.model_catalog import SourceModel, classify_model
from sylph_tr.rag.paper_aligned import SourceSpec
from sylph_tr.adequacy.api import requirement_contract
from sylph_tr.adequacy.legacy import assess_tamarin_source_adequacy


ROOT = Path(__file__).resolve().parents[2]
DATASET = ROOT / "benchmark/upstream/datasets/generation/spthy_datasets_data_eng_100.json"
CLAUDE_DIR = ROOT / "benchmark/reproduction/tamarin/claude_generation"
CLAUDE_VERIFICATION = CLAUDE_DIR / "verification/per_file.jsonl"
DEEPSEEK_DIR = ROOT / "benchmark/reproduction/evaluation/current_rag_ab/candidates"
DEEPSEEK_VERIFICATION = ROOT / "benchmark/reproduction/evaluation/current_rag_ab/verification/per_file.jsonl"
DEEPSEEK_MANIFEST = ROOT / "benchmark/reproduction/evaluation/current_rag_ab/generation_manifest.json"
LEMMA_RESULT = re.compile(
    r"(?m)^\s*([A-Za-z][A-Za-z0-9_]*)\s+\((all-traces|exists-trace)\):\s*(verified|falsified)\b"
)


def _sha_bytes(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _candidate_basename(filename: str) -> str:
    stem = re.sub(r"^(?:baseline|rag)__\d+__", "", filename)
    stem = re.sub(r"^\d+_", "", stem)
    return stem


def _classify(path: Path, *, family: str, quality: str) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8", errors="replace")
    spec = SourceSpec(
        path=path.parent,
        source_tier="benchmark",
        source_family=family,
        source_url="",
        license_id="GPL-3.0",
        quality=quality,
    )
    model, _ = classify_model(
        SourceModel(
            path=path.resolve(),
            relative_path=path.relative_to(ROOT).as_posix(),
            spec=spec,
            text=text,
            source_sha256=hashlib.sha256(text.encode("utf-8")).hexdigest(),
            aliases=(),
        )
    )
    return model


def _reference_index() -> dict[str, Path]:
    roots = [
        ROOT / "knowledge_base/sources/tamarin-prover-official",
        ROOT / "third_party/tamarin-book",
    ]
    index: dict[str, Path] = {}
    for root in roots:
        if not root.is_dir():
            continue
        for path in sorted(root.rglob("*.spthy")):
            index.setdefault(path.name.lower(), path)
    return index


def _description_evidence(text: str) -> list[str]:
    compact = re.sub(r"\s+", " ", text)
    sentences = re.split(r"(?<=[.!?])\s+", compact)
    selected = [
        sentence.strip()
        for sentence in sentences
        if re.search(r"(?i)\b(goal|success|successful|complete|verification|verify|reachable|execution)\b", sentence)
    ]
    return selected[:3]


def _audit_row(
    *,
    provider: str,
    verifier_row: dict[str, Any],
    candidate_dir: Path,
    descriptions: dict[str, dict[str, Any]],
    references: dict[str, Path],
) -> dict[str, Any]:
    filename = str(verifier_row["file"])
    path = candidate_dir / filename
    basename = _candidate_basename(filename)
    description = descriptions.get(basename.lower())
    lemma_results = {
        name: {"quantifier": quantifier, "verdict": verdict}
        for name, quantifier, verdict in LEMMA_RESULT.findall(str(verifier_row.get("stdout_tail") or ""))
    }
    analyzed = verifier_row.get("status") == "analyzed"
    model = _classify(path, family="crypformbench_generated", quality="generated_candidate") if analyzed else None
    lemmas = model["structure"]["lemmas"] if model else []
    all_trace_verdicts = [row for row in lemma_results.values() if row["quantifier"] == "all-traces"]
    witness_verdicts = [row for row in lemma_results.values() if row["quantifier"] == "exists-trace"]
    all_generated_lemmas_verified = bool(lemma_results) and all(row["verdict"] == "verified" for row in lemma_results.values())
    verified_security = any(row["verdict"] == "verified" for row in all_trace_verdicts)
    positive_trace_verified = any(row["verdict"] == "verified" for row in witness_verdicts)
    positive_trace_falsified = any(row["verdict"] == "falsified" for row in witness_verdicts)
    no_positive_trace_lemma = analyzed and not any(lemma["trace_quantifier"] == "exists-trace" for lemma in lemmas)
    unresolved = model["dependencies"]["unresolved_lemma_action_facts"] if model else []
    emitted_actions = model["dependencies"]["action_facts"] if model else []

    reference_path = references.get(basename.lower())
    reference_model = _classify(reference_path, family="independent_reference", quality="reference") if analyzed and reference_path else None
    reference_actions = reference_model["dependencies"]["action_facts"] if reference_model else []
    exact_action_recall = (
        len(set(reference_actions) & set(emitted_actions)) / len(reference_actions)
        if reference_actions
        else None
    )
    requirement_text = str(description.get("logic") or "") if description else ""
    evidence = _description_evidence(requirement_text)
    requirement_asserts_success = bool(evidence)
    source_certificate = None
    if analyzed and requirement_text:
        contract = requirement_contract(
            contract_id=f"retrospective-crypformbench-{provider}-{basename}",
            protocol_id=Path(basename).stem,
            requirement_text=requirement_text,
            obligations=[
                {
                    "id": "all_lemma_events_have_rule_action_producers",
                    "kind": "tamarin_action_producer_coverage",
                },
                {
                    "id": "verified_positive_protocol_trace",
                    "kind": "tamarin_positive_trace",
                    "require_verified": True,
                },
            ],
            independence_level="structural_only",
            # The generic obligations predate this audit, but this concrete
            # contract was instantiated after candidates existed.
            candidate_model_access=True,
        )
        source_certificate = assess_tamarin_source_adequacy(
            path.read_text(encoding="utf-8", errors="replace"),
            contract,
            verifier_results=lemma_results,
            reference_source=reference_path.read_text(encoding="utf-8", errors="replace") if reference_path else None,
            candidate_label=filename,
            reference_label=reference_path.name if reference_path else "reference.spthy",
        )
    strong_verified_drift = bool(
        all_generated_lemmas_verified
        and no_positive_trace_lemma
        and unresolved
        and not emitted_actions
        and reference_actions
        and requirement_asserts_success
    )
    return {
        "provider": provider,
        "candidate": path.relative_to(ROOT).as_posix(),
        "candidate_sha256": _sha_bytes(path),
        "task_file": description.get("file") if description else None,
        "description_sha256": hashlib.sha256(requirement_text.encode("utf-8")).hexdigest() if requirement_text else None,
        "verifier_status": verifier_row.get("status"),
        "lemma_results": lemma_results,
        "all_generated_lemmas_verified": all_generated_lemmas_verified,
        "verified_security_lemma": verified_security,
        "positive_trace_verified": positive_trace_verified,
        "positive_trace_falsified": positive_trace_falsified,
        "no_positive_trace_lemma": no_positive_trace_lemma,
        "emitted_action_facts": emitted_actions,
        "unresolved_lemma_action_facts": unresolved,
        "reference": reference_path.relative_to(ROOT).as_posix() if reference_path else None,
        "reference_sha256": _sha_bytes(reference_path) if reference_path else None,
        "reference_action_facts": reference_actions,
        "exact_reference_action_recall": exact_action_recall,
        "requirement_success_evidence": evidence,
        "source_adequacy_certificate": {
            "adequacy_passed": source_certificate["adequacy_passed"],
            "publication_eligible": source_certificate["publication_eligible"],
            "failed_obligation_ids": source_certificate["failed_obligation_ids"],
            "certificate_sha256": source_certificate["certificate_sha256"],
            "obligations": source_certificate["obligations"],
        } if source_certificate else None,
        "retrospective_strong_verified_drift": strong_verified_drift,
        "vacuity_risk": bool(verified_security and (positive_trace_falsified or no_positive_trace_lemma)),
    }


def run() -> dict[str, Any]:
    dataset = json.loads(DATASET.read_text(encoding="utf-8"))
    descriptions = {Path(str(row["file"])).name.lower(): row for row in dataset}
    references = _reference_index()
    specs = [
        ("upstream_claude_generation_unversioned", CLAUDE_VERIFICATION, CLAUDE_DIR),
        ("deepseek-chat_baseline_or_rag", DEEPSEEK_VERIFICATION, DEEPSEEK_DIR),
    ]
    rows = []
    provider_totals: dict[str, dict[str, int]] = {}
    for provider, verifier_path, candidate_dir in specs:
        selected = _read_jsonl(verifier_path)
        provider_rows = [
            _audit_row(
                provider=provider,
                verifier_row=row,
                candidate_dir=candidate_dir,
                descriptions=descriptions,
                references=references,
            )
            for row in selected
        ]
        rows.extend(provider_rows)
        provider_totals[provider] = {
            "persisted_candidates": len(provider_rows),
            "analyzed": sum(row["verifier_status"] == "analyzed" for row in provider_rows),
            "all_generated_lemmas_verified": sum(row["all_generated_lemmas_verified"] for row in provider_rows),
            "vacuity_risk": sum(row["vacuity_risk"] for row in provider_rows),
            "retrospective_strong_verified_drift": sum(row["retrospective_strong_verified_drift"] for row in provider_rows),
            "source_adequacy_rejected": sum(
                row["source_adequacy_certificate"] is not None
                and not row["source_adequacy_certificate"]["adequacy_passed"]
                for row in provider_rows
            ),
        }
    deepseek_manifest = json.loads(DEEPSEEK_MANIFEST.read_text(encoding="utf-8"))
    status_counts = Counter(row["verifier_status"] for row in rows)
    report = {
        "schema_version": "sylph-tr.crypformbench-natural-drift-audit/1.0",
        "scope": "retrospective persisted natural generations; not candidate-blind confirmatory evaluation",
        "inputs": {
            "dataset": DATASET.relative_to(ROOT).as_posix(),
            "dataset_sha256": _sha_bytes(DATASET),
            "claude_verification_sha256": _sha_bytes(CLAUDE_VERIFICATION),
            "deepseek_verification_sha256": _sha_bytes(DEEPSEEK_VERIFICATION),
            "deepseek_model": deepseek_manifest.get("model"),
            "deepseek_scheduled_generations": deepseek_manifest.get("scheduled_generations"),
            "deepseek_failed_generations": deepseek_manifest.get("failed_generations"),
        },
        "summary": {
            "persisted_candidates": len(rows),
            "verifier_status": dict(sorted(status_counts.items())),
            "analyzed": sum(row["verifier_status"] == "analyzed" for row in rows),
            "all_generated_lemmas_verified": sum(row["all_generated_lemmas_verified"] for row in rows),
            "verified_security_with_failed_or_missing_positive_trace": sum(row["vacuity_risk"] for row in rows),
            "retrospective_strong_verified_drift": sum(row["retrospective_strong_verified_drift"] for row in rows),
            "source_adequacy_rejected_among_analyzed": sum(
                row["source_adequacy_certificate"] is not None
                and not row["source_adequacy_certificate"]["adequacy_passed"]
                for row in rows
            ),
        },
        "by_provider": provider_totals,
        "analyzed_rows": [row for row in rows if row["verifier_status"] == "analyzed"],
        "limitations": [
            "The audit was designed after candidates existed and is not a candidate-blind prevalence estimate.",
            "The upstream Claude model version and decoding parameters are not available in the replay bundle.",
            "Exact action-name recall is descriptive because semantics-preserving renaming is possible.",
            "The strong case requires independent reference actions, explicit requirement success evidence, no candidate action emissions, unresolved lemma events, no positive trace lemma, and all generated lemmas verified.",
        ],
    }
    report["report_sha256"] = hashlib.sha256(
        json.dumps(report, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return report


def render_markdown(report: dict[str, Any]) -> str:
    summary = report["summary"]
    strong = [row for row in report["analyzed_rows"] if row["retrospective_strong_verified_drift"]]
    lines = [
        "# Retrospective natural-generation semantic-drift audit",
        "",
        "> This is historical candidate-informed evidence, not a frozen candidate-blind prevalence estimate.",
        "",
        f"- Persisted candidates: {summary['persisted_candidates']}",
        f"- Completed real Tamarin analysis: {summary['analyzed']}",
        f"- All generated lemmas verified: {summary['all_generated_lemmas_verified']}",
        f"- Verified security lemma with missing/falsified positive trace: {summary['verified_security_with_failed_or_missing_positive_trace']}",
        f"- Strong retrospective verified-drift cases: {summary['retrospective_strong_verified_drift']}",
        f"- Raw-source adequacy certificate rejected: {summary['source_adequacy_rejected_among_analyzed']} / {summary['analyzed']} analyzed candidates",
        "",
        "## Strong case",
        "",
    ]
    for row in strong:
        lines.extend(
            [
                f"### `{Path(row['candidate']).name}`",
                "",
                "All generated lemmas are verified, but the candidate emits no action facts, has no exists-trace lemma, and every lemma event is unresolved. The independent reference emits "
                + ", ".join(f"`{name}`" for name in row["reference_action_facts"])
                + ".",
                "",
                f"Candidate: `{row['candidate']}`  ",
                f"Reference: `{row['reference']}`  ",
                f"Unresolved lemma events: {', '.join(row['unresolved_lemma_action_facts'])}",
                "",
                "Requirement evidence:",
                "",
                *[f"> {sentence}" for sentence in row["requirement_success_evidence"]],
                "",
            ]
        )
    lines.extend(
        [
            "## Interpretation",
            "",
            "The strong case is a natural instance of correlated event-channel drift: protocol progress is encoded only as state facts in rule conclusions while generated lemmas refer to the same vocabulary as trace actions. Tamarin proves the universal implications because their action antecedents are unreachable. A positive-trace and action-producer adequacy contract rejects it.",
            "",
            f"Report hash: `{report['report_sha256']}`",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-json", type=Path, default=ROOT / "artifacts/research/crypformbench-natural-drift-retrospective-v1.json")
    parser.add_argument("--output-markdown", type=Path, default=ROOT / "artifacts/research/crypformbench-natural-drift-retrospective-v1.md")
    args = parser.parse_args()
    report = run()
    args.output_json.parent.mkdir(parents=True, exist_ok=True)
    args.output_json.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    args.output_markdown.write_text(render_markdown(report), encoding="utf-8")
    print(json.dumps(report["summary"], ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
