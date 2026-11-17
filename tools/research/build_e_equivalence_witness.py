"""Materialize and hash-bind the Paper A E-equivalence witness family."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
from typing import Any

from sylph_tr.adequacy import (
    assess_semantic_adequacy,
    correlated_same_type_binding_witness,
    e_equivalent,
    endogenous_observation,
)
from sylph_tr.generation import compile_protocol_dsl, protocol_dsl_hash


ROOT = Path(__file__).resolve().parents[2]
LEMMA_RESULT = re.compile(
    r"(?m)^\s*([A-Za-z][A-Za-z0-9_]*)\s+\((?:exists-trace|all-traces)\):\s*"
    r"(verified|falsified)\b"
)
TAMARIN_VERSION = re.compile(r"tamarin-prover\s+([0-9]+(?:\.[0-9]+)+)")


def _sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _sha256_file(path: Path) -> str:
    return _sha256_bytes(path.read_bytes())


def _read_verifier_log(path: Path) -> dict[str, Any]:
    raw = path.read_bytes()
    text = raw.decode("utf-8", errors="replace")
    versions = TAMARIN_VERSION.findall(text)
    verdicts = {name: verdict for name, verdict in LEMMA_RESULT.findall(text)}
    return {
        "path": path.name,
        "sha256": _sha256_bytes(raw),
        "tamarin_version": versions[0] if versions else None,
        "lemma_verdicts": dict(sorted(verdicts.items())),
        "all_lemmas_verified": bool(verdicts)
        and all(verdict == "verified" for verdict in verdicts.values()),
    }


def build(*, gold_log: Path, drift_log: Path) -> dict[str, Any]:
    witness = correlated_same_type_binding_witness()
    contract = witness["requirement_contract"]
    gold_dsl = witness["adequate_artifact"]
    drift_dsl = witness["drifted_artifact"]
    gold_compiled = compile_protocol_dsl(gold_dsl)
    drift_compiled = compile_protocol_dsl(drift_dsl)
    gold_verifier = _read_verifier_log(gold_log)
    drift_verifier = _read_verifier_log(drift_log)
    gold_summary = {
        "tamarin_version": gold_verifier["tamarin_version"],
        "lemma_verdicts": gold_verifier["lemma_verdicts"],
    }
    drift_summary = {
        "tamarin_version": drift_verifier["tamarin_version"],
        "lemma_verdicts": drift_verifier["lemma_verdicts"],
    }
    gold_observation = endogenous_observation(gold_dsl, gold_summary)
    drift_observation = endogenous_observation(drift_dsl, drift_summary)
    gold_certificate = assess_semantic_adequacy(gold_dsl, contract)
    drift_certificate = assess_semantic_adequacy(drift_dsl, contract)
    report = {
        "schema_version": "sylph-tr.paper-a.e-witness-artifact/1.0",
        "scope": (
            "Existential development witness for the declared E abstraction; "
            "not a prevalence estimate or a claim about every internal gate."
        ),
        "mutation": witness["mutation"],
        "contract_sha256": gold_certificate["contract_sha256"],
        "adequate": {
            "protocol_dsl_sha256": protocol_dsl_hash(gold_dsl),
            "model_sha256": gold_compiled["model_sha256"],
            "tamarin_source_sha256": _sha256_bytes(
                gold_compiled["model_spthy"].encode("utf-8")
            ),
            "verifier": gold_verifier,
            "observation": gold_observation,
            "adequacy_passed": gold_certificate["adequacy_passed"],
            "certificate_sha256": gold_certificate["certificate_sha256"],
        },
        "drifted": {
            "protocol_dsl_sha256": protocol_dsl_hash(drift_dsl),
            "model_sha256": drift_compiled["model_sha256"],
            "tamarin_source_sha256": _sha256_bytes(
                drift_compiled["model_spthy"].encode("utf-8")
            ),
            "verifier": drift_verifier,
            "observation": drift_observation,
            "adequacy_passed": drift_certificate["adequacy_passed"],
            "failed_obligation_ids": drift_certificate["failed_obligation_ids"],
            "certificate_sha256": drift_certificate["certificate_sha256"],
        },
        "claims": {
            "both_verifier_successful": bool(
                gold_verifier["all_lemmas_verified"]
                and drift_verifier["all_lemmas_verified"]
            ),
            "e_equivalent": e_equivalent(gold_observation, drift_observation),
            "adequacy_different": (
                gold_certificate["adequacy_passed"]
                != drift_certificate["adequacy_passed"]
            ),
        },
    }
    report["artifact_sha256"] = protocol_dsl_hash(report)
    report["materialized_sources"] = {
        "adequate": gold_compiled["model_spthy"],
        "drifted": drift_compiled["model_spthy"],
    }
    return report


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--gold-log", type=Path, required=True)
    parser.add_argument("--drift-log", type=Path, required=True)
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=ROOT / "artifacts/research/e-equivalence-witness-v1",
    )
    args = parser.parse_args()
    report = build(
        gold_log=args.gold_log.resolve(), drift_log=args.drift_log.resolve()
    )
    output = args.output_dir.resolve()
    output.mkdir(parents=True, exist_ok=True)
    sources = report.pop("materialized_sources")
    (output / "adequate.spthy").write_text(
        sources["adequate"], encoding="utf-8", newline="\n"
    )
    (output / "drifted.spthy").write_text(
        sources["drifted"], encoding="utf-8", newline="\n"
    )
    (output / "artifact.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    source_paths = [
        "src/sylph_tr/adequacy/certificate.py",
        "src/sylph_tr/adequacy/contracts.py",
        "src/sylph_tr/adequacy/mutations.py",
        "src/sylph_tr/adequacy/observations.py",
        "src/sylph_tr/adequacy/witnesses.py",
        "src/sylph_tr/generation/protocol_dsl.py",
        "src/sylph_tr/generation/tamarin_ast.py",
        "tools/research/build_e_equivalence_witness.py",
        "tests/test_semantic_adequacy.py",
        "docs/research/formal-results.md",
    ]
    generated_paths = [
        "adequate.spthy",
        "drifted.spthy",
        "adequate-tamarin.log",
        "drifted-tamarin.log",
        "artifact.json",
    ]
    extraction = json.loads(
        (ROOT / "extraction-baseline-manifest.json").read_text(encoding="utf-8")
    )
    manifest = {
        "schema_version": "sylph-tr.paper-a.e-witness-manifest/1.0",
        "source_repository": extraction.get("source_repository"),
        "source_commit_at_extraction": extraction.get("source_commit"),
        "source_files": {
            relative: _sha256_file(ROOT / relative) for relative in source_paths
        },
        "generated_files": {
            relative: _sha256_file(output / relative)
            for relative in generated_paths
        },
        "claims": report["claims"],
        "artifact_sha256": report["artifact_sha256"],
    }
    (output / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(json.dumps(report["claims"], ensure_ascii=False, indent=2))
    return 0 if all(report["claims"].values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
