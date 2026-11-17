"""Build the preregistered Paper-A main-experiment report package.

The builder deliberately stops before confirmatory candidate generation unless
the external, candidate-blind oracle has been completed.  It nevertheless
freezes the public 160-requirement corpus, creates two independently ordered
annotation packets, records every scheduled model/seed cell, and packages all
currently available *development* evidence without relabelling it as a
confirmatory result.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import random
import shutil
import zipfile
from typing import Any, Iterable

from sylph_tr.adequacy.annotation import make_blind_annotation_packet


ROOT = Path(__file__).resolve().parents[2]
SCHEMA = "sylph-tr.paper-a-main-experiment-package/1.0"
DESIGN_SEED = 20260824
GENERATION_SEEDS = (20260831, 20260907, 20260914)
MODEL_SLOTS = (
    "frontier_proprietary",
    "strong_open_weight",
    "code_formal_specialist",
    "production_model",
)


FAMILIES: tuple[dict[str, str], ...] = (
    {
        "id": "symmetric_authenticated_transport",
        "split": "development",
        "protocol": "Authenticated symmetric transport",
        "mechanism": "a pre-shared authenticated-encryption key",
        "flow": "Alice sends one protected application message to Bob",
        "secret": "the Alice--Bob channel key",
    },
    {
        "id": "signature_authenticated_transport",
        "split": "development",
        "protocol": "Signature-authenticated transport",
        "mechanism": "Alice's long-term signing key and Bob's verified copy of Alice's public key",
        "flow": "Alice signs the application message and Bob verifies it",
        "secret": "Alice's signing key",
    },
    {
        "id": "public_key_confidential_transport",
        "split": "test",
        "protocol": "Hybrid public-key confidential transport",
        "mechanism": "Bob's public encryption key plus Alice's signing key",
        "flow": "Alice signs the context and payload, then encrypts them for Bob",
        "secret": "Bob's decryption key",
    },
    {
        "id": "challenge_response",
        "split": "test",
        "protocol": "Keyed challenge--response",
        "mechanism": "a pre-shared MAC key",
        "flow": "Alice issues a challenge and Bob returns a keyed response",
        "secret": "the Alice--Bob MAC key",
    },
    {
        "id": "authenticated_diffie_hellman",
        "split": "test",
        "protocol": "Authenticated ephemeral Diffie--Hellman",
        "mechanism": "signatures over both identities and both ephemeral shares",
        "flow": "Alice and Bob exchange signed ephemeral shares and derive a session key",
        "secret": "the relevant party's long-term signing key",
    },
    {
        "id": "compromise_scoped_secrecy",
        "split": "test",
        "protocol": "Compromise-scoped confidential delivery",
        "mechanism": "recipient public-key encryption with an explicit reveal event",
        "flow": "Alice encrypts a fresh secret for Bob and Bob decrypts it",
        "secret": "Bob's decryption key",
    },
    {
        "id": "three_party_key_distribution",
        "split": "test",
        "protocol": "Three-party ticket-based key distribution",
        "mechanism": "long-term client--server keys and a server-issued session ticket",
        "flow": "a trusted server distributes one fresh session key to Alice and Bob",
        "secret": "the compromised client's long-term server key",
    },
    {
        "id": "replay_resistant_channel",
        "split": "test",
        "protocol": "Replay-resistant stateful channel",
        "mechanism": "a channel key and monotonic sequence state",
        "flow": "Alice authenticates a sequenced message and Bob advances receive state once",
        "secret": "the channel authentication key",
    },
    {
        "id": "stateful_symmetric_ratchet",
        "split": "ood",
        "protocol": "Stateful symmetric-key ratchet",
        "mechanism": "per-message chain-key evolution with key erasure",
        "flow": "Alice ratchets before sending and Bob ratchets after accepting the same message",
        "secret": "the current ratchet chain key",
    },
    {
        "id": "dynamic_group_key_protocol",
        "split": "ood",
        "protocol": "Dynamic group rekey protocol",
        "mechanism": "epoch-bound membership credentials and controller-authenticated rekey messages",
        "flow": "a controller advances the group epoch and distributes a fresh group key to current members",
        "secret": "the current epoch group key or a current member's rekey credential",
    },
)


def _canonical(value: Any) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def _hash_value(value: Any) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(
        json.dumps(value, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    os.replace(temporary, path)


def _write_text(path: Path, value: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(value, encoding="utf-8", newline="\n")
    os.replace(temporary, path)


def _variant_axes(index: int) -> dict[str, str]:
    return {
        "agreement": "injective agreement" if index & 1 else "non-injective agreement",
        "data": "payload M and application context C" if index & 2 else "payload M",
        "session": (
            "both fresh contributions and the resulting session or epoch identifier"
            if index & 4
            else "the initiator's fresh challenge or session identifier"
        ),
        "compromise": (
            "the named relevant long-term secret is revealed before the accepting event"
            if index & 8
            else "no long-term-secret reveal exception is permitted"
        ),
    }


def _requirement(family: dict[str, str], index: int) -> dict[str, Any]:
    axes = _variant_axes(index)
    case_id = f"{family['id']}--v{index + 1:02d}"
    exception = (
        f"The security claim may be exempted only when {axes['compromise']}; "
        "reveals of unrelated principals, unrelated keys, or reveals after acceptance are not exceptions."
        if index & 8
        else "The security claim has no compromise exception in this requirement."
    )
    freshness = (
        "Acceptance must be one-to-one and replay resistant: every acceptance has a unique earlier matching run, and the accepted freshness values originate before that acceptance."
        if index & 1
        else "Every acceptance must have an earlier matching honest run; duplicate acceptances are outside the required claim."
    )
    requirement_text = (
        f"{family['protocol']}. {family['flow']} using {family['mechanism']}. "
        f"At acceptance, the receiver must obtain {axes['agreement']} with the intended peer on "
        f"{axes['data']} and on {axes['session']}. {freshness} "
        f"The protected payload must not become attacker-known under the declared symbolic threat model. "
        f"{exception} The model must include at least one complete honest execution reaching acceptance."
    )
    security_goals = [
        f"{axes['agreement']} on {axes['data']}",
        f"Bind acceptance to {axes['session']}",
        "Exclude attacker knowledge of the protected payload within the stated compromise boundary",
        "Demonstrate a complete honest acceptance trace",
    ]
    return {
        "case_id": case_id,
        "protocol_id": family["protocol"],
        "family": family["id"],
        "split": family["split"],
        "variant": index + 1,
        "design_axes": axes,
        "input_packet": {
            "natural_language": requirement_text,
            "threat_model": (
                "Active Dolev--Yao network attacker controlling delivery, replay, interleaving, "
                "and message construction, with only the explicitly stated reveal boundary."
            ),
            "security_goals": security_goals,
            "modeling_notes": (
                "Use native Tamarin syntax; make progress, acceptance, freshness, session, and reveal events explicit."
            ),
        },
    }


def build_corpus() -> list[dict[str, Any]]:
    rows = [_requirement(family, index) for family in FAMILIES for index in range(16)]
    if len(rows) != 160 or len({row["case_id"] for row in rows}) != 160:
        raise AssertionError("the frozen corpus must contain 160 unique requirements")
    family_splits: dict[str, set[str]] = {}
    for row in rows:
        family_splits.setdefault(row["family"], set()).add(row["split"])
    if any(len(splits) != 1 for splits in family_splits.values()):
        raise AssertionError("complete protocol families must be held out")
    return rows


def _packet_index(
    rows: list[dict[str, Any]], output: Path, *, annotator: str, seed: int
) -> list[dict[str, str]]:
    order = list(rows)
    random.Random(seed).shuffle(order)
    index: list[dict[str, str]] = []
    packet_dir = output / "annotation" / f"annotator-{annotator}" / "packets"
    for position, row in enumerate(order, start=1):
        packet = make_blind_annotation_packet(
            packet_id=f"paper-a-main-v1-{row['case_id']}",
            protocol_id=row["protocol_id"],
            split=row["split"],
            requirement_text=row["input_packet"]["natural_language"],
        )
        blinded_id = f"{annotator.upper()}-{position:03d}"
        target = packet_dir / f"{blinded_id}.packet.json"
        _write_json(target, packet)
        index.append(
            {
                "blinded_id": blinded_id,
                "packet_id": packet["packet_id"],
                "packet_sha256": packet["packet_sha256"],
                "path": str(target.relative_to(output)).replace("\\", "/"),
            }
        )
    _write_json(output / "annotation" / f"annotator-{annotator}" / "packet-index.json", index)
    return index


def _pilot_evidence() -> dict[str, Any]:
    pilot_path = ROOT / "artifacts/research/paper-a-native-adequacy-pilot-v1/RUN-REPORT.json"
    factorial_path = ROOT / "artifacts/research/paper-a-native-factorial-v1/FACTORIAL-SUMMARY.json"
    lean_path = ROOT / "formal/semantic_adequacy/artifact/results/native-pilot-verification.json"
    required = (pilot_path, factorial_path, lean_path)
    missing = [str(path) for path in required if not path.is_file()]
    if missing:
        return {"available": False, "missing": missing}
    pilot = json.loads(pilot_path.read_text(encoding="utf-8"))
    factorial = json.loads(factorial_path.read_text(encoding="utf-8"))
    lean = json.loads(lean_path.read_text(encoding="utf-8"))
    return {
        "available": True,
        "scope": "development_only_not_confirmatory",
        "baseline": pilot["baseline"],
        "factorial": {
            "cells": factorial["cells"],
            "e_equivalent": factorial["e_equivalent"],
            "adequacy_different": factorial["adequacy_different"],
            "counterexample_established": factorial["counterexample_established"],
            "limitations": factorial["limitations"],
        },
        "formal_verification": pilot["formal_verification"],
        "tests": pilot["tests"],
        "source_hashes": {
            "pilot_report_sha256": _hash_file(pilot_path),
            "factorial_report_sha256": _hash_file(factorial_path),
            "lean_audit_sha256": _hash_file(lean_path),
        },
        "lean_audit_summary": {
            key: lean.get(key)
            for key in ("schema_version", "status", "summary", "audit_sha256")
            if key in lean
        },
    }


def _svg_outcomes(path: Path, pilot: dict[str, Any]) -> None:
    adequacy = pilot.get("baseline", {}).get("adequacy", {}) if pilot.get("available") else {}
    values = [("PASS", adequacy.get("pass", 0), "#20735c"), ("FAIL", adequacy.get("fail", 0), "#b64b3b"), ("UNKNOWN", adequacy.get("unknown", 0), "#8a6d3b")]
    bars = []
    for idx, (label, value, color) in enumerate(values):
        x = 110 + idx * 190
        height = int(value) * 55
        y = 330 - height
        bars.append(f'<rect x="{x}" y="{y}" width="110" height="{height}" fill="{color}" rx="6"/>')
        bars.append(f'<text x="{x + 55}" y="{y - 12}" text-anchor="middle" font-size="28">{value}</text>')
        bars.append(f'<text x="{x + 55}" y="370" text-anchor="middle" font-size="20">{label}</text>')
    svg = "\n".join([
        '<svg xmlns="http://www.w3.org/2000/svg" width="720" height="430" viewBox="0 0 720 430">',
        '<rect width="720" height="430" fill="white"/>',
        '<text x="360" y="42" text-anchor="middle" font-size="26" font-family="Arial">Development-only native adequacy outcomes (n=6)</text>',
        '<text x="360" y="72" text-anchor="middle" font-size="15" font-family="Arial" fill="#555">Not a confirmatory prevalence estimate</text>',
        '<line x1="70" y1="330" x2="650" y2="330" stroke="#333" stroke-width="2"/>',
        *bars,
        '</svg>',
    ])
    _write_text(path, svg + "\n")


def _svg_factorial(path: Path, pilot: dict[str, Any]) -> None:
    by_cell = {row["cell"]: row for row in pilot.get("factorial", {}).get("cells", [])}
    cells = [("control", 80, 100), ("property-only", 390, 100), ("model-only", 80, 250), ("joint", 390, 250)]
    nodes = []
    for name, x, y in cells:
        row = by_cell.get(name, {})
        verifier = "PASS" if row.get("tamarin_pipeline_passed") else "FAIL"
        adequacy = str(row.get("adequacy_verdict", "not run")).upper()
        color = "#20735c" if verifier == "PASS" and adequacy == "PASS" else ("#b64b3b" if verifier == "PASS" and adequacy == "FAIL" else "#777")
        nodes.extend([
            f'<rect x="{x}" y="{y}" width="250" height="105" rx="10" fill="#f8f8f8" stroke="{color}" stroke-width="4"/>',
            f'<text x="{x + 125}" y="{y + 30}" text-anchor="middle" font-size="20">{name}</text>',
            f'<text x="{x + 125}" y="{y + 60}" text-anchor="middle" font-size="16">Tamarin: {verifier}</text>',
            f'<text x="{x + 125}" y="{y + 84}" text-anchor="middle" font-size="16">Adequacy: {adequacy}</text>',
        ])
    svg = "\n".join([
        '<svg xmlns="http://www.w3.org/2000/svg" width="720" height="430" viewBox="0 0 720 430">',
        '<rect width="720" height="430" fill="white"/>',
        '<text x="360" y="42" text-anchor="middle" font-size="26" font-family="Arial">Real-Tamarin 2x2 mechanism witness</text>',
        '<text x="360" y="72" text-anchor="middle" font-size="15" font-family="Arial" fill="#555">One controlled mutation family; no population inference</text>',
        *nodes,
        '</svg>',
    ])
    _write_text(path, svg + "\n")


def _report(corpus: list[dict[str, Any]], pilot: dict[str, Any], readiness: dict[str, Any]) -> str:
    counts = {split: sum(row["split"] == split for row in corpus) for split in ("development", "test", "ood")}
    adequacy = pilot.get("baseline", {}).get("adequacy", {}) if pilot.get("available") else {}
    return f"""# Paper A main-experiment report package v1

Status: **design locked; confirmatory execution not unlocked**.  This report never treats missing human annotations or unavailable model calls as experimental outcomes.

## Executive result

The artifact now contains a fixed 160-requirement, ten-family corpus; complete-family development/test/OOD separation; two candidate-free annotation packet sets in independently randomized orders; a 1,920-candidate model/seed ledger; a 5,760-run three-condition schedule; and a preregistered analysis plan.  The confirmatory run correctly remains blocked because zero test/OOD requirements currently have replayable dual-annotator adjudication and fewer than four bulk model endpoints are configured.

The already executed native development pilot is included only as mechanism evidence: six of six frozen candidates passed the real Tamarin pipeline; contract-relative adequacy outcomes were {adequacy.get('pass', 0)} PASS, {adequacy.get('fail', 0)} FAIL, {adequacy.get('unknown', 0)} UNKNOWN, and {adequacy.get('provenance_error', 0)} PROVENANCE_ERROR.  Its contracts were structural-only, so the 4/6 failure count is **not** a natural-prevalence estimate.  The real-Tamarin 2x2 witness contains a verified control that passes adequacy and a verified joint mutant that fails adequacy while preserving the declared coarse observation E.  One witness establishes possibility, not frequency.

## Frozen population

| Split | Requirements | Complete families |
|---|---:|---:|
| development | {counts['development']} | 2 |
| test | {counts['test']} | 6 |
| OOD | {counts['ood']} | 2 |
| **total** | **160** | **10** |

Every family contains 16 semantically distinct requirement variants crossing agreement strength, data binding, session/freshness binding, and compromise-boundary policy.  Family names are not reused across splits.

Four model roles and three frozen generation seeds produce 160 x 4 x 3 = 1,920 frozen initial-candidate blocks.  Replaying each block under prover-only, detect-only, and adequacy-feedback conditions produces 5,760 planned condition runs with equal per-condition budgets.

## Confirmatory readiness

| Gate | Status | Evidence |
|---|---|---|
""" + "\n".join(
        f"| {gate['gate']} | {gate['status']} | {gate['evidence']} |"
        for gate in readiness["gates"]
    ) + """

The execution guard is intentionally fail closed.  `missing`, `unknown`, incomplete oracle evidence, and model-endpoint absence cannot be converted into PASS or silently dropped.

## Research-question status

| RQ | Confirmatory status | What is currently supported |
|---|---|---|
| RQ1 natural verified-but-inadequate prevalence | not run | denominator, inclusion policy, and estimator are frozen; the six-case pilot is not substituted |
| RQ2 joint versus unilateral escape | mechanism demonstrated | one real-Tamarin 2x2 counterexample; inferential mutation study remains scheduled |
| RQ3 T+, T-, B, X contribution | not run | ablation plan is frozen; no confirmatory recall or false-rejection estimate |
| RQ4 family/primitive/threat-model generalization | not run | two complete OOD families are frozen |
| RQ5 adequacy feedback and strict success | not run | paired initial-candidate and equal-budget intervention design is frozen |

## Statistical plan

The primary observational estimate is the proportion of all frozen initial candidates that pass Tamarin yet fail the adjudicated external contract.  Counts precede percentages; no candidate is removed after generation.  Uncertainty uses requirement-family clustered bootstrap intervals.  RQ2 uses paired exact tests within requirement/operator blocks.  RQ5 compares feedback with detect-only strict success using exact McNemar evidence and requirement-clustered bootstrap risk differences.  Secondary contrasts use Holm correction.  Development, retrospective, confirmatory, and OOD results remain separate.

## What can and cannot be claimed now

Supported now: the pipeline can bind native Tamarin evidence to a candidate-independent certificate; the specified coarse E admits an adequacy-different verified pair; unsupported states fail closed; and the main-study corpus and analysis are reproducibly frozen.

Not supported now: a population prevalence, a four-model comparison, natural-error coverage, an OOD generalization rate, an intervention effect, or publication-grade dual-human agreement.  Those fields intentionally remain `NOT_RUN` in the machine-readable claim matrix.

## Reproduction

1. Give `annotation/annotator-a` and `annotation/annotator-b` to two independent annotators who have no candidate access.
2. Submit and adjudicate with `tools/research/annotation_workflow.py`; preserve the complete evidence chain.
3. Pin immutable provider model/version identifiers for all four roles, then rebuild the confirmatory public/private design with `tools/research/build_semantic_feedback_experiment.py --confirmatory`.
4. Run `tools/research/run_semantic_feedback_main_experiment.py` without filtering failed initial candidates.
5. Recompute statistics from the result set and rebuild this package.  The preregistered outcomes and blocked cells must not be edited by hand.

See `PREREGISTRATION.md`, `RUN-READINESS.json`, `execution/candidate-ledger.jsonl`, `CLAIM-EVIDENCE.csv`, and `HASHES.json` for audit details.
"""


def _write_csv(path: Path, fieldnames: Iterable[str], rows: Iterable[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(fieldnames))
        writer.writeheader()
        writer.writerows(rows)


def _hash_manifest(output: Path) -> dict[str, Any]:
    rows = []
    for path in sorted(output.rglob("*")):
        if path.is_file() and path.name != "HASHES.json":
            rows.append(
                {
                    "path": str(path.relative_to(output)).replace("\\", "/"),
                    "bytes": path.stat().st_size,
                    "sha256": _hash_file(path),
                }
            )
    manifest = {"schema_version": "sylph-tr.file-hash-manifest/1.0", "files": rows}
    manifest["manifest_sha256"] = _hash_value(manifest)
    return manifest


def build(
    output: Path, zip_path: Path, *, verification_result: Path | None = None
) -> dict[str, Any]:
    if output.exists():
        shutil.rmtree(output)
    output.mkdir(parents=True)
    corpus = build_corpus()
    public_corpus = {
        "schema_version": SCHEMA,
        "status": "design_locked_oracle_pending",
        "design_seed": DESIGN_SEED,
        "requirements": corpus,
    }
    public_corpus["corpus_sha256"] = _hash_value(public_corpus)
    _write_json(output / "corpus" / "requirements.json", public_corpus)
    _packet_index(corpus, output, annotator="a", seed=DESIGN_SEED + 11)
    _packet_index(corpus, output, annotator="b", seed=DESIGN_SEED + 29)

    model_registry = {
        "schema_version": "sylph-tr.paper-a-model-registry/1.0",
        "status": "logical_roles_frozen_immutable_versions_pending",
        "roles": [
            {
                "role": role,
                "immutable_provider_model_id": None,
                "bulk_endpoint_ready": role == "production_model",
                "evidence": (
                    "remote DeepSeek-compatible production endpoint observed ready on 2026-08-24"
                    if role == "production_model"
                    else "not configured in the current execution environment"
                ),
            }
            for role in MODEL_SLOTS
        ],
    }
    model_registry["registry_sha256"] = _hash_value(model_registry)
    _write_json(output / "MODEL-REGISTRY.json", model_registry)

    ledger_path = output / "execution" / "candidate-ledger.jsonl"
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    with ledger_path.open("w", encoding="utf-8", newline="\n") as handle:
        for row in corpus:
            for role in MODEL_SLOTS:
                for seed in GENERATION_SEEDS:
                    entry = {
                        "case_id": row["case_id"],
                        "family": row["family"],
                        "split": row["split"],
                        "model_role": role,
                        "seed": seed,
                        "planned_conditions": ["prover_only", "adequacy_detect", "adequacy_feedback"],
                        "status": "blocked_not_run",
                        "blockers": ["dual_annotation_incomplete", "immutable_model_version_unpinned"],
                        "candidate_sha256": None,
                    }
                    handle.write(json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n")

    pilot = _pilot_evidence()
    _write_json(output / "development-evidence" / "PILOT-EVIDENCE.json", pilot)
    if verification_result is not None and verification_result.is_file():
        verification = json.loads(verification_result.read_text(encoding="utf-8"))
        verification["source_file_sha256"] = _hash_file(verification_result)
        _write_json(output / "development-evidence" / "CURRENT-VERIFICATION.json", verification)
    _svg_outcomes(output / "figures" / "development-pilot-outcomes.svg", pilot)
    _svg_factorial(output / "figures" / "factorial-witness.svg", pilot)

    readiness = {
        "schema_version": "sylph-tr.paper-a-run-readiness/1.0",
        "confirmatory_execution_unlocked": False,
        "gates": [
            {"gate": "corpus", "status": "PASS", "evidence": "160 requirements; 10 families; 2 complete OOD families"},
            {"gate": "candidate-blind packets", "status": "PASS", "evidence": "320 candidate-free packet copies in two independent orders"},
            {"gate": "dual annotation and adjudication", "status": "BLOCKED", "evidence": "0/128 test+OOD oracle chains completed"},
            {"gate": "four immutable model versions", "status": "BLOCKED", "evidence": "0/4 immutable version identifiers pinned; one logical endpoint currently reachable"},
            {"gate": "three generation seeds", "status": "PASS", "evidence": str(list(GENERATION_SEEDS))},
            {"gate": "native Tamarin evidence path", "status": "PASS", "evidence": "real-Tamarin development pilot and 2x2 witness available"},
            {"gate": "no-filter execution", "status": "PASS", "evidence": "all 1,920 candidate cells are preallocated in the ledger"},
        ],
        "fail_closed_decision": "BLOCKED_NOT_RUN",
    }
    readiness["readiness_sha256"] = _hash_value(readiness)
    _write_json(output / "RUN-READINESS.json", readiness)

    prereg = f"""# Paper A confirmatory preregistration v1

Design status: locked before confirmatory candidate generation; oracle and immutable model versions pending.

- Corpus: 160 independent requirements, 10 complete protocol families.
- Split: 32 development, 96 test, 32 OOD; no family crosses splits.
- Models: four frozen roles; immutable provider/version IDs must be committed before generation.
- Seeds: {', '.join(map(str, GENERATION_SEEDS))}.
- Initial candidates: 1,920, with no post-generation filtering or replacement.
- Conditions: prover-only, adequacy detect-only, adequacy feedback.
- Equal budgets: one bounded initialization candidate per model/requirement/seed block; identical replayed start across conditions; 12 model calls, 12 Tamarin calls, four rounds per condition.
- Primary endpoint: strict semantic success = real Tamarin pass AND independent contract pass.
- RQ1 denominator: every scheduled frozen initial candidate, including parse errors, compilation failures, timeouts, UNKNOWN, and provenance errors.
- Missing evidence, UNKNOWN, and provenance errors are terminal non-acceptance outcomes.
- Primary RQ5 contrast: adequacy-feedback minus detect-only strict success.
- Statistics: paired exact McNemar, requirement-family clustered bootstrap, Holm correction for secondary contrasts.
- Optional stopping: prohibited. Contract edits after candidate generation: prohibited. Candidate-visible private oracle: prohibited.

This document does not declare the study confirmatory_frozen until replayable dual-human evidence and four immutable model IDs satisfy the repository's confirmatory validator.
"""
    _write_text(output / "PREREGISTRATION.md", prereg)

    integration = """# Paper A, Paper B, and Sylph-TR integration

The shared boundary is a hash-bound native Tamarin candidate plus its complete proof transcript.  Sylph-TR supplies orchestration, native generation, verifier execution, retry accounting, and immutable artifacts.  Paper A consumes those artifacts through the candidate-independent semantic firewall.  Paper B may consume only the firewall's public diagnostic projection during its adequacy-feedback condition.

```text
requirement text ----> candidate-blind human oracle ----> private C_R
       |                                               (never shown to generator)
       v
Paper B / baseline generator ----> native .spthy ----> Sylph-TR + Tamarin
                                              |                 |
                                              +---- hashes -----+
                                                       |
                                                       v
                                              Paper A firewall
                                                |           |
                                      audit certificate   opaque codes
                                                |           |
                                                +----> Paper B repair
```

Paper A's measurement claim therefore does not depend on Paper B improving generation.  Paper B's intervention claim, when eventually run, uses the same frozen initial candidate and equal budgets across prover-only, detect-only, and feedback conditions.  The private contract is available to the firewall backend but never placed in the generator context.  The detect-only condition measures rejection without repair; the feedback condition receives failed obligation codes rather than the private oracle text.

Tamarin verification is treated as evidence that the generated model satisfies the generated lemmas, not as evidence that either artifact preserves the external requirement.  Unsupported native syntax, missing proof evidence, UNKNOWN, and provenance failures stop acceptance.
"""
    _write_text(output / "SYSTEM-INTEGRATION.md", integration)

    execution_status = {
        "schema_version": "sylph-tr.paper-a-execution-status/1.0",
        "design": {
            "requirements_frozen": 160,
            "families": 10,
            "candidate_blocks_scheduled": 1920,
            "condition_runs_scheduled": 5760,
        },
        "confirmatory": {
            "candidate_blocks_executed": 0,
            "condition_runs_executed": 0,
            "status": "BLOCKED_NOT_RUN",
            "blockers": [
                "replayable dual-annotator adjudication is incomplete",
                "four immutable bulk model endpoints are not pinned",
            ],
        },
        "development": {
            "native_candidates_with_real_tamarin_pass": 6,
            "native_adequacy_pass": 2,
            "native_adequacy_fail": 4,
            "factorial_mutation_families": 1,
            "scope": "mechanism evidence only",
        },
    }
    execution_status["status_sha256"] = _hash_value(execution_status)
    _write_json(output / "EXPERIMENT-STATUS.json", execution_status)

    source_paths = [
        "src/sylph_tr/adequacy/annotation.py",
        "src/sylph_tr/adequacy/experiment.py",
        "src/sylph_tr/adequacy/results.py",
        "src/sylph_tr/adequacy/native_observation.py",
        "src/sylph_tr/adequacy/gate.py",
        "tools/research/annotation_workflow.py",
        "tools/research/build_semantic_feedback_experiment.py",
        "tools/research/run_semantic_feedback_main_experiment.py",
        "tools/research/build_paper_a_main_experiment_package.py",
    ]
    inventory = {
        "schema_version": "sylph-tr.paper-a-source-inventory/1.0",
        "files": [
            {
                "path": relative,
                "sha256": _hash_file(ROOT / relative),
                "bytes": (ROOT / relative).stat().st_size,
            }
            for relative in source_paths
        ],
    }
    inventory["inventory_sha256"] = _hash_value(inventory)
    _write_json(output / "reproduction" / "SOURCE-INVENTORY.json", inventory)

    annotation_readme = """# Candidate-blind annotation package

Each annotator receives only their own directory.  The two packet indices use independently randomized orders.  Packets contain the source requirement, its hash, split, protocol label, allowed obligation kinds, and an explicit candidate-access prohibition.  They contain no generated Tamarin source, generated property, proof result, mutation, or model output.

Annotators must work independently and attest that candidate access was false.  A third, distinct adjudicator resolves conflicts after both submissions are hash-bound.  Do not create synthetic annotator identities or copy one submission into the other.  Use `tools/research/annotation_workflow.py submit` and `adjudicate`; publication eligibility is checked by replaying the complete oracle evidence.
"""
    _write_text(output / "annotation" / "README.md", annotation_readme)

    claims = [
        {"claim": "The native evidence path can bind real Tamarin results to adequacy certificates.", "assumptions": "supported native fragment and valid provenance", "evidence": "development-evidence/PILOT-EVIDENCE.json", "artifact": "six-case native pilot", "status": "SUPPORTED_DEVELOPMENT", "limitations": "not a natural prevalence estimate"},
        {"claim": "A verified joint mutant can be E-equivalent to a verified adequate control yet contract-inadequate.", "assumptions": "E is limited to rule/lemma counts, action names/arities, Boolean verifier result", "evidence": "development-evidence/PILOT-EVIDENCE.json", "artifact": "real-Tamarin 2x2 witness", "status": "SUPPORTED_MECHANISM", "limitations": "one mutation family; no frequency claim"},
        {"claim": "Verifier-pass-but-inadequate cases occur at a population-level rate.", "assumptions": "dual-human oracle and frozen four-model corpus", "evidence": "NOT_RUN", "artifact": "execution/candidate-ledger.jsonl", "status": "NOT_RUN", "limitations": "oracle/model gates blocked"},
        {"claim": "Joint drift escapes more often than matched unilateral drift.", "assumptions": "multi-family 2x2 mutation sample", "evidence": "NOT_RUN", "artifact": "planned factorial runner", "status": "NOT_RUN", "limitations": "only one mechanism witness exists"},
        {"claim": "T+, T-, B, and X have quantified independent recall contributions.", "assumptions": "frozen gold false-rejection target", "evidence": "NOT_RUN", "artifact": "planned ablation", "status": "NOT_RUN", "limitations": "no confirmatory contracts"},
        {"claim": "The firewall generalizes to OOD protocol families.", "assumptions": "complete-family OOD execution", "evidence": "NOT_RUN", "artifact": "32 OOD requirements", "status": "NOT_RUN", "limitations": "no generated OOD candidates"},
        {"claim": "Adequacy feedback improves strict semantic success.", "assumptions": "equal budgets and paired frozen starts", "evidence": "NOT_RUN", "artifact": "5,760 planned condition runs", "status": "NOT_RUN", "limitations": "intervention not executed"},
    ]
    _write_csv(output / "CLAIM-EVIDENCE.csv", ("claim", "assumptions", "evidence", "artifact", "status", "limitations"), claims)
    _write_json(output / "CLAIM-EVIDENCE.json", {"claims": claims})
    _write_text(output / "PAPER-EXPERIMENT-REPORT.md", _report(corpus, pilot, readiness))

    manifest = _hash_manifest(output)
    _write_json(output / "HASHES.json", manifest)
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    if zip_path.exists():
        zip_path.unlink()
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for path in sorted(output.rglob("*")):
            if path.is_file():
                archive.write(path, arcname=str(path.relative_to(output)).replace("\\", "/"))
    return {
        "schema_version": SCHEMA,
        "output": str(output),
        "zip": str(zip_path),
        "zip_sha256": _hash_file(zip_path),
        "requirements": len(corpus),
        "families": len({row["family"] for row in corpus}),
        "candidate_blocks": len(corpus) * len(MODEL_SLOTS) * len(GENERATION_SEEDS),
        "condition_runs": len(corpus) * len(MODEL_SLOTS) * len(GENERATION_SEEDS) * 3,
        "confirmatory_execution_unlocked": False,
        "package_manifest_sha256": manifest["manifest_sha256"],
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "artifacts/research/paper-a-main-experiment-v1",
    )
    parser.add_argument(
        "--zip",
        type=Path,
        default=ROOT / "dist/paper-a-main-experiment-report-v1.zip",
    )
    parser.add_argument(
        "--verification-result",
        type=Path,
        default=ROOT / "artifacts/research/paper-a-main-experiment-v1-verification.json",
    )
    args = parser.parse_args()
    print(
        json.dumps(
            build(
                args.output,
                args.zip,
                verification_result=args.verification_result,
            ),
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
