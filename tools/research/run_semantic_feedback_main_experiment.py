#!/usr/bin/env python3
"""Run the paired Paper-A feedback experiment through the production workflow.

The runner is resumable and no-filter: initialization failures and workflow
errors remain terminal rows.  The private contract is sent only to the two
adequacy conditions and is independently replayed post hoc for all three.
"""

from __future__ import annotations

import argparse
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import time
from typing import Any, Mapping
import urllib.error
import urllib.request


ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.adequacy.research import (  # noqa: E402
    analyze_semantic_feedback_results,
    build_semantic_feedback_result_set,
    validate_semantic_feedback_experiment,
)
from sylph_tr.adequacy.workflow_bridge import (  # noqa: E402
    certify_generation_workflow,
    verify_generation_workflow_bridge,
)
from sylph_tr.adequacy.experiment import (  # noqa: E402
    EXPERIMENT_DESIGN_SCHEMA_VERSION,
)


RUN_SCHEMA_VERSION = "sylph-tr.paper-a-main-experiment/1.0"
INITIAL_SCHEMA_VERSION = "paired-initial-candidate/1.0"
TERMINAL_STATES = {"succeeded", "rejected", "failed", "cancelled", "interrupted"}
GENERATION_PATHS = {"sylph_tr_gated", "native_tamarin"}


def canonical_hash(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(
            value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
    ).hexdigest()


def text_hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def read_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path} must contain a JSON object")
    return value


def atomic_text(path: Path, value: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(value, encoding="utf-8", newline="\n")
    os.replace(temporary, path)


def write_json(path: Path, value: Any) -> None:
    atomic_text(path, json.dumps(value, ensure_ascii=False, indent=2) + "\n")


def write_jsonl(path: Path, rows: list[Mapping[str, Any]]) -> None:
    atomic_text(
        path,
        "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows),
    )


def http_json(
    base_url: str,
    path: str,
    *,
    payload: Mapping[str, Any] | None = None,
    timeout: int = 300,
) -> dict[str, Any]:
    headers = {"Accept": "application/json"}
    token = os.environ.get("SYLPH_TR_CONSOLE_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = None
    method = "GET"
    if payload is not None:
        method = "POST"
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers.update(
            {
                "Content-Type": "application/json",
                "X-Sylph-TR-Client": "benchmark-console",
            }
        )
    request = urllib.request.Request(
        base_url.rstrip("/") + path,
        data=data,
        headers=headers,
        method=method,
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            value = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:4000]
        raise RuntimeError(f"HTTP {exc.code} for {path}: {detail}") from exc
    if not isinstance(value, dict):
        raise RuntimeError(f"non-object response for {path}")
    return value


def wait_workflow(
    base_url: str, workflow_id: str, *, deadline_seconds: int
) -> dict[str, Any]:
    deadline = time.monotonic() + deadline_seconds
    transient_failures = 0
    while True:
        try:
            workflow = http_json(
                base_url,
                f"/api/generation-workflows/{workflow_id}",
                timeout=180,
            )
        except (TimeoutError, urllib.error.URLError):
            transient_failures += 1
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    f"workflow {workflow_id} polling exceeded deadline after "
                    f"{transient_failures} transient HTTP failures"
                )
            time.sleep(1.0)
            continue
        if workflow.get("state") in TERMINAL_STATES:
            return workflow
        if time.monotonic() >= deadline:
            raise TimeoutError(f"workflow {workflow_id} exceeded deadline")
        time.sleep(1.0)


def load_design(public_path: Path, private_path: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    public = read_json(public_path)
    private = read_json(private_path)
    design = {
        "schema_version": EXPERIMENT_DESIGN_SCHEMA_VERSION,
        "public_design": public,
        "private_oracle": private,
    }
    design["experiment_design_sha256"] = canonical_hash(design)
    validation = validate_semantic_feedback_experiment(
        design, confirmatory=public.get("status") == "confirmatory_frozen"
    )
    if validation.get("passed") is not True:
        raise ValueError(
            "invalid experiment design: " + ", ".join(validation["violations"])
        )
    return public, private


def runtime_manifest(
    health: Mapping[str, Any],
    *,
    public_path: Path,
    private_path: Path,
    output: Path,
    frozen_initial_candidates_path: Path | None = None,
    generation_path: str = "sylph_tr_gated",
) -> dict[str, Any]:
    checks = health.get("checks") if isinstance(health.get("checks"), Mapping) else {}
    tamarin = checks.get("tamarin") if isinstance(checks.get("tamarin"), Mapping) else {}
    release = health.get("release") if isinstance(health.get("release"), Mapping) else {}
    generation = (
        health.get("generation_contract")
        if isinstance(health.get("generation_contract"), Mapping)
        else {}
    )
    if health.get("status") != "ok":
        raise ValueError("backend health is not ok")
    if tamarin.get("ready") is not True or "fake" in str(tamarin.get("version", "")).lower():
        raise ValueError("a real ready Tamarin backend is required")
    if checks.get("deepseek", {}).get("ready") is not True:
        raise ValueError("configured generation provider is not ready")
    if release.get("verified") is not True:
        raise ValueError("backend release is not verified")
    git_commit = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=ROOT,
        text=True,
        encoding="utf-8",
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=False,
    ).stdout.strip()
    status = subprocess.run(
        ["git", "status", "--porcelain=v1", "--untracked-files=all"],
        cwd=ROOT,
        text=True,
        encoding="utf-8",
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=False,
    ).stdout
    manifest = {
        "schema_version": RUN_SCHEMA_VERSION,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "execution_scope": (
            "confirmatory" if read_json(public_path).get("status") == "confirmatory_frozen"
            else "preconfirmatory_development"
        ),
        "public_design": {
            "path": public_path.resolve().as_posix(),
            "sha256": hashlib.sha256(public_path.read_bytes()).hexdigest(),
        },
        "private_oracle": {
            "path": private_path.resolve().as_posix(),
            "sha256": hashlib.sha256(private_path.read_bytes()).hexdigest(),
            "model_visible": False,
        },
        "frozen_initial_candidates": (
            {
                "path": frozen_initial_candidates_path.resolve().as_posix(),
                "sha256": hashlib.sha256(
                    frozen_initial_candidates_path.read_bytes()
                ).hexdigest(),
                "reused_without_regeneration": True,
            }
            if frozen_initial_candidates_path is not None
            else None
        ),
        "output": output.resolve().as_posix(),
        "generation_path": generation_path,
        "generation_gate_policy": (
            "bypass Sylph-TR static/DSL constraint routing and submit every "
            "available candidate source to the real Tamarin verifier; final "
            "semantic adequacy certification remains fail-closed"
            if generation_path == "native_tamarin"
            else "apply the production Sylph-TR static/DSL constraint routing before Tamarin"
        ),
        "local_git_commit": git_commit,
        "local_dirty": bool(status),
        "local_git_status_sha256": text_hash(status),
        "python": sys.version,
        "platform": platform.platform(),
        "backend": {
            "release": deepcopy(release),
            "prompt_version": generation.get("prompt_version"),
            "runtime_code_sha256": generation.get("runtime_code_sha256"),
            "model": generation.get("model"),
            "rag_corpus_hash": generation.get("rag_corpus_hash"),
            "rag_graph_hash": generation.get("rag_graph_hash"),
            "tamarin_version": tamarin.get("version"),
            "tamarin_binary_sha256": tamarin.get("binary_sha256"),
        },
        "no_filter_policy": "every scheduled cell is retained, including initialization and provider failures",
    }
    manifest["manifest_sha256"] = canonical_hash(manifest)
    return manifest


def requirement_by_case(public: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        str(row["case_id"]): dict(row)
        for row in public.get("requirements", [])
        if isinstance(row, Mapping)
    }


def initial_wire(
    workflow: Mapping[str, Any], *, pair_id: str, seed: int
) -> dict[str, Any]:
    source = workflow.get("model_spthy")
    values = {
        "requirement_analysis": workflow.get("requirement_analysis"),
        "protocol_intent": workflow.get("protocol_intent"),
        "protocol_dsl": workflow.get("protocol_dsl"),
    }
    if not isinstance(source, str) or not source.strip() or not all(
        isinstance(value, Mapping) for value in values.values()
    ):
        raise ValueError("initial workflow produced no replayable typed candidate")
    return {
        "schema_version": INITIAL_SCHEMA_VERSION,
        "pair_id": pair_id,
        "experiment_seed": seed,
        "initialization_workflow_id": workflow.get("workflow_id"),
        "source_sha256": text_hash(source),
        **{key: dict(value) for key, value in values.items()},
    }


def initialization_payload(
    block: Mapping[str, Any], requirement: Mapping[str, Any], budgets: Mapping[str, Any],
    *, generation_path: str = "sylph_tr_gated",
) -> dict[str, Any]:
    return {
        **deepcopy(requirement["input_packet"]),
        "model": block["model"],
        "retrieval_mode": "closed_book",
        "search_ablation": "single_generation",
        "semantic_adequacy_mode": "disabled",
        "experiment_seed": block["seed"],
        "max_rounds": 1,
        "model_call_budget": budgets.get(
            "initialization_model_call_budget", budgets["model_call_budget"]
        ),
        "tamarin_call_budget": budgets["tamarin_call_budget"],
        "obligation_guidance_enabled": generation_path != "native_tamarin",
        "timeout_seconds": 180,
        "extra_instruction": (
            "Paper-A paired initialization. Produce one closed-book validated typed "
            "candidate within the frozen initialization attempt budget. "
            "No requirement contract or private oracle is available to the model."
        ),
    }


def condition_payload(
    block: Mapping[str, Any],
    requirement: Mapping[str, Any],
    contract: Mapping[str, Any],
    oracle_evidence: Mapping[str, Any] | None,
    condition_row: Mapping[str, Any],
    initial: Mapping[str, Any],
    budgets: Mapping[str, Any],
    *,
    generation_path: str = "sylph_tr_gated",
) -> dict[str, Any]:
    condition = str(condition_row["condition"])
    payload = {
        **deepcopy(requirement["input_packet"]),
        "model": block["model"],
        "retrieval_mode": "hybrid",
        "search_ablation": "full_verifier_guided_search",
        "semantic_adequacy_mode": condition_row["semantic_adequacy_mode"],
        "experiment_seed": block["seed"],
        "max_rounds": budgets["max_rounds"],
        "model_call_budget": budgets["model_call_budget"],
        "tamarin_call_budget": budgets["tamarin_call_budget"],
        "obligation_guidance_enabled": generation_path != "native_tamarin",
        "timeout_seconds": 180,
        "frozen_initial_candidate": deepcopy(initial),
        "extra_instruction": (
            "Paper-A/Paper-B paired condition. The initial candidate is frozen; "
            "respect the equal model/Tamarin budget and never request private oracle text."
        ),
    }
    if condition != "prover_only":
        payload["semantic_adequacy_contract"] = deepcopy(contract)
        if isinstance(oracle_evidence, Mapping):
            payload["semantic_oracle_evidence"] = deepcopy(
                dict(oracle_evidence)
            )
    return payload


def failed_run(
    block: Mapping[str, Any],
    condition: str,
    initial_sha256: str,
    reason: str,
) -> dict[str, Any]:
    return {
        "pair_id": block["pair_id"],
        "case_id": block["case_id"],
        "family": block["family"],
        "split": block["split"],
        "model": block["model"],
        "seed": block["seed"],
        "condition": condition,
        "initial_candidate_sha256": initial_sha256,
        "final_candidate_sha256": text_hash(""),
        "terminal_status": "error",
        "backend_state": "not_run",
        "accepted_by_condition": False,
        "posthoc_prover_passed": False,
        "posthoc_adequacy_passed": False,
        "model_calls": 0,
        "tamarin_calls": 0,
        "rounds": 0,
        "latency_seconds": 0.0,
        "total_tokens": 0,
        "error": reason,
    }


def result_row(
    block: Mapping[str, Any],
    condition: str,
    bridge: Mapping[str, Any],
    *,
    elapsed: float,
) -> dict[str, Any]:
    accepted = bridge.get("accepted_by_condition") is True
    return {
        "pair_id": block["pair_id"],
        "case_id": block["case_id"],
        "family": block["family"],
        "split": block["split"],
        "model": block["model"],
        "seed": block["seed"],
        "condition": condition,
        "initial_candidate_sha256": bridge["initial_candidate_sha256"],
        "final_candidate_sha256": bridge["final_candidate_sha256"],
        "terminal_status": "accepted" if accepted else "rejected",
        "backend_state": bridge.get("backend_state"),
        "backend_accepted": bridge.get("backend_accepted"),
        "accepted_by_condition": accepted,
        "posthoc_prover_passed": bridge["posthoc_prover_passed"],
        "posthoc_adequacy_passed": bridge["posthoc_adequacy_passed"],
        "strict_success": bridge["strict_success"],
        "publication_eligible": bridge["publication_eligible"],
        "model_calls": bridge["model_calls"],
        "tamarin_calls": bridge["tamarin_calls"],
        "rounds": bridge["rounds"],
        "latency_seconds": round(elapsed, 3),
        "total_tokens": bridge["tokens"]["total_tokens"],
        "workflow_id": bridge.get("workflow_id"),
        "bridge_sha256": bridge["bridge_sha256"],
        "adequacy_certificate_sha256": bridge.get(
            "adequacy_certificate_sha256"
        ),
        "failed_obligation_ids": bridge.get("failed_obligation_ids", []),
    }


def render_report(
    manifest: Mapping[str, Any], analysis: Mapping[str, Any], rows: list[Mapping[str, Any]],
    initials: list[Mapping[str, Any]],
) -> str:
    def failure_class(value: str) -> str:
        if value.startswith("Requirement analysis failed"):
            marker = '"constraint_id":"'
            code = (
                value.split(marker, 1)[1].split('"', 1)[0]
                if marker in value
                else "deterministic_validation"
            )
            return f"requirement_analysis: {code}"
        if value.startswith("typed protocol DSL failed"):
            return "typed_protocol_dsl: deterministic validation failed"
        return value if len(value) <= 240 else value[:237] + "..."

    replayable = sum(
        row.get("state") == "candidate_ready" for row in initials
    )
    tamarin_attempted = sum(
        int(row.get("tamarin_calls", 0) or 0) > 0 for row in rows
    )
    prover_passed = sum(
        row.get("posthoc_prover_passed") is True for row in rows
    )
    initialization_model_calls = sum(
        int(row.get("initialization_model_calls", 0) or 0) for row in initials
    )
    initialization_tamarin_calls = sum(
        int(row.get("initialization_tamarin_calls", 0) or 0) for row in initials
    )
    initialization_tokens = sum(
        int(row.get("initialization_total_tokens", 0) or 0) for row in initials
    )
    initialization_seconds = sum(
        float(row.get("latency_seconds", 0.0) or 0.0) for row in initials
    )
    failure_reasons: dict[str, int] = {}
    for row in initials:
        if row.get("state") == "candidate_ready":
            continue
        raw_reason = str(
            row.get("initialization_terminal_reason")
            or row.get("error")
            or "unspecified initialization failure"
        )
        reason = failure_class(raw_reason)
        failure_reasons[reason] = failure_reasons.get(reason, 0) + 1
    if replayable == 0:
        claim_boundary = (
            "No frozen initial candidate was replayable, so this run measures "
            "Stage-0 attrition and integration only."
        )
    elif replayable < len(initials):
        claim_boundary = (
            f"Only {replayable}/{len(initials)} frozen initial candidates were "
            "replayable. Conditions were retained for every scheduled cell, but "
            "the partial Stage-0 attrition and lack of strict successes make the "
            "treatment-effect estimate inconclusive."
        )
    else:
        claim_boundary = (
            "All frozen initial candidates were replayable; confirmatory treatment "
            "claims still require the preregistered models, families, annotations, "
            "and sample size."
        )
    lines = [
        "# Paper A main experiment report",
        "",
        f"Scope: `{manifest['execution_scope']}`  ",
        f"Manifest: `{manifest['manifest_sha256']}`  ",
        f"Runs: `{len(rows)}`",
        f"Replayable initial candidates: `{replayable}/{len(initials)}`",
        f"Condition cells reaching Tamarin: `{tamarin_attempted}/{len(rows)}`",
        f"Condition cells with independently verified prover success: `{prover_passed}/{len(rows)}`",
        "",
        "## Frozen-candidate initialization",
        "",
        f"- Model calls: `{initialization_model_calls}`",
        f"- Tamarin calls: `{initialization_tamarin_calls}`",
        f"- Tokens: `{initialization_tokens}`",
        f"- Wall time: `{initialization_seconds:.3f}` seconds",
        "- No failed or missing cell was filtered from the result set.",
    ]
    if failure_reasons:
        lines.extend(["", "Failure taxonomy:", ""])
        for reason, count in sorted(failure_reasons.items()):
            lines.append(f"- `{count}` x {reason}")
    lines.extend(
        [
            "",
            "## Conditions",
            "",
            "| Condition | Runs | Accepted | Strict success | False accepts | Mean model calls | Mean Tamarin calls |",
            "|---|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for condition, summary in analysis["condition_summary"].items():
        lines.append(
            f"| `{condition}` | {summary['runs']} | {summary['accepted']} | "
            f"{summary['strict_success']} | {summary['false_accepts']} | "
            f"{summary['mean_model_calls']:.3f} | {summary['mean_tamarin_calls']:.3f} |"
        )
    primary = analysis["primary_paired_comparison"]
    lines.extend(
        [
            "",
            "## Primary paired comparison",
            "",
            f"- Risk difference: `{primary['risk_difference']:.6f}`",
            f"- Clustered bootstrap 95%: `{primary['cluster_bootstrap_95']}`",
            f"- Exact McNemar p: `{primary['exact_mcnemar_two_sided_p']}`",
            f"- Wins/losses/ties: `{primary['wins']}/{primary['losses']}/{primary['ties']}`",
            "",
            "## Claim boundary",
            "",
            "A `preconfirmatory_development` run is engineering evidence only. It is not a four-model, dual-human-annotated, family-OOD confirmatory result.",
            claim_boundary,
            (
                "The native-Tamarin path removed pre-verifier attrition for every "
                "available source, but no condition cell produced a verified prover "
                "result; adequacy treatment effects therefore remain unevaluable."
                if tamarin_attempted and prover_passed == 0
                else ""
            ),
            "",
        ]
    )
    return "\n".join(lines)


def usage_projection(workflow: Mapping[str, Any]) -> dict[str, Any]:
    usage = (
        workflow.get("model_usage_summary")
        if isinstance(workflow.get("model_usage_summary"), Mapping)
        else {}
    )
    return {
        "initialization_model_calls": int(usage.get("call_count", 0) or 0),
        "initialization_tamarin_calls": int(
            workflow.get("tamarin_call_usage", 0) or 0
        ),
        "initialization_total_tokens": int(usage.get("total_tokens", 0) or 0),
        "initialization_backend_state": workflow.get("state"),
        "initialization_terminal_reason": workflow.get("terminal_reason"),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--public-design", type=Path, required=True)
    parser.add_argument("--private-oracle", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--base-url", default="http://127.0.0.1:8788")
    parser.add_argument("--deadline-seconds", type=int, default=900)
    parser.add_argument("--bootstrap-samples", type=int, default=10_000)
    parser.add_argument(
        "--frozen-initial-candidates",
        type=Path,
        help="Reuse an already persisted initial-candidates.jsonl exactly.",
    )
    parser.add_argument(
        "--generation-path",
        choices=sorted(GENERATION_PATHS),
        default="sylph_tr_gated",
        help=(
            "Use native_tamarin to bypass only the pre-Tamarin Sylph-TR "
            "generation constraint route. Tamarin failures and the final "
            "semantic adequacy gate remain authoritative."
        ),
    )
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args()

    public, private = load_design(args.public_design, args.private_oracle)
    health = http_json(args.base_url, "/api/health", timeout=360)
    manifest = runtime_manifest(
        health,
        public_path=args.public_design,
        private_path=args.private_oracle,
        output=args.output,
        frozen_initial_candidates_path=args.frozen_initial_candidates,
        generation_path=args.generation_path,
    )
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    manifest_path = output / "RUN-MANIFEST.json"
    if manifest_path.exists() and args.resume:
        previous = read_json(manifest_path)
        for field in ("execution_scope", "public_design", "private_oracle", "backend"):
            if previous.get(field) != manifest.get(field):
                raise ValueError(f"resume manifest drift: {field}")
        manifest = previous
    elif manifest_path.exists():
        raise ValueError("output already contains a run manifest; use --resume")
    else:
        write_json(manifest_path, manifest)

    records_path = output / "records.jsonl"
    initial_path = output / "initial-candidates.jsonl"
    if args.frozen_initial_candidates is not None and not initial_path.exists():
        source_initials = [
            json.loads(line)
            for line in args.frozen_initial_candidates.read_text(
                encoding="utf-8"
            ).splitlines()
            if line.strip()
        ]
        block_by_pair = {
            str(block["pair_id"]): block for block in public["blocks"]
        }
        if len(source_initials) != len(block_by_pair):
            raise ValueError("frozen initial candidate count does not match design")
        observed_pairs: set[str] = set()
        for row in source_initials:
            if not isinstance(row, Mapping):
                raise ValueError("frozen initial candidate row must be an object")
            pair_id = row.get("pair_id")
            if not isinstance(pair_id, str) or pair_id in observed_pairs:
                raise ValueError("frozen initial candidate pair id is invalid")
            observed_pairs.add(pair_id)
            block = block_by_pair.get(pair_id)
            if block is None or any(
                row.get(field) != block.get(field)
                for field in ("case_id", "model", "seed")
            ):
                raise ValueError("frozen initial candidate block binding failed")
            if row.get("state") == "candidate_ready":
                wire = row.get("wire")
                if (
                    not isinstance(wire, Mapping)
                    or wire.get("pair_id") != pair_id
                    or wire.get("experiment_seed") != block.get("seed")
                    or wire.get("source_sha256") != row.get("source_sha256")
                ):
                    raise ValueError("frozen initial candidate wire binding failed")
        if observed_pairs != set(block_by_pair):
            raise ValueError("frozen initial candidate pair coverage failed")
        write_jsonl(initial_path, source_initials)
    records = []
    if records_path.is_file():
        records = [
            json.loads(line)
            for line in records_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
    initials = []
    if initial_path.is_file():
        initials = [
            json.loads(line)
            for line in initial_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
    completed = {(row["pair_id"], row["condition"]) for row in records}
    initial_by_pair = {row["pair_id"]: row for row in initials}
    requirements = requirement_by_case(public)
    contracts = private["contracts"]
    oracle_evidence_by_case = private.get("oracle_evidence", {})
    if not isinstance(oracle_evidence_by_case, Mapping):
        raise ValueError("private oracle evidence map is invalid")
    budgets = public["budgets"]
    raw_dir = output / "workflows"

    # Older/resumed rows are repaired only from their already persisted raw
    # workflow.  No missing usage is interpreted as a zero-cost provider call.
    initial_usage_changed = False
    for row in initials:
        if "initialization_model_calls" in row:
            continue
        raw_path = raw_dir / str(row["pair_id"]) / "initialization.json"
        if raw_path.is_file():
            row.update(usage_projection(read_json(raw_path)))
            initial_usage_changed = True
    if initial_usage_changed:
        write_jsonl(initial_path, initials)

    for block_index, block in enumerate(public["blocks"], start=1):
        pair_id = str(block["pair_id"])
        requirement = requirements[str(block["case_id"])]
        contract = contracts[str(block["case_id"])]
        oracle_evidence = oracle_evidence_by_case.get(
            str(block["case_id"])
        )
        if oracle_evidence is not None and not isinstance(
            oracle_evidence, Mapping
        ):
            raise ValueError("case oracle evidence must be an object or null")
        initial_record = initial_by_pair.get(pair_id)
        if initial_record is None:
            print(f"[{block_index}/{len(public['blocks'])}] initialize {pair_id}", flush=True)
            started = time.monotonic()
            workflow: dict[str, Any] | None = None
            try:
                created = http_json(
                    args.base_url,
                    "/api/generation-workflows",
                    payload=initialization_payload(
                        block,
                        requirement,
                        budgets,
                        generation_path=args.generation_path,
                    ),
                    timeout=300,
                )
                workflow = wait_workflow(
                    args.base_url,
                    str(created["workflow_id"]),
                    deadline_seconds=args.deadline_seconds,
                )
                write_json(raw_dir / pair_id / "initialization.json", workflow)
                wire = initial_wire(
                    workflow, pair_id=pair_id, seed=int(block["seed"])
                )
                initial_record = {
                    "pair_id": pair_id,
                    "case_id": block["case_id"],
                    "model": block["model"],
                    "seed": block["seed"],
                    "state": "candidate_ready",
                    "source_sha256": wire["source_sha256"],
                    "wire": wire,
                    "initialization_workflow_id": workflow.get("workflow_id"),
                    "latency_seconds": round(time.monotonic() - started, 3),
                    **usage_projection(workflow),
                }
            except Exception as exc:
                initial_record = {
                    "pair_id": pair_id,
                    "case_id": block["case_id"],
                    "model": block["model"],
                    "seed": block["seed"],
                    "state": "failed",
                    "source_sha256": text_hash("missing:" + pair_id),
                    "error": f"{type(exc).__name__}: {exc}",
                    "latency_seconds": round(time.monotonic() - started, 3),
                    **(usage_projection(workflow) if workflow is not None else {
                        "initialization_model_calls": 0,
                        "initialization_tamarin_calls": 0,
                        "initialization_total_tokens": 0,
                        "initialization_backend_state": "request_error",
                        "initialization_terminal_reason": str(exc),
                    }),
                }
            initials.append(initial_record)
            initial_by_pair[pair_id] = initial_record
            write_jsonl(initial_path, initials)

        for condition_row in block["condition_order"]:
            condition = str(condition_row["condition"])
            if (pair_id, condition) in completed:
                continue
            if initial_record.get("state") != "candidate_ready":
                row = failed_run(
                    block,
                    condition,
                    str(initial_record["source_sha256"]),
                    str(initial_record.get("error", "initial candidate unavailable")),
                )
            else:
                print(f"  {condition}", flush=True)
                started = time.monotonic()
                try:
                    created = http_json(
                        args.base_url,
                        "/api/generation-workflows",
                        payload=condition_payload(
                            block,
                            requirement,
                            contract,
                            oracle_evidence,
                            condition_row,
                            initial_record["wire"],
                            budgets,
                            generation_path=args.generation_path,
                        ),
                        timeout=300,
                    )
                    workflow = wait_workflow(
                        args.base_url,
                        str(created["workflow_id"]),
                        deadline_seconds=args.deadline_seconds,
                    )
                    write_json(raw_dir / pair_id / f"{condition}.json", workflow)
                    bridge = certify_generation_workflow(
                        workflow,
                        input_packet=requirement["input_packet"],
                        contract=contract,
                        condition=condition,
                        initial_candidate_sha256=str(
                            initial_record["source_sha256"]
                        ),
                        oracle_evidence=(
                            oracle_evidence
                            if isinstance(oracle_evidence, Mapping)
                            else None
                        ),
                    )
                    if verify_generation_workflow_bridge(bridge)["passed"] is not True:
                        raise ValueError("workflow bridge self-verification failed")
                    write_json(
                        raw_dir / pair_id / f"{condition}-paper-a.json", bridge
                    )
                    row = result_row(
                        block,
                        condition,
                        bridge,
                        elapsed=time.monotonic() - started,
                    )
                except Exception as exc:
                    row = failed_run(
                        block,
                        condition,
                        str(initial_record["source_sha256"]),
                        f"{type(exc).__name__}: {exc}",
                    )
            records.append(row)
            completed.add((pair_id, condition))
            write_jsonl(records_path, records)

    result_set = build_semantic_feedback_result_set(public, records)
    analysis = analyze_semantic_feedback_results(
        public,
        result_set,
        bootstrap_samples=args.bootstrap_samples,
    )
    condition_model_calls = sum(int(row.get("model_calls", 0)) for row in records)
    condition_tamarin_calls = sum(int(row.get("tamarin_calls", 0)) for row in records)
    condition_tokens = sum(int(row.get("total_tokens", 0)) for row in records)
    initialization_model_calls = sum(
        int(row.get("initialization_model_calls", 0)) for row in initials
    )
    initialization_tamarin_calls = sum(
        int(row.get("initialization_tamarin_calls", 0)) for row in initials
    )
    initialization_tokens = sum(
        int(row.get("initialization_total_tokens", 0)) for row in initials
    )
    cost = {
        "schema_version": "sylph-tr.paper-a-cost-analysis/1.0",
        "runs": len(records),
        "initialization": {
            "candidates": len(initials),
            "replayable": sum(row.get("state") == "candidate_ready" for row in initials),
            "model_calls": initialization_model_calls,
            "tamarin_calls": initialization_tamarin_calls,
            "total_tokens": initialization_tokens,
            "wall_seconds": sum(float(row.get("latency_seconds", 0.0)) for row in initials),
        },
        "conditions": {
            "model_calls": condition_model_calls,
            "tamarin_calls": condition_tamarin_calls,
            "total_tokens": condition_tokens,
            "wall_seconds": sum(float(row.get("latency_seconds", 0.0)) for row in records),
        },
        "model_calls": initialization_model_calls + condition_model_calls,
        "tamarin_calls": initialization_tamarin_calls + condition_tamarin_calls,
        "total_tokens": initialization_tokens + condition_tokens,
        "wall_seconds": sum(float(row.get("latency_seconds", 0.0)) for row in initials)
        + sum(float(row.get("latency_seconds", 0.0)) for row in records),
        "note": "Provider currency cost is not inferred when the API response has no immutable price schedule.",
    }
    cost["cost_sha256"] = canonical_hash(cost)
    replayable = sum(row.get("state") == "candidate_ready" for row in initials)
    prover_passed = sum(
        row.get("posthoc_prover_passed") is True for row in records
    )
    claim_evidence = {
        "schema_version": "sylph-tr.claim-evidence-matrix/1.0",
        "claims": [
            {
                "claim": "The Paper A/Paper B/Sylph-TR experiment path is executable and hash-bound.",
                "assumptions": ["the captured backend health and release manifest are authentic"],
                "evidence": [
                    "RUN-MANIFEST.json",
                    "initial-candidates.jsonl",
                    "RESULT-SET.json",
                    "ARTIFACT-HASHES.json",
                ],
                "status": "supported",
                "limitations": "Engineering integration evidence only.",
            },
            {
                "claim": "The run retained every scheduled condition cell without filtering initialization failures.",
                "assumptions": ["the frozen public schedule is the intended schedule"],
                "evidence": ["RESULT-SET.json", "records.jsonl"],
                "status": (
                    "supported"
                    if len(records) == sum(
                        len(block["condition_order"])
                        for block in public["blocks"]
                    )
                    else "not_supported"
                ),
                "limitations": "Failed cells are error outcomes, not negative semantic verdicts.",
            },
            {
                "claim": "Adequacy feedback improves strict semantic success.",
                "assumptions": ["paired conditions receive a replayable frozen initial candidate"],
                "evidence": ["ANALYSIS.json"],
                "status": (
                    "not_evaluated"
                    if replayable == 0 or prover_passed == 0
                    else "observed_only"
                ),
                "limitations": (
                    "No initial candidate was replayable; no treatment condition executed."
                    if replayable == 0
                    else "Candidates reached Tamarin, but none produced an independently verified prover-pass result; the treatment effect is not evaluable."
                    if prover_passed == 0
                    else "Requires confirmatory design and publication-eligible contracts."
                ),
            },
            {
                "claim": "The run estimates natural correlated-drift prevalence.",
                "assumptions": ["representative frozen sampling and publication-eligible blind contracts"],
                "evidence": [],
                "status": "not_supported",
                "limitations": "Development contracts and Stage-0 failures cannot estimate prevalence.",
            },
            {
                "claim": "The run is a publication-grade confirmatory main experiment.",
                "assumptions": [
                    "at least four model classes",
                    "dual-human candidate-blind adjudication",
                    "at least eight families with two held-out OOD families",
                    "at least three seeds and 160 requirements",
                ],
                "evidence": ["RUN-MANIFEST.json", "ANALYSIS.json"],
                "status": (
                    "supported"
                    if manifest["execution_scope"] == "confirmatory_frozen"
                    and replayable == len(initials)
                    and all(row.get("publication_eligible") is True for row in records)
                    else "not_supported"
                ),
                "limitations": "This artifact is explicitly preconfirmatory_development.",
            },
        ],
    }
    claim_evidence["matrix_sha256"] = canonical_hash(claim_evidence)
    write_json(output / "RESULT-SET.json", result_set)
    write_json(output / "ANALYSIS.json", analysis)
    write_json(output / "COST.json", cost)
    write_json(output / "CLAIM-EVIDENCE.json", claim_evidence)
    atomic_text(
        output / "REPORT.md", render_report(manifest, analysis, records, initials)
    )
    hashes = {
        path.relative_to(output).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(output.rglob("*"))
        if path.is_file() and path.name != "ARTIFACT-HASHES.json"
    }
    write_json(output / "ARTIFACT-HASHES.json", hashes)
    print(
        json.dumps(
            {
                "status": "completed",
                "scope": manifest["execution_scope"],
                "runs": len(records),
                "output": output.as_posix(),
                "analysis_sha256": analysis["analysis_sha256"],
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
