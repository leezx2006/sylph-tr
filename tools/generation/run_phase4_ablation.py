#!/usr/bin/env python3
"""Run the frozen paired production verifier-search ablation.

Each task/seed pair freezes one closed-book typed initial candidate and replays
it across a randomized cyclic condition order.  Conditions have independent
workflow/token budgets; incomplete or unbound rows remain explicit and never
silently enter capability conclusions.
"""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import json
import hashlib
import math
import os
from pathlib import Path
import random
import re
import time
from typing import Any, Mapping
import urllib.error
import urllib.request

from sylph_tr.benchmark.phase4_contract import (
    append_hidden_lemmas,
    dataset_sha256,
    normalized_artifact_sha256,
)


ROOT = Path(__file__).resolve().parents[2]
DATASET = ROOT / "benchmarks" / "effectiveness" / "verifier-search-repair-v1.json"
CONDITIONS = (
    "single_generation", "naive_retry", "rag_retry",
    "no_candidate_dedup", "no_transposition_table",
    "no_verification_cache", "no_trajectory_retrieval",
    "full_verifier_guided_search",
    "full_search_no_graphrag",
)
DEFAULT_MODEL = "deepseek-chat"
MAX_ROUNDS = 4
WORKFLOW_TIMEOUT_SECONDS = 120
MIN_REPLICATES = 3
DEFAULT_BASE_SEED = 20260820
BOOTSTRAP_REPLICATES = 2_000
RUNNER_SCHEMA_VERSION = "sylph-tr.verifier-search-ablation/3.0"
EXPERIMENT_CONTRACT_SCHEMA_VERSION = "phase4-experiment-contract/3.0"
EXPERIMENT_DESIGN_SCHEMA_VERSION = "phase4-paired-cross-balanced/1.0"
STATISTICS_SCHEMA_VERSION = "phase4-paired-statistics/1.0"
INITIAL_CANDIDATE_SCHEMA_VERSION = "paired-initial-candidate/1.0"
INITIAL_CANDIDATE_MANIFEST_SCHEMA_VERSION = (
    "phase4-paired-initial-candidate-manifest/1.0"
)
DUPLICATE_CATEGORIES = (
    "model_generation_duplicate",
    "ast_equivalent_duplicate",
    "search_state_duplicate",
)
PRIMARY_METRIC_DEFINITIONS: dict[str, dict[str, Any]] = {
    "final_property_pass_rate": {
        "kind": "binary_rate",
        "field": "final_property_pass",
        "higher_is_better": True,
        "definition": "Strict final workflow acceptance, including all bound property and closure gates.",
    },
    "first_parsable_rate": {
        "kind": "binary_rate",
        "field": "first_parsable",
        "higher_is_better": True,
        "definition": "The shared first candidate passed Tamarin's syntax_wellformed stage.",
    },
    "first_executable_rate": {
        "kind": "binary_rate",
        "field": "first_executable",
        "higher_is_better": True,
        "definition": "The first model candidate reached a Tamarin executability stage reported as passed.",
    },
    "patch_application_rate": {
        "kind": "ratio",
        "numerator_field": "patch_applied_count",
        "denominator_field": "patch_request_count",
        "higher_is_better": True,
        "definition": "Applied structured ProtocolDslPatch events divided by actual patch provider requests.",
    },
    "model_calls_per_success": {
        "kind": "cost_per_success",
        "cost_field": "model_calls",
        "higher_is_better": False,
        "definition": "All model provider calls divided by strictly successful task-seed runs.",
    },
    "verification_calls_per_success": {
        "kind": "cost_per_success",
        "cost_field": "tamarin_calls",
        "higher_is_better": False,
        "definition": "All Tamarin calls divided by strictly successful task-seed runs.",
    },
    "model_duplicate_candidate_rate": {
        "kind": "ratio",
        "numerator_field": "model_generation_duplicate_count",
        "denominator_field": "candidate_generation_count",
        "higher_is_better": False,
        "definition": "Explicit exact-source model duplicate events divided by generated candidates.",
    },
    "tokens_per_success": {
        "kind": "cost_per_success",
        "cost_field": "tokens",
        "higher_is_better": False,
        "definition": "All recorded provider tokens divided by strictly successful task-seed runs.",
    },
}


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def canonical_sha256(value: Any) -> str:
    canonical = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def resolve_replicate_seeds(
    explicit: list[int], *, replicates: int, base_seed: int
) -> list[int]:
    seeds = list(dict.fromkeys(int(value) for value in explicit))
    if not seeds:
        if replicates < MIN_REPLICATES:
            raise ValueError(f"paired experiments require at least {MIN_REPLICATES} seeds")
        seeds = [int(base_seed) + index for index in range(int(replicates))]
    if len(seeds) < MIN_REPLICATES:
        raise ValueError(f"paired experiments require at least {MIN_REPLICATES} unique seeds")
    if any(value < 0 or value > 2_147_483_647 for value in seeds):
        raise ValueError("replicate seeds must be integers in [0, 2147483647]")
    return seeds


def build_paired_schedule(
    *,
    tasks: list[Mapping[str, Any]],
    conditions: list[str],
    seeds: list[int],
    task_inputs: Mapping[str, Mapping[str, str]],
    design_seed: int,
) -> list[dict[str, Any]]:
    """Build randomized cyclic Latin-square blocks over task x seed pairs."""

    if not tasks or not conditions:
        raise ValueError("paired schedule requires tasks and conditions")
    if len(seeds) < MIN_REPLICATES or len(set(seeds)) != len(seeds):
        raise ValueError("paired schedule requires at least three unique seeds")
    if len(set(conditions)) != len(conditions):
        raise ValueError("paired schedule conditions must be unique")
    unknown = set(conditions).difference(CONDITIONS)
    if unknown:
        raise ValueError(f"unknown Phase-4 conditions: {sorted(unknown)}")
    randomized_base = list(conditions)
    random.Random(int(design_seed)).shuffle(randomized_base)
    schedule: list[dict[str, Any]] = []
    block_index = 0
    for task in tasks:
        task_id = str(task["task_id"])
        controlled = task_inputs.get(task_id)
        if not isinstance(controlled, Mapping):
            raise ValueError(f"paired schedule is missing task input for {task_id}")
        initial_source_sha256 = str(controlled["broken_source_sha256"])
        for seed in seeds:
            offset = block_index % len(randomized_base)
            ordered = randomized_base[offset:] + randomized_base[:offset]
            pair_id = canonical_sha256(
                {
                    "schema_version": "phase4-pair/1.0",
                    "task_id": task_id,
                    "task_sha256": str(task["content_sha256"]),
                    "replicate_seed": int(seed),
                    "initial_source_sha256": initial_source_sha256,
                }
            )[:24]
            for condition_position, condition in enumerate(ordered, start=1):
                schedule.append(
                    {
                        "task": task,
                        "condition": condition,
                        "replicate_seed": int(seed),
                        "pair_id": pair_id,
                        "block_index": block_index,
                        "condition_position": condition_position,
                        "initial_source_sha256": initial_source_sha256,
                    }
                )
            block_index += 1
    return schedule


def condition_position_counts(
    schedule: list[Mapping[str, Any]], conditions: list[str]
) -> dict[str, list[int]]:
    counts = {condition: [0] * len(conditions) for condition in conditions}
    for spec in schedule:
        condition = str(spec["condition"])
        position = int(spec["condition_position"])
        counts[condition][position - 1] += 1
    return counts


def _remove_block(source: str, start: int) -> str:
    following = re.search(r"(?m)^(?:rule|lemma|restriction)\s+", source[start + 1 :])
    end = start + 1 + following.start() if following else source.rfind("\nend")
    if end < start:
        raise ValueError("cannot locate the end of the selected Tamarin block")
    return source[:start].rstrip() + "\n\n" + source[end:].lstrip()


def mutate_reference(source: str, mutation: str) -> str:
    """Create the blinded, broken task input without exposing the oracle.

    The verified reference is used only by the benchmark harness to derive a
    deterministic broken model.  Only the broken source is sent to the model.
    """

    if mutation == "remove_final_end":
        changed, count = re.subn(r"(?m)^end\s*$", "", source, count=1)
    elif mutation == "break_mls_update_action":
        changed, count = re.subn(r"\bGroupKeyUpdate\(", "GroupUpdateBroken(", source, count=1)
    elif mutation == "remove_first_fresh_source":
        changed, count = re.subn(r"\bFr\s*\(\s*(~[A-Za-z][A-Za-z0-9_]*)\s*\)\s*,?", "", source, count=1)
    elif mutation == "remove_first_rule":
        match = re.search(r"(?m)^rule\s+", source)
        if not match:
            raise ValueError("reference has no rule to remove")
        changed, count = _remove_block(source, match.start()), 1
    elif mutation == "break_attestation_action":
        changed, count = re.subn(
            r"\bAttestationAccepted\(", "AttestationRejected(", source, count=1
        )
    elif mutation == "rename_first_action_in_lemma":
        match = re.search(r"(?m)^lemma\s+", source)
        if not match:
            raise ValueError("reference has no lemma to corrupt")
        suffix = source[match.start() :]
        event = re.search(r"\b([A-Z][A-Za-z0-9_]*)\s*\(", suffix)
        if not event:
            raise ValueError("lemma has no action application")
        start = match.start() + event.start(1)
        end = match.start() + event.end(1)
        changed, count = source[:start] + source[start:end] + "_Phase4Broken" + source[end:], 1
    elif mutation == "remove_exists_trace_lemma":
        match = re.search(r"(?ms)^lemma\s+[^\n]+:\s*\n\s*exists-trace\b", source)
        if not match:
            raise ValueError("reference has no exists-trace lemma")
        else:
            changed, count = _remove_block(source, match.start()), 1
    elif mutation == "break_recovery_action":
        changed, count = re.subn(r"\bStateRecovered\(", "StateRecoveryBroken(", source, count=1)
    elif mutation == "break_generated_action":
        changed, count = re.subn(r"\bGenerated\(", "GeneratedBroken(", source, count=1)
    elif mutation == "inject_unsupported_equation":
        insertion = "\nfunctions: phase4_loop/1\nequations: phase4_loop(x) = phase4_loop(phase4_loop(x))\n"
        marker = re.search(r"(?m)^begin\s*$", source)
        if not marker:
            raise ValueError("reference has no begin marker")
        changed = source[: marker.end()] + insertion + source[marker.end() :]
        count = 1
    elif mutation == "remove_signed_identity_binding":
        changed = source.replace("sign(<A,B,~n>,sk)", "sign(<A,~n>,sk)", 1)
        changed = changed.replace("sign(<A,B,n>,sk)", "sign(<A,n>,sk)", 1)
        count = int(changed != source)
    elif mutation == "remove_signed_dh_share_binding":
        changed = source.replace(
            "sign(<A,B,X,'g'^~y>,sk)", "sign(<A,B,'g'^~y>,sk)", 1
        )
        changed = changed.replace("sign(<A,B,gx,gy>,sk)", "sign(<A,B,gy>,sk)", 1)
        count = int(changed != source)
    else:
        raise ValueError(f"unsupported repair mutation: {mutation}")
    if count != 1 or changed == source:
        raise ValueError(f"mutation {mutation} did not change exactly one target")
    return changed


def task_input(task: Mapping[str, Any]) -> dict[str, str]:
    reference_path = (ROOT / str(task["verified_reference_path"])).resolve()
    if ROOT not in reference_path.parents or not reference_path.is_file():
        raise ValueError(f"invalid reference path for {task['task_id']}")
    reference = reference_path.read_text(encoding="utf-8")
    observed_reference_hash = sha256_text(reference)
    if observed_reference_hash != task["verified_reference_sha256"]:
        raise ValueError(f"reference hash drift for {task['task_id']}")
    observed_reference_ast = normalized_artifact_sha256(reference_path)
    if observed_reference_ast != task["verified_reference_normalized_ast_sha256"]:
        raise ValueError(f"reference normalized-AST hash drift for {task['task_id']}")
    hidden_fragments: list[str] = []
    for artifact in task.get("verification_artifacts", []):
        if not isinstance(artifact, Mapping):
            raise ValueError(f"invalid verification artifact for {task['task_id']}")
        artifact_path = (ROOT / str(artifact["path"])).resolve()
        if ROOT not in artifact_path.parents or not artifact_path.is_file():
            raise ValueError(f"invalid verification artifact path for {task['task_id']}")
        if sha256_text(artifact_path.read_text(encoding="utf-8")) != artifact["source_sha256"]:
            raise ValueError(f"verification artifact hash drift for {task['task_id']}")
        if normalized_artifact_sha256(artifact_path) != artifact["normalized_ast_sha256"]:
            raise ValueError(f"verification artifact normalized-AST drift for {task['task_id']}")
        if artifact.get("kind") in {"hidden_reachability", "hidden_properties"}:
            hidden_fragments.append(artifact_path.read_text(encoding="utf-8"))
    broken = mutate_reference(reference, str(task["repair_mutation"]))
    return {
        "broken_source": broken,
        "broken_source_sha256": sha256_text(broken),
        "reference_source_sha256": observed_reference_hash,
        "reference_verification_source": append_hidden_lemmas(reference, hidden_fragments),
        "mutant_verification_source": append_hidden_lemmas(broken, hidden_fragments),
    }


def retrieval_mode_for(task: Mapping[str, Any], condition: str) -> str:
    if condition not in CONDITIONS:
        raise ValueError(f"unknown Phase-4 condition: {condition}")
    if task.get("rag_authorized") is not True:
        return "closed_book"
    if condition == "full_search_no_graphrag":
        return "hybrid_no_graph"
    return "hybrid"


def workflow_payload(
    task: Mapping[str, Any], controlled_input: Mapping[str, str], *,
    condition: str, model_call_budget: int, tamarin_call_budget: int,
    model: str = DEFAULT_MODEL, prompt_version: str | None = None,
    replicate_seed: int = DEFAULT_BASE_SEED, pair_id: str = "unpaired",
    frozen_initial_candidate: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    broken_source = controlled_input["broken_source"]
    payload = {
        "natural_language": (
            str(task["natural_language"])
            + "\n\nThe following is the complete blinded, deliberately broken Tamarin model. "
            + "Treat it as task input, not as verified evidence. Repair it without access to the hidden reference.\n"
            + "--- BEGIN BROKEN TAMARIN MODEL ---\n"
            + broken_source
            + "\n--- END BROKEN TAMARIN MODEL ---"
        ),
        "threat_model": "Active Dolev-Yao attacker with the compromise capabilities stated by the protocol.",
        "security_goals": list(task["required_properties"]),
        "modeling_notes": (
            f"The controlled repair target has expected failure classes "
            f"{','.join(task['expected_failure_codes'])}; mutation={task['repair_mutation']}; "
            f"initial_source_sha256={controlled_input['broken_source_sha256']}. Preserve the frozen property intent."
        ),
        "model": model,
        "retrieval_mode": retrieval_mode_for(task, condition),
        "search_ablation": condition,
        "experiment_seed": int(replicate_seed),
        "max_rounds": MAX_ROUNDS, "model_call_budget": model_call_budget,
        "tamarin_call_budget": tamarin_call_budget,
        "timeout_seconds": WORKFLOW_TIMEOUT_SECONDS,
        "extra_instruction": (
            "Bounded blinded phase-four paired repair experiment. Never use benchmark "
            "files or an oracle as generation evidence. "
            f"replicate_seed={int(replicate_seed)}; pair_id={pair_id}."
        ),
    }
    if prompt_version:
        payload["prompt_version"] = prompt_version
    if isinstance(frozen_initial_candidate, Mapping):
        payload["frozen_initial_candidate"] = dict(frozen_initial_candidate)
    return payload


def initialization_workflow_payload(
    task: Mapping[str, Any],
    controlled_input: Mapping[str, str],
    *,
    model_call_budget: int,
    tamarin_call_budget: int,
    model: str,
    prompt_version: str,
    replicate_seed: int,
    pair_id: str,
) -> dict[str, Any]:
    payload = workflow_payload(
        task,
        controlled_input,
        condition="single_generation",
        model_call_budget=model_call_budget,
        tamarin_call_budget=tamarin_call_budget,
        model=model,
        prompt_version=prompt_version,
        replicate_seed=replicate_seed,
        pair_id=pair_id,
    )
    payload["retrieval_mode"] = "closed_book"
    payload["extra_instruction"] = (
        "Neutral paired-experiment initialization. Produce exactly one typed DSL "
        "candidate without benchmark or oracle retrieval. This requirement analysis "
        "and candidate will be hash-bound and replayed across every condition. "
        f"replicate_seed={replicate_seed}; pair_id={pair_id}."
    )
    return payload


def request(base: str, path: str, *, payload: Mapping[str, Any] | None = None,
            timeout: int = 300) -> dict[str, Any]:
    token = os.environ.get("SYLPH_TR_CONSOLE_TOKEN", "").strip()
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = None
    method = "GET"
    if payload is not None:
        headers.update({"Content-Type": "application/json", "X-Sylph-TR-Client": "benchmark-console"})
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        method = "POST"
    try:
        with urllib.request.urlopen(
            urllib.request.Request(base.rstrip("/") + path, data=data, headers=headers, method=method),
            timeout=timeout,
        ) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:4_000]
        raise RuntimeError(f"HTTP {exc.code}: {detail}") from exc


def wait_workflow(base: str, workflow_id: str, deadline_seconds: int) -> dict[str, Any]:
    deadline = time.monotonic() + deadline_seconds
    while True:
        workflow = request(base, f"/api/generation-workflows/{workflow_id}", timeout=60)
        if workflow.get("state") not in {"queued", "running", "cancelling"}:
            return workflow
        if time.monotonic() >= deadline:
            raise TimeoutError(f"workflow {workflow_id} exceeded experiment deadline")
        time.sleep(1.0)


def atomic_write_text(path: Path, content: str) -> None:
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(content, encoding="utf-8", newline="\n")
    os.replace(temporary, path)


def write_json(path: Path, payload: Mapping[str, Any]) -> None:
    atomic_write_text(
        path,
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
    )


def write_records(path: Path, records: list[dict[str, Any]]) -> None:
    atomic_write_text(
        path,
        "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in records),
    )


def _initial_candidate_wire(row: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": INITIAL_CANDIDATE_SCHEMA_VERSION,
        "pair_id": str(row["pair_id"]),
        "experiment_seed": int(row["replicate_seed"]),
        "initialization_workflow_id": row.get("initialization_workflow_id"),
        "source_sha256": str(row["source_sha256"]),
        "requirement_analysis": dict(row["requirement_analysis"]),
        "protocol_intent": dict(row["protocol_intent"]),
        "protocol_dsl": dict(row["protocol_dsl"]),
    }


def initial_candidate_from_workflow(
    workflow: Mapping[str, Any],
    *,
    task: Mapping[str, Any],
    initial_input_sha256: str,
    replicate_seed: int,
    pair_id: str,
    experiment_fingerprint: str,
) -> dict[str, Any]:
    options = workflow.get("options")
    if not isinstance(options, Mapping):
        raise ValueError("initialization workflow is missing options")
    if int(options.get("experiment_seed", -1)) != replicate_seed:
        raise ValueError("initialization workflow seed drift detected")
    if options.get("search_ablation") != "single_generation":
        raise ValueError("initialization workflow was not single-generation")
    if options.get("retrieval_mode") != "closed_book":
        raise ValueError("initialization workflow was not closed-book")
    source = workflow.get("model_spthy")
    analysis = workflow.get("requirement_analysis")
    intent = workflow.get("protocol_intent")
    protocol_dsl = workflow.get("protocol_dsl")
    if not isinstance(source, str) or not source.strip():
        raise ValueError("initialization workflow produced no compiled candidate")
    source_digest = sha256_text(source)
    if not all(
        isinstance(value, Mapping)
        for value in (analysis, intent, protocol_dsl)
    ):
        raise ValueError(
            "initialization workflow did not expose a complete typed candidate"
        )
    usage = (
        workflow.get("model_usage_summary", {})
        if isinstance(workflow.get("model_usage_summary"), Mapping)
        else {}
    )
    generation_events = _event_rows(workflow, "generation_attempt_events")
    if not generation_events:
        raise ValueError("initialization workflow has no generation-attempt evidence")
    if not any(
        row.get("candidate_compiled") is True
        and row.get("result_source_sha256") == source_digest
        for row in generation_events
    ):
        raise ValueError(
            "initialization candidate is not bound to compiled generation evidence"
        )
    if int(usage.get("usage_record_count", 0) or 0) < 1:
        raise ValueError(
            "initialization candidate has no provider token-usage evidence"
        )
    row: dict[str, Any] = {
        "schema_version": INITIAL_CANDIDATE_MANIFEST_SCHEMA_VERSION,
        "state": "candidate_ready",
        "experiment_fingerprint": experiment_fingerprint,
        "task_id": str(task["task_id"]),
        "task_sha256": str(task["content_sha256"]),
        "initial_input_sha256": initial_input_sha256,
        "replicate_seed": int(replicate_seed),
        "pair_id": pair_id,
        "initialization_workflow_id": workflow.get("workflow_id"),
        "initialization_workflow_requested": True,
        "source_sha256": source_digest,
        "requirement_analysis": dict(analysis),
        "protocol_intent": dict(intent),
        "protocol_dsl": dict(protocol_dsl),
        "generation_attempt_events": generation_events,
        "model_call_evidence_root_sha256": workflow.get(
            "model_call_evidence_root_sha256"
        ),
        "model_usage_summary": dict(usage),
        "initialization_tamarin_calls": int(
            workflow.get("tamarin_call_usage", 0) or 0
        ),
        "effect_eligible": int(usage.get("usage_record_count", 0) or 0) > 0,
        "terminal_state": workflow.get("state"),
        "terminal_reason": workflow.get("terminal_reason"),
    }
    row["candidate_sha256"] = canonical_sha256(_initial_candidate_wire(row))
    return row


def failed_initial_candidate(
    *,
    task: Mapping[str, Any],
    initial_input_sha256: str,
    replicate_seed: int,
    pair_id: str,
    experiment_fingerprint: str,
    terminal_reason: str,
    initialization_workflow_requested: bool = False,
    initialization_workflow_id: str | None = None,
) -> dict[str, Any]:
    return {
        "schema_version": INITIAL_CANDIDATE_MANIFEST_SCHEMA_VERSION,
        "state": "failed",
        "experiment_fingerprint": experiment_fingerprint,
        "task_id": str(task["task_id"]),
        "task_sha256": str(task["content_sha256"]),
        "initial_input_sha256": initial_input_sha256,
        "replicate_seed": int(replicate_seed),
        "pair_id": pair_id,
        "initialization_workflow_requested": bool(
            initialization_workflow_requested
        ),
        "initialization_workflow_id": initialization_workflow_id,
        "effect_eligible": False,
        "terminal_reason": terminal_reason,
    }


def load_initial_candidate_records(
    path: Path,
    *,
    experiment_fingerprint: str,
    expected_pairs: Mapping[str, Mapping[str, Any]],
    completed_records: list[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    if not path.is_file():
        if completed_records:
            raise ValueError(
                "resume records exist without the paired initial-candidate manifest"
            )
        return []
    rows = [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    seen: set[str] = set()
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("initial-candidate manifest row is not an object")
        pair_id = row.get("pair_id")
        if not isinstance(pair_id, str) or pair_id in seen:
            raise ValueError("initial-candidate manifest has duplicate/invalid pair_id")
        seen.add(pair_id)
        expected = expected_pairs.get(pair_id)
        if not isinstance(expected, Mapping):
            raise ValueError("initial-candidate manifest contains an unknown pair")
        if row.get("schema_version") != INITIAL_CANDIDATE_MANIFEST_SCHEMA_VERSION:
            raise ValueError("initial-candidate manifest schema drift detected")
        if row.get("experiment_fingerprint") != experiment_fingerprint:
            raise ValueError("initial-candidate experiment fingerprint drift detected")
        for key in (
            "task_id", "task_sha256", "initial_input_sha256",
            "replicate_seed", "pair_id",
        ):
            if row.get(key) != expected.get(key):
                raise ValueError(
                    f"initial-candidate manifest binding drift detected: {key}"
                )
        if row.get("state") == "candidate_ready":
            wire = _initial_candidate_wire(row)
            if row.get("candidate_sha256") != canonical_sha256(wire):
                raise ValueError("initial-candidate content hash drift detected")
        elif row.get("state") != "failed":
            raise ValueError("initial-candidate manifest state is invalid")
    completed_pairs = {
        str(row.get("pair_id")) for row in completed_records
    }
    if not completed_pairs.issubset(seen):
        raise ValueError("completed condition row has no bound initial candidate")
    rows_by_pair = {str(row["pair_id"]): row for row in rows}
    for completed in completed_records:
        manifest_row = rows_by_pair[str(completed.get("pair_id"))]
        if completed.get("paired_initial_candidate_sha256") is not None:
            if (
                manifest_row.get("state") != "candidate_ready"
                or completed.get("paired_initial_candidate_sha256")
                != manifest_row.get("candidate_sha256")
                or completed.get("paired_initial_candidate_source_sha256")
                != manifest_row.get("source_sha256")
            ):
                raise ValueError(
                    "completed condition initial-candidate binding drift detected"
                )
    return rows


def search_profile(condition: str) -> dict[str, Any]:
    if condition not in CONDITIONS:
        raise ValueError(f"unknown Phase-4 condition: {condition}")
    return {
        "condition": condition,
        "beam_width": 1 if condition == "single_generation" else 3,
        "max_rounds": 1 if condition == "single_generation" else MAX_ROUNDS,
        "candidate_dedup": condition != "no_candidate_dedup",
        "transposition_table": condition != "no_transposition_table",
        "verification_cache": condition != "no_verification_cache",
        "trajectory_retrieval": condition != "no_trajectory_retrieval",
        "graph_retrieval": condition != "full_search_no_graphrag",
    }


def _required_contract_string(
    payload: Mapping[str, Any], key: str, *, label: str
) -> str:
    value = payload.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"runtime health is missing {label}.{key}")
    return value


def build_experiment_contract(
    *,
    dataset: Mapping[str, Any],
    health: Mapping[str, Any],
    schedule: list[Mapping[str, Any]],
    task_inputs: Mapping[str, Mapping[str, str]],
    base_url: str,
    model_call_budget: int,
    tamarin_call_budget: int,
    deadline_seconds: int,
    condition_provider_attempt_budget: int,
    condition_token_budget: int,
    design_seed: int,
    baseline_condition: str,
) -> dict[str, Any]:
    if health.get("status") != "ok":
        raise ValueError("runtime health is not ready for a Phase-4 experiment")
    runtime = health.get("generation_contract")
    if not isinstance(runtime, Mapping):
        raise ValueError("runtime health is missing generation_contract")
    prompt_version = _required_contract_string(
        runtime, "prompt_version", label="generation_contract"
    )
    model = _required_contract_string(
        runtime, "model", label="generation_contract"
    )
    runtime_code_sha256 = _required_contract_string(
        runtime, "runtime_code_sha256", label="generation_contract"
    )
    rag_index_version = _required_contract_string(
        runtime, "rag_index_version", label="generation_contract"
    )
    search_schema = _required_contract_string(
        runtime, "search_ablation_schema_version", label="generation_contract"
    )
    seed_support = _required_contract_string(
        runtime, "paired_experiment_seed_support", label="generation_contract"
    )
    if seed_support != "prompt_and_evidence":
        raise ValueError("runtime does not bind paired replicate seeds to generation evidence")
    initial_candidate_support = _required_contract_string(
        runtime, "paired_initial_candidate_support", label="generation_contract"
    )
    if (
        initial_candidate_support
        != "validated_requirement_analysis_and_typed_dsl_replay"
    ):
        raise ValueError(
            "runtime cannot replay one validated initial candidate across conditions"
        )
    supported = runtime.get("search_ablations")
    if not isinstance(supported, list) or not set(CONDITIONS).issubset(
        {str(item) for item in supported}
    ):
        raise ValueError("runtime does not support the frozen Phase-4 conditions")
    build_version = dataset.get("build_version")
    if not isinstance(build_version, str) or not build_version.strip():
        raise ValueError("frozen Phase-4 dataset is missing build_version")
    release = health.get("release")
    if not isinstance(release, Mapping) or release.get("verified") is not True:
        raise ValueError("runtime release identity is not verified")
    build_id = _required_contract_string(release, "build_id", label="release")
    source_tree_sha256 = _required_contract_string(
        release, "source_tree_sha256", label="release"
    )
    manifest_sha256 = _required_contract_string(
        release, "manifest_sha256", label="release"
    )
    checks = health.get("checks")
    tamarin = checks.get("tamarin") if isinstance(checks, Mapping) else None
    if not isinstance(tamarin, Mapping) or tamarin.get("ok") is not True:
        raise ValueError("runtime Tamarin check is not ready")
    tamarin_version = _required_contract_string(
        tamarin, "version", label="checks.tamarin"
    )
    if re.search(r"\b(?:fake|mock|test)\b", tamarin_version, re.IGNORECASE):
        raise ValueError(
            "production Phase-4 experiment refuses a fake, mock, or test Tamarin"
        )
    tamarin_binary_sha256 = _required_contract_string(
        tamarin, "binary_sha256", label="checks.tamarin"
    )
    if not re.fullmatch(r"[0-9a-f]{64}", tamarin_binary_sha256):
        raise ValueError("runtime Tamarin binary hash is invalid")
    provider = health.get("generation_provider")
    if (
        not isinstance(provider, Mapping)
        or provider.get("active") != "deepseek"
        or provider.get("deepseek_configured") is not True
    ):
        raise ValueError("runtime DeepSeek provider is not ready")
    selected_conditions = list(
        dict.fromkeys(str(spec["condition"]) for spec in schedule)
    )
    replicate_seeds = list(
        dict.fromkeys(int(spec["replicate_seed"]) for spec in schedule)
    )
    if len(replicate_seeds) < MIN_REPLICATES:
        raise ValueError("paired experiment contract requires at least three seeds")
    if baseline_condition not in selected_conditions:
        raise ValueError("paired baseline condition is not in the experiment schedule")
    pair_members: dict[str, list[Mapping[str, Any]]] = {}
    task_seed_coverage: dict[str, set[int]] = {}
    for spec in schedule:
        pair_members.setdefault(str(spec["pair_id"]), []).append(spec)
        task_id = str(spec["task"]["task_id"])
        task_seed_coverage.setdefault(task_id, set()).add(
            int(spec["replicate_seed"])
        )
        controlled = task_inputs.get(task_id)
        if (
            not isinstance(controlled, Mapping)
            or spec.get("initial_source_sha256")
            != controlled.get("broken_source_sha256")
        ):
            raise ValueError(
                f"paired schedule initial-input binding drift for {task_id}"
            )
    for pair_id, members in pair_members.items():
        member_conditions = [str(spec["condition"]) for spec in members]
        initial_hashes = {str(spec["initial_source_sha256"]) for spec in members}
        if sorted(member_conditions) != sorted(selected_conditions):
            raise ValueError(f"paired block {pair_id} does not contain every condition exactly once")
        if len(initial_hashes) != 1:
            raise ValueError(f"paired block {pair_id} does not share one initial input")
    expected_seed_set = set(replicate_seeds)
    if not task_seed_coverage or any(
        observed != expected_seed_set
        for observed in task_seed_coverage.values()
    ):
        raise ValueError("every selected task must contain every replicate seed")
    rag_authorized = any(
        spec["task"].get("rag_authorized") is True for spec in schedule
    )
    rag_corpus_hash = runtime.get("rag_corpus_hash")
    rag_graph_hash = runtime.get("rag_graph_hash")
    if rag_authorized and not isinstance(rag_corpus_hash, str):
        raise ValueError("RAG-authorized experiment is missing its corpus hash")
    if (
        rag_authorized
        and any(search_profile(condition)["graph_retrieval"] for condition in selected_conditions)
        and not isinstance(rag_graph_hash, str)
    ):
        raise ValueError("graph-authorized experiment is missing its graph hash")
    contract: dict[str, Any] = {
        "schema_version": EXPERIMENT_CONTRACT_SCHEMA_VERSION,
        "dataset": {
            "sha256": dataset["dataset_sha256"],
            "schema_version": dataset.get("schema_version"),
            "build_version": build_version,
            "task_count": len(dataset.get("tasks", [])),
        },
        "runtime": {
            "api_base_url": base_url.rstrip("/"),
            "build_id": build_id,
            "source_tree_sha256": source_tree_sha256,
            "manifest_sha256": manifest_sha256,
            "runtime_code_sha256": runtime_code_sha256,
            "tamarin_version": tamarin_version,
            "tamarin_binary_sha256": tamarin_binary_sha256,
        },
        "generation": {
            "provider": "deepseek",
            "model": model,
            "prompt_version": prompt_version,
            "paired_experiment_seed_support": seed_support,
            "paired_initial_candidate_support": initial_candidate_support,
        },
        "design": {
            "schema_version": EXPERIMENT_DESIGN_SCHEMA_VERSION,
            "paired": True,
            "initial_input_policy": (
                "same_frozen_mutant_source_within_task_seed_pair"
            ),
            "initial_candidate_policy": (
                "one_closed_book_model_generated_requirement_analysis_and_typed_dsl_"
                "replayed_within_each_task_seed_pair"
            ),
            "initial_candidate_manifest_schema_version": (
                INITIAL_CANDIDATE_MANIFEST_SCHEMA_VERSION
            ),
            "pair_key_fields": [
                "task_id", "task_sha256", "replicate_seed",
                "initial_source_sha256",
            ],
            "condition_order_policy": "randomized_cyclic_latin_square",
            "design_seed": int(design_seed),
            "replicate_seeds": replicate_seeds,
            "minimum_replicates": MIN_REPLICATES,
            "baseline_condition": baseline_condition,
            "condition_position_counts": condition_position_counts(
                schedule, selected_conditions
            ),
            "shared_global_budget": False,
        },
        "rag": {
            "index_version": rag_index_version,
            "corpus_hash": rag_corpus_hash,
            "governance_corpus_hash": runtime.get(
                "rag_governance_corpus_hash"
            ),
            "model_level_index_sha256": runtime.get(
                "rag_model_level_index_sha256"
            ),
            "graph_hash": rag_graph_hash,
        },
        "search": {
            "ablation_schema_version": search_schema,
            "conditions": selected_conditions,
            "profiles": {
                condition: search_profile(condition)
                for condition in selected_conditions
            },
        },
        "budget": {
            "model_calls_per_task": model_call_budget,
            "tamarin_calls_per_task": tamarin_call_budget,
            "workflow_timeout_seconds": WORKFLOW_TIMEOUT_SECONDS,
            "wall_seconds_per_task": deadline_seconds,
            "provider_attempts_per_condition": condition_provider_attempt_budget,
            "tokens_per_condition": condition_token_budget,
            "initialization_workflows_per_task_seed_pair": 1,
            "initialization_budget_charged_to_conditions": False,
            "shared_global_token_or_attempt_budget": False,
        },
        "schedule": [
            {
                "task_id": str(spec["task"]["task_id"]),
                "task_sha256": str(spec["task"]["content_sha256"]),
                "initial_source_sha256": str(spec["initial_source_sha256"]),
                "condition": str(spec["condition"]),
                "replicate_seed": int(spec["replicate_seed"]),
                "pair_id": str(spec["pair_id"]),
                "block_index": int(spec["block_index"]),
                "condition_position": int(spec["condition_position"]),
                "rag_authorized": spec["task"].get("rag_authorized") is True,
            }
            for spec in schedule
        ],
    }
    contract["experiment_fingerprint"] = canonical_sha256(contract)
    return contract


def run_key_for(
    *,
    experiment_fingerprint: str,
    task: Mapping[str, Any],
    condition: str,
    initial_source_sha256: str,
    replicate_seed: int,
    pair_id: str,
) -> str:
    return canonical_sha256(
        {
            "schema_version": "phase4-run-key/3.0",
            "experiment_fingerprint": experiment_fingerprint,
            "task_id": str(task["task_id"]),
            "task_sha256": str(task["content_sha256"]),
            "initial_source_sha256": initial_source_sha256,
            "condition": condition,
            "replicate_seed": int(replicate_seed),
            "pair_id": pair_id,
            "search_profile": search_profile(condition),
        }
    )


def load_resume_records(
    *,
    records_path: Path,
    contract_path: Path,
    expected_contract: Mapping[str, Any],
    expected_runs: Mapping[str, Mapping[str, Any]],
) -> list[dict[str, Any]]:
    if not contract_path.is_file():
        raise ValueError("resume refused: EXPERIMENT-CONTRACT.json is missing")
    saved_contract = json.loads(contract_path.read_text(encoding="utf-8"))
    if saved_contract != dict(expected_contract):
        raise ValueError("resume refused: experiment contract drift detected")
    if not records_path.is_file():
        return []
    rows = [
        json.loads(line)
        for line in records_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    retained: list[dict[str, Any]] = []
    seen: set[str] = set()
    fingerprint = str(expected_contract["experiment_fingerprint"])
    for row in rows:
        run_key = row.get("run_key")
        if not isinstance(run_key, str) or run_key not in expected_runs:
            raise ValueError("resume refused: result has an unknown run_key")
        if row.get("experiment_fingerprint") != fingerprint:
            raise ValueError("resume refused: result fingerprint mismatch")
        expected = expected_runs[run_key]
        for key in (
            "task_id", "task_sha256", "initial_source_sha256", "condition",
            "replicate_seed", "pair_id", "condition_position",
        ):
            if str(row.get(key)) != str(expected[key]):
                raise ValueError(f"resume refused: result {key} mismatch")
        if row.get("state") == "blocked_without_call":
            continue
        if run_key in seen:
            raise ValueError("resume refused: duplicate completed run_key")
        seen.add(run_key)
        retained.append(dict(row))
    return retained


def _event_rows(workflow: Mapping[str, Any], field: str) -> list[dict[str, Any]]:
    return [
        dict(row)
        for row in workflow.get(field, [])
        if isinstance(row, Mapping)
    ]


def record_for(workflow: Mapping[str, Any], *, task: Mapping[str, Any],
               condition: str, elapsed: float, initial_source_sha256: str,
               run_key: str | None = None,
               experiment_fingerprint: str | None = None,
               replicate_seed: int = DEFAULT_BASE_SEED,
               pair_id: str | None = None,
               block_index: int = 0,
               condition_position: int = 1,
               initial_candidate: Mapping[str, Any] | None = None) -> dict[str, Any]:
    duplicate_events = [
        row for row in workflow.get("duplicate_candidates", [])
        if isinstance(row, Mapping)
        and row.get("category") in DUPLICATE_CATEGORIES
    ]
    category_counts = Counter(str(row["category"]) for row in duplicate_events)
    duplicate_candidate_ids = {
        str(
            row.get("candidate_event_id")
            or canonical_sha256(
                {
                    "round": row.get("round"),
                    "source_sha256": row.get("source_sha256"),
                    "patch_signature": row.get("patch_signature"),
                }
            )[:24]
        )
        for row in duplicate_events
    }
    metrics = (
        workflow.get("search_metrics", {})
        if isinstance(workflow.get("search_metrics"), Mapping)
        else {}
    )
    candidate_count = int(metrics.get("candidate_generation_count", 0) or 0)
    if len(duplicate_candidate_ids) > candidate_count:
        raise ValueError(
            "workflow duplicate evidence exceeds its candidate generation count"
        )
    patch_events = _event_rows(workflow, "patch_attempt_events")
    workflow_generation_events = _event_rows(
        workflow, "generation_attempt_events"
    )
    initialization_generation_events = (
        _event_rows(initial_candidate, "generation_attempt_events")
        if isinstance(initial_candidate, Mapping)
        else []
    )
    generation_events = (
        initialization_generation_events or workflow_generation_events
    )
    verification_events = _event_rows(workflow, "candidate_verification_events")
    patch_request_count = int(workflow.get("patch_request_count", 0) or 0)
    if "patch_request_count" not in workflow:
        patch_request_count = sum(
            row.get("provider_called") is not False
            and row.get("purpose") == "propose_protocol_dsl_patch"
            for row in workflow.get("model_call_records", [])
            if isinstance(row, Mapping)
        )
    usage = workflow.get("model_usage_summary", {}) if isinstance(workflow.get("model_usage_summary"), Mapping) else {}
    initialization_usage = (
        initial_candidate.get("model_usage_summary", {})
        if isinstance(initial_candidate, Mapping)
        and isinstance(initial_candidate.get("model_usage_summary"), Mapping)
        else {}
    )
    failure = workflow.get("structured_failure", {}) if isinstance(workflow.get("structured_failure"), Mapping) else {}
    failure_codes = [
        str(code)
        for code in failure.get("failure_codes", [])
        if isinstance(code, str)
    ]
    failure_codes.extend(
        str(row["failure_code"])
        for row in patch_events
        if row.get("outcome") == "failed"
        and isinstance(row.get("failure_code"), str)
    )
    failure_codes = list(dict.fromkeys(failure_codes))
    accepted = workflow.get("accepted") is True
    first_generation = next(
        (
            row for row in generation_events
            if row.get("category") == "initial_candidate_generation"
        ),
        None,
    )
    first_structured_output_schema_valid = (
        bool(first_generation.get("parser_accepted"))
        if isinstance(first_generation, Mapping)
        and isinstance(first_generation.get("parser_accepted"), bool)
        else None
    )
    first_verification = next(
        (
            row for row in verification_events
            if int(row.get("round", 0) or 0) == 1
        ),
        None,
    )
    if (
        isinstance(initial_candidate, Mapping)
        and isinstance(first_verification, Mapping)
        and first_verification.get("source_sha256")
        != initial_candidate.get("source_sha256")
    ):
        raise ValueError(
            "condition did not verify the pair's frozen initial candidate first"
        )
    first_parsable = (
        bool(first_verification.get("parser_accepted"))
        if isinstance(first_verification, Mapping)
        and isinstance(first_verification.get("parser_accepted"), bool)
        else False
        if isinstance(initial_candidate, Mapping)
        or isinstance(first_generation, Mapping)
        else None
    )
    first_executable = (
        bool(first_verification.get("executability_passed"))
        if isinstance(first_verification, Mapping)
        and isinstance(first_verification.get("executability_passed"), bool)
        else False
        if first_parsable is not None
        else None
    )
    model_duplicate_ids = {
        str(row.get("candidate_event_id"))
        for row in duplicate_events
        if row.get("category") == "model_generation_duplicate"
        and row.get("candidate_event_id")
    }
    patch_applied_count = sum(
        row.get("category") == "patch_applied"
        and row.get("outcome") == "accepted"
        for row in patch_events
    )
    classified_patch_count = sum(
        row.get("classification_status") == "classified"
        and isinstance(row.get("category"), str)
        and (
            row.get("outcome") == "accepted"
            or isinstance(row.get("failure_code"), str)
        )
        for row in patch_events
    )
    failed_patch_events = [
        row for row in patch_events if row.get("outcome") == "failed"
    ]
    patch_duplicate_events = [
        row
        for row in patch_events
        if row.get("category")
        in {
            "patch_duplicate_insertion",
            "patch_operation_duplicate",
            "patch_ast_equivalent_duplicate",
        }
    ]
    patch_prompt_usage = (
        workflow.get("patch_prompt_usage", {})
        if isinstance(workflow.get("patch_prompt_usage"), Mapping)
        else {}
    )
    patch_compaction_rows = [
        row
        for row in patch_prompt_usage.get("compaction", [])
        if isinstance(row, Mapping)
    ]
    patch_baseline_prompt_chars = sum(
        int(row.get("baseline_prompt_chars", 0) or 0)
        for row in patch_compaction_rows
    )
    patch_compact_prompt_chars = sum(
        int(row.get("compact_prompt_chars", 0) or 0)
        for row in patch_compaction_rows
    )
    initialization_model_calls = int(
        initialization_usage.get("call_count", 0) or 0
    )
    workflow_model_calls = int(usage.get("call_count", 0) or 0)
    initialization_prompt_tokens = int(
        initialization_usage.get("prompt_tokens", 0) or 0
    )
    initialization_completion_tokens = int(
        initialization_usage.get("completion_tokens", 0) or 0
    )
    initialization_tokens = int(
        initialization_usage.get("total_tokens", 0) or 0
    )
    workflow_prompt_tokens = int(usage.get("prompt_tokens", 0) or 0)
    workflow_completion_tokens = int(
        usage.get("completion_tokens", 0) or 0
    )
    workflow_tokens = int(usage.get("total_tokens", 0) or 0)
    return {
        "task_id": task["task_id"], "task_sha256": task["content_sha256"],
        "initial_source_sha256": initial_source_sha256,
        "run_key": run_key,
        "experiment_fingerprint": experiment_fingerprint,
        "replicate_seed": int(replicate_seed),
        "pair_id": pair_id,
        "block_index": int(block_index),
        "condition_position": int(condition_position),
        "condition": condition, "workflow_id": workflow.get("workflow_id"),
        "initialization_workflow_id": (
            initial_candidate.get("initialization_workflow_id")
            if isinstance(initial_candidate, Mapping)
            else None
        ),
        "paired_initial_candidate_sha256": (
            initial_candidate.get("candidate_sha256")
            if isinstance(initial_candidate, Mapping)
            else None
        ),
        "paired_initial_candidate_source_sha256": (
            initial_candidate.get("source_sha256")
            if isinstance(initial_candidate, Mapping)
            else None
        ),
        "paired_initial_candidate_replayed": bool(
            isinstance(initial_candidate, Mapping)
            and isinstance(first_verification, Mapping)
            and first_verification.get("source_sha256")
            == initial_candidate.get("source_sha256")
        ),
        "state": workflow.get("state"), "accepted": accepted,
        "repair_success": bool(accepted and patch_request_count > 0),
        "final_property_pass": accepted,
        "first_parsable": first_parsable,
        "first_structured_output_schema_valid": (
            first_structured_output_schema_valid
        ),
        "first_executable": first_executable,
        "repair_rounds": patch_request_count,
        "patch_request_count": patch_request_count,
        "candidate_generation_count": candidate_count,
        "duplicate_state_rate": (
            round(len(duplicate_candidate_ids) / candidate_count, 6)
            if candidate_count else 0.0
        ),
        "duplicate_candidate_count": len(duplicate_candidate_ids),
        "model_generation_duplicate_count": category_counts[
            "model_generation_duplicate"
        ],
        "model_duplicate_candidate_rate": (
            round(len(model_duplicate_ids) / candidate_count, 6)
            if candidate_count else 0.0
        ),
        "ast_equivalent_duplicate_count": category_counts[
            "ast_equivalent_duplicate"
        ],
        "search_state_duplicate_count": category_counts[
            "search_state_duplicate"
        ],
        "patch_no_op_count": sum(
            row.get("category") == "patch_no_op" for row in patch_events
        ),
        "patch_schema_validation_failure_count": sum(
            row.get("category") == "patch_schema_validation_failure"
            for row in patch_events
        ),
        "patch_duplicate_insertion_count": sum(
            row.get("category") == "patch_duplicate_insertion"
            for row in patch_events
        ),
        "patch_operation_duplicate_count": sum(
            row.get("category") == "patch_operation_duplicate"
            for row in patch_events
        ),
        "patch_ast_diff_duplicate_count": sum(
            row.get("category") == "patch_ast_equivalent_duplicate"
            for row in patch_events
        ),
        "patch_strategy_switch_count": sum(
            row.get("retry_action") == "switch_repair_strategy"
            for row in patch_events
        ),
        "patch_duplicate_handled_count": sum(
            isinstance(row.get("retry_action"), str)
            and row.get("retry_action")
            in {
                "retry_same_strategy",
                "switch_repair_strategy",
                "switch_search_branch",
                "terminate_patch_budget_exhausted",
            }
            for row in patch_duplicate_events
        ),
        "patch_duplicate_exception_abort_count": sum(
            not isinstance(row.get("retry_action"), str)
            or row.get("retry_action") == "raise_duplicate_exception"
            for row in patch_duplicate_events
        ),
        "patch_response_count": len(patch_events),
        "patch_response_classified_count": classified_patch_count,
        "patch_response_unclassified_count": (
            len(patch_events) - classified_patch_count
        ),
        "patch_failure_count": len(failed_patch_events),
        "patch_failure_terminal_reason_count": sum(
            isinstance(row.get("termination_reason"), str)
            and bool(row.get("termination_reason"))
            for row in failed_patch_events
        ),
        "patch_response_classification_rate": (
            round(classified_patch_count / len(patch_events), 6)
            if patch_events
            else None
        ),
        "patch_failure_terminal_reason_coverage": (
            round(
                sum(
                    isinstance(row.get("termination_reason"), str)
                    and bool(row.get("termination_reason"))
                    for row in failed_patch_events
                )
                / len(failed_patch_events),
                6,
            )
            if failed_patch_events
            else None
        ),
        "patch_pre_tamarin_rejection_count": sum(
            row.get("outcome") == "failed"
            and row.get("blocked_before_tamarin") is True
            and row.get("tamarin_invoked") is False
            for row in patch_events
        ),
        "patch_prompt_tokens": int(patch_prompt_usage.get("prompt_tokens", 0) or 0),
        "patch_baseline_prompt_chars": patch_baseline_prompt_chars,
        "patch_compact_prompt_chars": patch_compact_prompt_chars,
        "patch_prompt_char_reduction_ratio": (
            round(
                1.0
                - (patch_compact_prompt_chars / patch_baseline_prompt_chars),
                6,
            )
            if patch_baseline_prompt_chars
            else None
        ),
        "patch_applied_count": patch_applied_count,
        "patch_application_rate": (
            round(patch_applied_count / patch_request_count, 6)
            if patch_request_count else None
        ),
        "tamarin_calls": int(workflow.get("tamarin_call_usage", 0) or 0),
        "initialization_model_calls": initialization_model_calls,
        "workflow_model_calls": workflow_model_calls,
        "model_calls": initialization_model_calls + workflow_model_calls,
        "initialization_prompt_tokens": initialization_prompt_tokens,
        "workflow_prompt_tokens": workflow_prompt_tokens,
        "prompt_tokens": initialization_prompt_tokens + workflow_prompt_tokens,
        "initialization_completion_tokens": initialization_completion_tokens,
        "workflow_completion_tokens": workflow_completion_tokens,
        "completion_tokens": (
            initialization_completion_tokens + workflow_completion_tokens
        ),
        "initialization_tokens": initialization_tokens,
        "workflow_tokens": workflow_tokens,
        "tokens": initialization_tokens + workflow_tokens,
        "latency_seconds": round(elapsed, 3),
        "failure_codes": failure_codes,
        "terminal_reason": workflow.get("terminal_reason"),
        "effect_eligible": (
            int(initialization_usage.get("usage_record_count", 0) or 0) > 0
            if isinstance(initial_candidate, Mapping)
            else int(usage.get("usage_record_count", 0) or 0) > 0
        ),
        "strict_acceptance": workflow.get("strict_acceptance"),
        "search_state_sha256": (workflow.get("search_state") or {}).get("state_sha256") if isinstance(workflow.get("search_state"), Mapping) else None,
    }


def wilson_interval(successes: int, total: int, z: float = 1.959963984540054) -> list[float] | None:
    if total <= 0:
        return None
    proportion = successes / total
    denominator = 1.0 + (z * z / total)
    center = (proportion + z * z / (2 * total)) / denominator
    margin = (
        z
        * math.sqrt(
            proportion * (1 - proportion) / total
            + z * z / (4 * total * total)
        )
        / denominator
    )
    return [round(max(0.0, center - margin), 6), round(min(1.0, center + margin), 6)]


def _percentile(values: list[float], probability: float) -> float:
    ordered = sorted(values)
    if not ordered:
        raise ValueError("cannot compute a percentile of no values")
    position = (len(ordered) - 1) * probability
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return ordered[lower]
    fraction = position - lower
    return ordered[lower] * (1 - fraction) + ordered[upper] * fraction


def _metric_components(
    metric: str, rows: list[Mapping[str, Any]]
) -> dict[str, Any]:
    definition = PRIMARY_METRIC_DEFINITIONS[metric]
    kind = str(definition["kind"])
    if kind == "binary_rate":
        field = str(definition["field"])
        observed = [row.get(field) for row in rows if isinstance(row.get(field), bool)]
        numerator = sum(value is True for value in observed)
        denominator = len(observed)
        return {
            "estimate": numerator / denominator if denominator else None,
            "numerator": numerator,
            "denominator": denominator,
            "missing": len(rows) - denominator,
        }
    if kind == "ratio":
        numerator = sum(
            int(row.get(str(definition["numerator_field"]), 0) or 0)
            for row in rows
        )
        denominator = sum(
            int(row.get(str(definition["denominator_field"]), 0) or 0)
            for row in rows
        )
        return {
            "estimate": numerator / denominator if denominator else None,
            "numerator": numerator,
            "denominator": denominator,
            "missing": 0,
        }
    if kind == "cost_per_success":
        successes = sum(row.get("final_property_pass") is True for row in rows)
        cost = sum(
            int(row.get(str(definition["cost_field"]), 0) or 0) for row in rows
        )
        return {
            "estimate": cost / successes if successes else None,
            "numerator": cost,
            "denominator": successes,
            "missing": 0,
        }
    raise ValueError(f"unknown primary metric kind: {kind}")


def _bootstrap_metric_ci(
    metric: str,
    rows: list[Mapping[str, Any]],
    *,
    seed_material: str,
    replicates: int = BOOTSTRAP_REPLICATES,
) -> list[float] | None:
    if not rows:
        return None
    rng = random.Random(int(canonical_sha256(seed_material)[:16], 16))
    clusters: dict[str, list[Mapping[str, Any]]] = {}
    for index, row in enumerate(rows):
        cluster_id = str(row.get("task_id") or f"row:{index}")
        clusters.setdefault(cluster_id, []).append(row)
    cluster_ids = list(clusters)
    estimates: list[float] = []
    for _ in range(replicates):
        sample = [
            row
            for _index in range(len(cluster_ids))
            for row in clusters[cluster_ids[rng.randrange(len(cluster_ids))]]
        ]
        estimate = _metric_components(metric, sample)["estimate"]
        if isinstance(estimate, (int, float)):
            estimates.append(float(estimate))
    if not estimates:
        return None
    return [
        round(_percentile(estimates, 0.025), 6),
        round(_percentile(estimates, 0.975), 6),
    ]


def primary_metric_summary(
    rows: list[Mapping[str, Any]], *, seed_material: str
) -> dict[str, Any]:
    metrics: dict[str, Any] = {}
    for metric, definition in PRIMARY_METRIC_DEFINITIONS.items():
        components = _metric_components(metric, rows)
        task_cluster_interval = _bootstrap_metric_ci(
            metric,
            rows,
            seed_material=f"{seed_material}:{metric}:task-cluster",
        )
        if definition["kind"] in {"binary_rate", "ratio"}:
            interval = wilson_interval(
                int(components["numerator"]), int(components["denominator"])
            )
            method = "wilson_score_95"
        else:
            interval = task_cluster_interval
            method = "task_cluster_bootstrap_percentile_95"
        metrics[metric] = {
            **components,
            "estimate": (
                round(float(components["estimate"]), 6)
                if isinstance(components["estimate"], (int, float))
                else None
            ),
            "confidence_interval_95": interval,
            "confidence_method": method,
            "task_cluster_bootstrap_confidence_interval_95": (
                task_cluster_interval
            ),
            "higher_is_better": bool(definition["higher_is_better"]),
            "definition": str(definition["definition"]),
        }
    return metrics


def exact_mcnemar_p(condition_only: int, baseline_only: int) -> float:
    discordant = condition_only + baseline_only
    if discordant == 0:
        return 1.0
    tail = sum(
        math.comb(discordant, index)
        for index in range(0, min(condition_only, baseline_only) + 1)
    ) / (2 ** discordant)
    return min(1.0, 2.0 * tail)


def paired_metric_analysis(
    records: list[dict[str, Any]],
    *,
    conditions: list[str],
    baseline_condition: str,
    seed_material: str,
) -> dict[str, Any]:
    by_pair: dict[str, dict[str, dict[str, Any]]] = {}
    duplicate_cells: list[dict[str, str]] = []
    for row in records:
        pair_id = row.get("pair_id")
        condition = row.get("condition")
        if not isinstance(pair_id, str) or condition not in conditions:
            continue
        cell = by_pair.setdefault(pair_id, {})
        if condition in cell:
            duplicate_cells.append({"pair_id": pair_id, "condition": str(condition)})
        cell[str(condition)] = row
    if duplicate_cells:
        raise ValueError("paired analysis received duplicate pair-condition cells")
    output: dict[str, Any] = {}
    for condition in conditions:
        if condition == baseline_condition:
            continue
        pairs = [
            (cell[condition], cell[baseline_condition])
            for cell in by_pair.values()
            if condition in cell
            and baseline_condition in cell
            and cell[condition].get("effect_eligible") is True
            and cell[baseline_condition].get("effect_eligible") is True
        ]
        pair_clusters: dict[str, list[tuple[dict[str, Any], dict[str, Any]]]] = {}
        for index, pair in enumerate(pairs):
            condition_task = pair[0].get("task_id")
            baseline_task = pair[1].get("task_id")
            if condition_task != baseline_task:
                raise ValueError("paired rows disagree on task_id")
            cluster_id = str(condition_task or f"pair:{index}")
            pair_clusters.setdefault(cluster_id, []).append(pair)
        cluster_ids = list(pair_clusters)
        metric_rows: dict[str, Any] = {}
        for metric, definition in PRIMARY_METRIC_DEFINITIONS.items():
            condition_rows = [pair[0] for pair in pairs]
            baseline_rows = [pair[1] for pair in pairs]
            condition_estimate = _metric_components(metric, condition_rows)["estimate"]
            baseline_estimate = _metric_components(metric, baseline_rows)["estimate"]
            difference = (
                float(condition_estimate) - float(baseline_estimate)
                if isinstance(condition_estimate, (int, float))
                and isinstance(baseline_estimate, (int, float))
                else None
            )
            bootstrap_differences: list[float] = []
            if pairs:
                rng = random.Random(
                    int(
                        canonical_sha256(
                            f"{seed_material}:{condition}:{baseline_condition}:{metric}"
                        )[:16],
                        16,
                    )
                )
                for _ in range(BOOTSTRAP_REPLICATES):
                    sample = [
                        pair
                        for _index in range(len(cluster_ids))
                        for pair in pair_clusters[
                            cluster_ids[rng.randrange(len(cluster_ids))]
                        ]
                    ]
                    left = _metric_components(metric, [pair[0] for pair in sample])["estimate"]
                    right = _metric_components(metric, [pair[1] for pair in sample])["estimate"]
                    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
                        bootstrap_differences.append(float(left) - float(right))
            interval = (
                [
                    round(_percentile(bootstrap_differences, 0.025), 6),
                    round(_percentile(bootstrap_differences, 0.975), 6),
                ]
                if bootstrap_differences
                else None
            )
            metric_payload: dict[str, Any] = {
                "n_pairs": len(pairs),
                "n_task_clusters": len(pair_clusters),
                "condition_estimate": (
                    round(float(condition_estimate), 6)
                    if isinstance(condition_estimate, (int, float)) else None
                ),
                "baseline_estimate": (
                    round(float(baseline_estimate), 6)
                    if isinstance(baseline_estimate, (int, float)) else None
                ),
                "condition_minus_baseline": (
                    round(difference, 6) if difference is not None else None
                ),
                "paired_bootstrap_confidence_interval_95": interval,
                "higher_is_better": bool(definition["higher_is_better"]),
            }
            if definition["kind"] == "binary_rate":
                field = str(definition["field"])
                condition_only = sum(
                    pair[0].get(field) is True and pair[1].get(field) is False
                    for pair in pairs
                )
                baseline_only = sum(
                    pair[0].get(field) is False and pair[1].get(field) is True
                    for pair in pairs
                )
                metric_payload["mcnemar_exact_two_sided_p"] = round(
                    exact_mcnemar_p(condition_only, baseline_only), 6
                )
                metric_payload["discordant"] = {
                    "condition_only": condition_only,
                    "baseline_only": baseline_only,
                }
            metric_rows[metric] = metric_payload
        output[condition] = metric_rows
    complete_pairs = sum(
        set(cell) == set(conditions) for cell in by_pair.values()
    )
    return {
        "schema_version": STATISTICS_SCHEMA_VERSION,
        "baseline_condition": baseline_condition,
        "difference_direction": "condition_minus_baseline",
        "confidence_level": 0.95,
        "bootstrap_replicates": BOOTSTRAP_REPLICATES,
        "bootstrap_unit": "task_cluster_preserving_seed_pairs",
        "observed_pair_count": len(by_pair),
        "complete_pair_count": complete_pairs,
        "comparisons": output,
    }


def summarize(
    records: list[dict[str, Any]], *, conditions: list[str] | None = None
) -> dict[str, Any]:
    result: dict[str, Any] = {}
    selected_conditions = conditions or [
        condition
        for condition in CONDITIONS
        if any(row.get("condition") == condition for row in records)
    ]
    for condition in selected_conditions:
        rows = [row for row in records if row["condition"] == condition]
        eligible = [row for row in rows if row.get("effect_eligible")]
        accepted = sum(row.get("accepted") is True for row in eligible)
        repair = sum(row.get("repair_success") is True for row in eligible)
        result[condition] = {
            "scheduled": len(rows), "effect_eligible": len(eligible),
            "repair_success_rate": repair / len(eligible) if eligible else None,
            "accepted_rate": accepted / len(eligible) if eligible else None,
            "average_repair_rounds": sum(row["repair_rounds"] for row in eligible) / len(eligible) if eligible else None,
            "average_duplicate_state_rate": sum(row["duplicate_state_rate"] for row in eligible) / len(eligible) if eligible else None,
            "model_generation_duplicates": sum(
                int(row.get("model_generation_duplicate_count", 0)) for row in rows
            ),
            "ast_equivalent_duplicates": sum(
                int(row.get("ast_equivalent_duplicate_count", 0)) for row in rows
            ),
            "patch_no_ops": sum(
                int(row.get("patch_no_op_count", 0)) for row in rows
            ),
            "search_state_duplicates": sum(
                int(row.get("search_state_duplicate_count", 0)) for row in rows
            ),
            "patch_schema_validation_failures": sum(
                int(row.get("patch_schema_validation_failure_count", 0))
                for row in rows
            ),
            "patch_duplicate_insertions": sum(
                int(row.get("patch_duplicate_insertion_count", 0))
                for row in rows
            ),
            "patch_operation_duplicates": sum(
                int(row.get("patch_operation_duplicate_count", 0))
                for row in rows
            ),
            "patch_ast_diff_duplicates": sum(
                int(row.get("patch_ast_diff_duplicate_count", 0))
                for row in rows
            ),
            "patch_strategy_switches": sum(
                int(row.get("patch_strategy_switch_count", 0))
                for row in rows
            ),
            "patch_duplicate_handled": sum(
                int(row.get("patch_duplicate_handled_count", 0))
                for row in rows
            ),
            "patch_duplicate_exception_aborts": sum(
                int(row.get("patch_duplicate_exception_abort_count", 0))
                for row in rows
            ),
            "patch_response_classification_rate": (
                sum(
                    int(row.get("patch_response_classified_count", 0))
                    for row in rows
                )
                / sum(int(row.get("patch_response_count", 0)) for row in rows)
                if sum(int(row.get("patch_response_count", 0)) for row in rows)
                else None
            ),
            "patch_failure_terminal_reason_coverage": (
                sum(
                    int(row.get("patch_failure_terminal_reason_count", 0))
                    for row in rows
                )
                / sum(int(row.get("patch_failure_count", 0)) for row in rows)
                if sum(int(row.get("patch_failure_count", 0)) for row in rows)
                else None
            ),
            "patch_prompt_tokens": sum(
                int(row.get("patch_prompt_tokens", 0)) for row in rows
            ),
            "patch_prompt_char_reduction_ratio": (
                1.0
                - (
                    sum(int(row.get("patch_compact_prompt_chars", 0)) for row in rows)
                    / sum(int(row.get("patch_baseline_prompt_chars", 0)) for row in rows)
                )
                if sum(int(row.get("patch_baseline_prompt_chars", 0)) for row in rows)
                else None
            ),
            "model_calls": sum(row["model_calls"] for row in rows),
            "tamarin_calls": sum(row["tamarin_calls"] for row in rows),
            "tokens": sum(row["tokens"] for row in rows),
            "latency_seconds": round(sum(row["latency_seconds"] for row in rows), 3),
            "cost_per_accepted_tokens": (
                sum(row["tokens"] for row in eligible) / accepted if accepted else None
            ),
            "failure_code_distribution": dict(Counter(code for row in rows for code in row.get("failure_codes", []))),
            "primary_metrics": primary_metric_summary(
                eligible, seed_material=f"condition:{condition}"
            ),
        }
    return result


def terminal_record(
    *,
    task: Mapping[str, Any],
    condition: str,
    initial_source_sha256: str,
    run_key: str,
    experiment_fingerprint: str,
    replicate_seed: int,
    pair_id: str,
    block_index: int,
    condition_position: int,
    state: str,
    terminal_reason: str,
    latency_seconds: float = 0.0,
) -> dict[str, Any]:
    return {
        "task_id": task["task_id"],
        "task_sha256": task["content_sha256"],
        "initial_source_sha256": initial_source_sha256,
        "run_key": run_key,
        "experiment_fingerprint": experiment_fingerprint,
        "replicate_seed": int(replicate_seed),
        "pair_id": pair_id,
        "block_index": int(block_index),
        "condition_position": int(condition_position),
        "condition": condition,
        "initialization_workflow_id": None,
        "paired_initial_candidate_sha256": None,
        "paired_initial_candidate_source_sha256": None,
        "paired_initial_candidate_replayed": False,
        "state": state,
        "accepted": False,
        "repair_success": False,
        "final_property_pass": False,
        "first_parsable": None,
        "first_structured_output_schema_valid": None,
        "first_executable": None,
        "repair_rounds": 0,
        "patch_request_count": 0,
        "candidate_generation_count": 0,
        "duplicate_state_rate": 0.0,
        "duplicate_candidate_count": 0,
        "model_generation_duplicate_count": 0,
        "model_duplicate_candidate_rate": 0.0,
        "ast_equivalent_duplicate_count": 0,
        "patch_no_op_count": 0,
        "search_state_duplicate_count": 0,
        "patch_schema_validation_failure_count": 0,
        "patch_applied_count": 0,
        "patch_application_rate": None,
        "tamarin_calls": 0,
        "initialization_model_calls": 0,
        "workflow_model_calls": 0,
        "model_calls": 0,
        "initialization_prompt_tokens": 0,
        "workflow_prompt_tokens": 0,
        "prompt_tokens": 0,
        "initialization_completion_tokens": 0,
        "workflow_completion_tokens": 0,
        "completion_tokens": 0,
        "initialization_tokens": 0,
        "workflow_tokens": 0,
        "tokens": 0,
        "latency_seconds": round(latency_seconds, 3),
        "failure_codes": [],
        "effect_eligible": False,
        "terminal_reason": terminal_reason,
    }


def historical_v1_inventory(root: Path) -> dict[str, Any]:
    artifacts: list[dict[str, Any]] = []
    if root.is_dir():
        for path in sorted(root.rglob("ABLATION-RESULTS.json")):
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError, UnicodeDecodeError):
                continue
            if payload.get("schema_version") != "sylph-tr.verifier-search-ablation/1.0":
                continue
            artifacts.append(
                {
                    "path": path.relative_to(ROOT).as_posix(),
                    "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                    "generated_at": payload.get("generated_at"),
                    "dataset_sha256": payload.get("dataset_sha256"),
                    "schedule_size": payload.get("schedule_size"),
                    "capability_conclusion_eligible": False,
                    "label_zh": "不可用于能力结论",
                }
            )
    return {
        "schema_version": "phase4-historical-results-policy/1.0",
        "status": "retained_historical_only",
        "source_schema_version": "sylph-tr.verifier-search-ablation/1.0",
        "capability_conclusion_eligible": False,
        "label_zh": "不可用于能力结论",
        "reason": (
            "v1 results were not a three-seed paired, cross-balanced experiment and "
            "used a shared global budget plus a confounded no-dedup condition."
        ),
        "artifact_count": len(artifacts),
        "artifacts": artifacts,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:8788")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--condition-provider-attempt-budget",
        type=int,
        default=90,
        help="Independent workflow-attempt ceiling for each condition.",
    )
    parser.add_argument("--model-call-budget", type=int, default=8)
    parser.add_argument("--tamarin-call-budget", type=int, default=8)
    parser.add_argument("--deadline-seconds", type=int, default=600)
    parser.add_argument(
        "--replicates",
        type=int,
        default=MIN_REPLICATES,
        help="Number of independent task replicates; minimum three.",
    )
    parser.add_argument("--base-seed", type=int, default=DEFAULT_BASE_SEED)
    parser.add_argument("--design-seed", type=int, default=DEFAULT_BASE_SEED)
    parser.add_argument(
        "--seed", type=int, action="append", default=[],
        help="Explicit replicate seed; repeat at least three times.",
    )
    parser.add_argument(
        "--task-id", action="append", default=[],
        help="Run only the named frozen task; repeat for multiple tasks.",
    )
    parser.add_argument(
        "--condition", action="append", choices=CONDITIONS, default=[],
        help="Run only the named frozen condition; repeat for multiple conditions.",
    )
    parser.add_argument(
        "--condition-token-budget", type=int, default=2_000_000,
        help="Independent recorded-token ceiling for each condition.",
    )
    parser.add_argument("--baseline-condition", choices=CONDITIONS)
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args()
    if args.condition_provider_attempt_budget < 1:
        raise ValueError("condition provider-attempt budget must be positive")
    if args.condition_token_budget < 1:
        raise ValueError("condition token budget must be positive")
    replicate_seeds = resolve_replicate_seeds(
        args.seed, replicates=args.replicates, base_seed=args.base_seed
    )
    dataset = json.loads(DATASET.read_text(encoding="utf-8"))
    if dataset.get("dataset_sha256") != dataset_sha256(dataset):
        raise ValueError("frozen Phase-4 dataset hash does not match its content")
    if int(dataset.get("task_count", -1)) != len(dataset.get("tasks", [])):
        raise ValueError("frozen Phase-4 task_count does not match its task list")
    if list(dataset.get("conditions", [])) != list(CONDITIONS):
        raise ValueError("frozen Phase-4 condition matrix does not match the runner")
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    health = request(args.base_url, "/api/health", timeout=120)
    requested_tasks = set(args.task_id)
    requested_conditions = set(args.condition)
    unknown_tasks = requested_tasks.difference(
        str(task["task_id"]) for task in dataset["tasks"]
    )
    if unknown_tasks:
        raise ValueError(f"unknown frozen task ids: {sorted(unknown_tasks)}")
    selected_tasks = [
        task
        for task in dataset["tasks"]
        if not requested_tasks or str(task["task_id"]) in requested_tasks
    ]
    selected_conditions = [
        condition for condition in CONDITIONS
        if not requested_conditions or condition in requested_conditions
    ]
    baseline_condition = (
        args.baseline_condition
        or (
            "full_verifier_guided_search"
            if "full_verifier_guided_search" in selected_conditions
            else selected_conditions[0]
        )
    )
    if baseline_condition not in selected_conditions:
        raise ValueError("baseline condition must be one of the selected conditions")
    task_inputs = {
        str(task["task_id"]): task_input(task) for task in selected_tasks
    }
    schedule = build_paired_schedule(
        tasks=selected_tasks,
        conditions=selected_conditions,
        seeds=replicate_seeds,
        task_inputs=task_inputs,
        design_seed=args.design_seed,
    )
    records_path = output / "records.jsonl"
    initial_candidates_path = output / "paired-initial-candidates.jsonl"
    contract_path = output / "EXPERIMENT-CONTRACT.json"
    results_path = output / "ABLATION-RESULTS.json"
    historical_path = output / "HISTORICAL-V1-MANIFEST.json"
    contract = build_experiment_contract(
        dataset=dataset,
        health=health,
        schedule=schedule,
        task_inputs=task_inputs,
        base_url=args.base_url,
        model_call_budget=args.model_call_budget,
        tamarin_call_budget=args.tamarin_call_budget,
        deadline_seconds=args.deadline_seconds,
        condition_provider_attempt_budget=args.condition_provider_attempt_budget,
        condition_token_budget=args.condition_token_budget,
        design_seed=args.design_seed,
        baseline_condition=baseline_condition,
    )
    experiment_fingerprint = str(contract["experiment_fingerprint"])
    expected_runs: dict[str, dict[str, Any]] = {}
    expected_pairs: dict[str, dict[str, Any]] = {}
    for spec in schedule:
        task = spec["task"]
        condition = str(spec["condition"])
        initial_hash = str(spec["initial_source_sha256"])
        run_key = run_key_for(
            experiment_fingerprint=experiment_fingerprint,
            task=task,
            condition=condition,
            initial_source_sha256=initial_hash,
            replicate_seed=int(spec["replicate_seed"]),
            pair_id=str(spec["pair_id"]),
        )
        if run_key in expected_runs:
            raise ValueError("experiment schedule produced a duplicate run_key")
        expected_runs[run_key] = {
            "task_id": task["task_id"],
            "task_sha256": task["content_sha256"],
            "initial_source_sha256": initial_hash,
            "condition": condition,
            "replicate_seed": int(spec["replicate_seed"]),
            "pair_id": str(spec["pair_id"]),
            "condition_position": int(spec["condition_position"]),
        }
        expected_pairs.setdefault(
            str(spec["pair_id"]),
            {
                "task_id": task["task_id"],
                "task_sha256": task["content_sha256"],
                "initial_input_sha256": initial_hash,
                "replicate_seed": int(spec["replicate_seed"]),
                "pair_id": str(spec["pair_id"]),
            },
        )
    if args.resume:
        records = load_resume_records(
            records_path=records_path,
            contract_path=contract_path,
            expected_contract=contract,
            expected_runs=expected_runs,
        )
        initial_candidates = load_initial_candidate_records(
            initial_candidates_path,
            experiment_fingerprint=experiment_fingerprint,
            expected_pairs=expected_pairs,
            completed_records=records,
        )
    else:
        if (
            records_path.exists()
            or initial_candidates_path.exists()
            or contract_path.exists()
            or results_path.exists()
        ):
            raise ValueError(
                "output already contains experiment state; use --resume or a new output directory"
            )
        records = []
        initial_candidates = []
        write_json(contract_path, contract)
    historical_v1 = historical_v1_inventory(ROOT / "artifacts")
    write_json(historical_path, historical_v1)
    completed = {str(row["run_key"]) for row in records}
    initial_candidates_by_pair = {
        str(row["pair_id"]): row for row in initial_candidates
    }
    condition_usage = {
        condition: {
            "workflow_attempts": sum(
                row.get("condition") == condition
                and row.get("state") != "blocked_without_call"
                for row in records
            ),
            "tokens": sum(
                int(row.get("tokens", 0) or 0)
                for row in records if row.get("condition") == condition
            ),
        }
        for condition in selected_conditions
    }
    provider_blocker: str | None = None
    runtime_model = str(contract["generation"]["model"])
    prompt_version = str(contract["generation"]["prompt_version"])
    for index, spec in enumerate(schedule, start=1):
        task = spec["task"]
        condition = str(spec["condition"])
        replicate_seed = int(spec["replicate_seed"])
        pair_id = str(spec["pair_id"])
        controlled_input = task_inputs[str(task["task_id"])]
        run_key = run_key_for(
            experiment_fingerprint=experiment_fingerprint,
            task=task,
            condition=condition,
            initial_source_sha256=controlled_input["broken_source_sha256"],
            replicate_seed=replicate_seed,
            pair_id=pair_id,
        )
        if run_key in completed:
            print(
                f"[{index}/{len(schedule)}] {task['task_id']} / seed={replicate_seed} / "
                f"{condition}: resumed-skip",
                flush=True,
            )
            continue
        initial_candidate = initial_candidates_by_pair.get(pair_id)
        if initial_candidate is None:
            if provider_blocker:
                initial_candidate = failed_initial_candidate(
                    task=task,
                    initial_input_sha256=controlled_input[
                        "broken_source_sha256"
                    ],
                    replicate_seed=replicate_seed,
                    pair_id=pair_id,
                    experiment_fingerprint=experiment_fingerprint,
                    terminal_reason=provider_blocker,
                )
            else:
                initialization_started = time.monotonic()
                initialization_requested = False
                initialization_workflow_id: str | None = None
                try:
                    initialization_payload = initialization_workflow_payload(
                        task,
                        controlled_input,
                        model_call_budget=args.model_call_budget,
                        tamarin_call_budget=args.tamarin_call_budget,
                        model=runtime_model,
                        prompt_version=prompt_version,
                        replicate_seed=replicate_seed,
                        pair_id=pair_id,
                    )
                    initialization_requested = True
                    created = request(
                        args.base_url,
                        "/api/generation-workflows",
                        payload=initialization_payload,
                        timeout=60,
                    )
                    initialization_workflow_id = str(created["workflow_id"])
                    initialization_workflow = wait_workflow(
                        args.base_url,
                        initialization_workflow_id,
                        args.deadline_seconds,
                    )
                    initial_candidate = initial_candidate_from_workflow(
                        initialization_workflow,
                        task=task,
                        initial_input_sha256=controlled_input[
                            "broken_source_sha256"
                        ],
                        replicate_seed=replicate_seed,
                        pair_id=pair_id,
                        experiment_fingerprint=experiment_fingerprint,
                    )
                    initialization_options = initialization_workflow.get(
                        "options", {}
                    )
                    if not isinstance(initialization_options, Mapping):
                        raise ValueError(
                            "initialization workflow options are missing"
                        )
                    for key, expected_value in (
                        ("model", runtime_model),
                        ("prompt_version", prompt_version),
                        ("model_call_budget", args.model_call_budget),
                        ("tamarin_call_budget", args.tamarin_call_budget),
                    ):
                        if initialization_options.get(key) != expected_value:
                            raise ValueError(
                                f"initialization workflow drift detected: {key}"
                            )
                except Exception as exc:
                    message = f"{type(exc).__name__}: {exc}"
                    if "402" in message or "Insufficient Balance" in message:
                        provider_blocker = message
                    initial_candidate = failed_initial_candidate(
                        task=task,
                        initial_input_sha256=controlled_input[
                            "broken_source_sha256"
                        ],
                        replicate_seed=replicate_seed,
                        pair_id=pair_id,
                        experiment_fingerprint=experiment_fingerprint,
                        terminal_reason=message,
                        initialization_workflow_requested=(
                            initialization_requested
                        ),
                        initialization_workflow_id=initialization_workflow_id,
                    )
                    initial_candidate["latency_seconds"] = round(
                        time.monotonic() - initialization_started, 3
                    )
            initial_candidates.append(initial_candidate)
            initial_candidates_by_pair[pair_id] = initial_candidate
            write_records(initial_candidates_path, initial_candidates)
            print(
                f"[initial {task['task_id']} / seed={replicate_seed}] "
                f"{initial_candidate['state']}",
                flush=True,
            )
        if initial_candidate.get("state") != "candidate_ready":
            records.append(
                terminal_record(
                    task=task,
                    condition=condition,
                    initial_source_sha256=controlled_input[
                        "broken_source_sha256"
                    ],
                    run_key=run_key,
                    experiment_fingerprint=experiment_fingerprint,
                    replicate_seed=replicate_seed,
                    pair_id=pair_id,
                    block_index=int(spec["block_index"]),
                    condition_position=int(spec["condition_position"]),
                    state="blocked_without_call",
                    terminal_reason=(
                        "paired initial candidate unavailable: "
                        + str(initial_candidate.get("terminal_reason", "unknown"))
                    ),
                )
            )
            write_records(records_path, records)
            print(
                f"[{index}/{len(schedule)}] {task['task_id']} / seed={replicate_seed} / "
                f"{condition}: blocked_without_initial_candidate",
                flush=True,
            )
            continue
        usage = condition_usage[condition]
        if (
            provider_blocker
            or int(usage["workflow_attempts"])
            >= args.condition_provider_attempt_budget
            or int(usage["tokens"]) >= args.condition_token_budget
        ):
            budget_reason = (
                f"condition token ceiling reached for {condition}"
                if int(usage["tokens"]) >= args.condition_token_budget
                else f"condition provider-attempt ceiling reached for {condition}"
            )
            records.append(
                terminal_record(
                    task=task,
                    condition=condition,
                    initial_source_sha256=controlled_input[
                        "broken_source_sha256"
                    ],
                    run_key=run_key,
                    experiment_fingerprint=experiment_fingerprint,
                    replicate_seed=replicate_seed,
                    pair_id=pair_id,
                    block_index=int(spec["block_index"]),
                    condition_position=int(spec["condition_position"]),
                    state="blocked_without_call",
                    terminal_reason=provider_blocker or budget_reason,
                )
            )
            write_records(records_path, records)
            print(
                f"[{index}/{len(schedule)}] {task['task_id']} / seed={replicate_seed} / "
                f"{condition}: blocked_without_call",
                flush=True,
            )
            continue
        started = time.monotonic()
        payload = workflow_payload(
            task, controlled_input, condition=condition,
            model_call_budget=args.model_call_budget,
            tamarin_call_budget=args.tamarin_call_budget,
            model=runtime_model,
            prompt_version=prompt_version,
            replicate_seed=replicate_seed,
            pair_id=pair_id,
            frozen_initial_candidate=_initial_candidate_wire(
                initial_candidate
            ),
        )
        usage["workflow_attempts"] = int(usage["workflow_attempts"]) + 1
        row: dict[str, Any] | None = None
        try:
            created = request(args.base_url, "/api/generation-workflows", payload=payload, timeout=60)
            workflow = wait_workflow(args.base_url, str(created["workflow_id"]), args.deadline_seconds)
            row = record_for(
                workflow, task=task, condition=condition,
                elapsed=time.monotonic() - started,
                initial_source_sha256=controlled_input["broken_source_sha256"],
                run_key=run_key,
                experiment_fingerprint=experiment_fingerprint,
                replicate_seed=replicate_seed,
                pair_id=pair_id,
                block_index=int(spec["block_index"]),
                condition_position=int(spec["condition_position"]),
                initial_candidate=initial_candidate,
            )
            options = workflow.get("options")
            if not isinstance(options, Mapping):
                raise ValueError("workflow result is missing options")
            if options.get("prompt_version") != prompt_version:
                raise ValueError("workflow prompt version drift detected")
            if options.get("model") != runtime_model:
                raise ValueError("workflow model drift detected")
            if options.get("search_ablation") != condition:
                raise ValueError("workflow search ablation drift detected")
            if int(options.get("experiment_seed", -1)) != replicate_seed:
                raise ValueError("workflow experiment seed drift detected")
            if options.get("frozen_initial_candidate_sha256") != canonical_sha256(
                _initial_candidate_wire(initial_candidate)
            ):
                raise ValueError(
                    "workflow frozen initial-candidate binding drift detected"
                )
            if options.get("retrieval_mode") != retrieval_mode_for(task, condition):
                raise ValueError("workflow retrieval boundary drift detected")
            if int(options.get("model_call_budget", -1)) != args.model_call_budget:
                raise ValueError("workflow model-call budget drift detected")
            if int(options.get("tamarin_call_budget", -1)) != args.tamarin_call_budget:
                raise ValueError("workflow Tamarin-call budget drift detected")
            if int(options.get("timeout_seconds", -1)) != WORKFLOW_TIMEOUT_SECONDS:
                raise ValueError("workflow timeout drift detected")
            if (
                options.get("search_ablation_schema_version")
                != contract["search"]["ablation_schema_version"]
            ):
                raise ValueError("workflow search schema drift detected")
            expected_profile = search_profile(condition)
            if int(options.get("max_rounds", -1)) != int(
                expected_profile["max_rounds"]
            ):
                raise ValueError("workflow max_rounds drift detected")
            if int(options.get("beam_width", -1)) != int(
                expected_profile["beam_width"]
            ):
                raise ValueError("workflow beam_width drift detected")
            observed_config = workflow.get("search_config")
            if isinstance(observed_config, Mapping):
                if (
                    observed_config.get("schema_version")
                    != contract["search"]["ablation_schema_version"]
                ):
                    raise ValueError("workflow search-config schema drift detected")
                if observed_config.get("ablation") != condition:
                    raise ValueError("workflow search-config ablation drift detected")
                for key in (
                    "beam_width", "candidate_dedup", "transposition_table",
                    "verification_cache", "trajectory_retrieval",
                ):
                    if observed_config.get(key) != expected_profile[key]:
                        raise ValueError(
                            f"workflow search configuration drift detected: {key}"
                        )
                if observed_config.get("max_depth") != expected_profile["max_rounds"]:
                    raise ValueError(
                        "workflow search configuration drift detected: max_depth"
                    )
            if "Insufficient Balance" in str(row.get("terminal_reason", "")):
                provider_blocker = str(row["terminal_reason"])
            records.append(row)
        except Exception as exc:
            message = f"{type(exc).__name__}: {exc}"
            if "402" in message or "Insufficient Balance" in message:
                provider_blocker = message
            if row is not None:
                row.update(
                    {
                        "state": "failed",
                        "accepted": False,
                        "repair_success": False,
                        "final_property_pass": False,
                        "effect_eligible": False,
                        "failure_codes": list(
                            dict.fromkeys(
                                [
                                    *row.get("failure_codes", []),
                                    "runner.workflow_contract_validation_failed",
                                ]
                            )
                        ),
                        "terminal_reason": message,
                    }
                )
                records.append(row)
            else:
                records.append(
                    terminal_record(
                        task=task,
                        condition=condition,
                        initial_source_sha256=controlled_input[
                            "broken_source_sha256"
                        ],
                        run_key=run_key,
                        experiment_fingerprint=experiment_fingerprint,
                        replicate_seed=replicate_seed,
                        pair_id=pair_id,
                        block_index=int(spec["block_index"]),
                        condition_position=int(spec["condition_position"]),
                        state="failed",
                        terminal_reason=message,
                        latency_seconds=time.monotonic() - started,
                    )
                )
        usage["tokens"] = sum(
            int(item.get("tokens", 0) or 0)
            for item in records if item.get("condition") == condition
        )
        write_records(records_path, records)
        print(
            f"[{index}/{len(schedule)}] {task['task_id']} / seed={replicate_seed} / "
            f"{condition}: {records[-1]['state']}",
            flush=True,
        )
    condition_workflow_attempts = sum(
        int(row["workflow_attempts"]) for row in condition_usage.values()
    )
    initialization_workflow_attempts = sum(
        row.get("initialization_workflow_requested") is True
        for row in initial_candidates
    )
    provider_attempts = (
        condition_workflow_attempts + initialization_workflow_attempts
    )
    attributed_total_tokens = sum(
        int(row["tokens"]) for row in condition_usage.values()
    )
    actual_initialization_tokens = sum(
        int(row.get("model_usage_summary", {}).get("total_tokens", 0) or 0)
        for row in initial_candidates
        if isinstance(row.get("model_usage_summary"), Mapping)
    )
    actual_condition_tokens = sum(
        int(row.get("workflow_tokens", 0) or 0) for row in records
    )
    actual_total_tokens = (
        actual_initialization_tokens + actual_condition_tokens
    )
    summary = summarize(records, conditions=selected_conditions)
    paired_analysis = paired_metric_analysis(
        records,
        conditions=selected_conditions,
        baseline_condition=baseline_condition,
        seed_material=experiment_fingerprint,
    )
    expected_pair_count = len(selected_tasks) * len(replicate_seeds)
    full_frozen_matrix_selected = bool(
        len(selected_tasks) == len(dataset.get("tasks", []))
        and selected_conditions == list(CONDITIONS)
    )
    capability_conclusion_eligible = bool(
        full_frozen_matrix_selected
        and len(records) == len(schedule)
        and all(row.get("effect_eligible") is True for row in records)
        and paired_analysis["complete_pair_count"] == expected_pair_count
        and len(replicate_seeds) >= MIN_REPLICATES
        and len(initial_candidates) == expected_pair_count
        and all(
            row.get("state") == "candidate_ready"
            and row.get("effect_eligible") is True
            for row in initial_candidates
        )
        and all(
            row.get("paired_initial_candidate_replayed") is True
            for row in records
        )
    )
    report = {
        "schema_version": RUNNER_SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "dataset_sha256": dataset["dataset_sha256"],
        "benchmark_build_version": dataset["build_version"],
        "experiment_fingerprint": experiment_fingerprint,
        "experimental_design": dict(contract["design"]),
        "replicate_seeds": replicate_seeds,
        "replicate_count": len(replicate_seeds),
        "schedule_size": len(schedule),
        "scheduled_test_count": len(schedule),
        "dataset_task_count": len(dataset["tasks"]),
        "selected_task_count": len(
            {str(spec["task"]["task_id"]) for spec in schedule}
        ),
        "selected_condition_count": len(
            {str(spec["condition"]) for spec in schedule}
        ),
        "full_frozen_matrix_selected": full_frozen_matrix_selected,
        "completed_test_count": sum(
            row.get("state") != "blocked_without_call" for row in records
        ),
        "blocked_test_count": sum(
            row.get("state") == "blocked_without_call" for row in records
        ),
        "provider_attempts": provider_attempts,
        "condition_workflow_attempts": condition_workflow_attempts,
        "initialization_workflow_attempts": initialization_workflow_attempts,
        "provider_blocker": provider_blocker,
        "total_tokens": actual_total_tokens,
        "actual_total_tokens": actual_total_tokens,
        "attributed_total_tokens": attributed_total_tokens,
        "token_attribution_policy": (
            "the common initial model cost is attributed in full to every paired "
            "condition for per-success comparison; actual_total_tokens counts it once"
        ),
        "paired_initial_candidates": {
            "schema_version": INITIAL_CANDIDATE_MANIFEST_SCHEMA_VERSION,
            "manifest_path": initial_candidates_path.name,
            "manifest_sha256": (
                hashlib.sha256(initial_candidates_path.read_bytes()).hexdigest()
                if initial_candidates_path.is_file()
                else None
            ),
            "expected_pair_count": expected_pair_count,
            "candidate_ready_count": sum(
                row.get("state") == "candidate_ready"
                for row in initial_candidates
            ),
            "failed_count": sum(
                row.get("state") == "failed"
                for row in initial_candidates
            ),
        },
        "condition_budget_usage": condition_usage,
        "budget": dict(contract["budget"]),
        "runtime": dict(contract["runtime"]),
        "generation": dict(contract["generation"]),
        "rag": dict(contract["rag"]),
        "search": dict(contract["search"]),
        "metric_definitions": PRIMARY_METRIC_DEFINITIONS,
        "summary": summary,
        "paired_analysis": paired_analysis,
        "capability_conclusion_eligible": capability_conclusion_eligible,
        "historical_v1_results": historical_v1,
        "records": records,
        "claim": (
            "Capability conclusions require the complete three-or-more-seed paired matrix, "
            "reported confidence intervals, and paired differences. v1 results are retained "
            "as historical-only evidence."
        ),
    }
    write_records(records_path, records)
    write_json(results_path, report)
    print(json.dumps({"output": str(output), "provider_attempts": provider_attempts, "provider_blocker": provider_blocker, "capability_conclusion_eligible": capability_conclusion_eligible, "summary": report["summary"], "paired_analysis": paired_analysis}, ensure_ascii=False, indent=2))
    return 0 if not provider_blocker else 3


if __name__ == "__main__":
    raise SystemExit(main())
