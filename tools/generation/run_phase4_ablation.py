#!/usr/bin/env python3
"""Run the frozen production verifier-search ablation.

The runner is fail-closed.  If the paid provider rejects a call before usage,
the row and all budget-preserving skipped rows remain in the result with an
explicit blocker; they are never counted as model or Tamarin observations.
"""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import json
import hashlib
import os
from pathlib import Path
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
RUNNER_SCHEMA_VERSION = "sylph-tr.verifier-search-ablation/2.0"
EXPERIMENT_CONTRACT_SCHEMA_VERSION = "phase4-experiment-contract/2.0"
DUPLICATE_CATEGORIES = (
    "model_generation_duplicate",
    "ast_equivalent_duplicate",
    "search_state_duplicate",
)


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def canonical_sha256(value: Any) -> str:
    canonical = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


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
        "model": model, "reasoning_mode": "verifier_guided_search",
        "retrieval_mode": retrieval_mode_for(task, condition),
        "search_ablation": condition,
        "max_rounds": MAX_ROUNDS, "model_call_budget": model_call_budget,
        "tamarin_call_budget": tamarin_call_budget,
        "timeout_seconds": WORKFLOW_TIMEOUT_SECONDS,
        "extra_instruction": "Bounded blinded phase-four repair experiment. Never use benchmark files or an oracle as generation evidence.",
    }
    if prompt_version:
        payload["prompt_version"] = prompt_version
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
    schedule: list[tuple[Mapping[str, Any], str]],
    task_inputs: Mapping[str, Mapping[str, str]],
    base_url: str,
    model_call_budget: int,
    tamarin_call_budget: int,
    deadline_seconds: int,
    max_provider_attempts: int,
    max_total_tokens: int,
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
    provider = health.get("generation_provider")
    if (
        not isinstance(provider, Mapping)
        or provider.get("active") != "deepseek"
        or provider.get("deepseek_configured") is not True
    ):
        raise ValueError("runtime DeepSeek provider is not ready")
    selected_conditions = list(
        dict.fromkeys(condition for _task, condition in schedule)
    )
    rag_authorized = any(task.get("rag_authorized") is True for task, _ in schedule)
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
        },
        "generation": {
            "provider": "deepseek",
            "model": model,
            "prompt_version": prompt_version,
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
            "max_provider_attempts": max_provider_attempts,
            "max_total_tokens": max_total_tokens,
        },
        "schedule": [
            {
                "task_id": str(task["task_id"]),
                "task_sha256": str(task["content_sha256"]),
                "initial_source_sha256": str(
                    task_inputs[str(task["task_id"])]["broken_source_sha256"]
                ),
                "condition": condition,
                "rag_authorized": task.get("rag_authorized") is True,
            }
            for task, condition in schedule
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
) -> str:
    return canonical_sha256(
        {
            "schema_version": "phase4-run-key/2.0",
            "experiment_fingerprint": experiment_fingerprint,
            "task_id": str(task["task_id"]),
            "task_sha256": str(task["content_sha256"]),
            "initial_source_sha256": initial_source_sha256,
            "condition": condition,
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
            "task_id", "task_sha256", "initial_source_sha256", "condition"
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


def record_for(workflow: Mapping[str, Any], *, task: Mapping[str, Any],
               condition: str, elapsed: float, initial_source_sha256: str,
               run_key: str | None = None,
               experiment_fingerprint: str | None = None) -> dict[str, Any]:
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
    patch_events = [
        dict(row)
        for row in workflow.get("patch_attempt_events", [])
        if isinstance(row, Mapping)
    ]
    patch_request_count = int(workflow.get("patch_request_count", 0) or 0)
    if "patch_request_count" not in workflow:
        patch_request_count = sum(
            row.get("provider_called") is not False
            and row.get("purpose") == "propose_protocol_dsl_patch"
            for row in workflow.get("model_call_records", [])
            if isinstance(row, Mapping)
        )
    usage = workflow.get("model_usage_summary", {}) if isinstance(workflow.get("model_usage_summary"), Mapping) else {}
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
    return {
        "task_id": task["task_id"], "task_sha256": task["content_sha256"],
        "initial_source_sha256": initial_source_sha256,
        "run_key": run_key,
        "experiment_fingerprint": experiment_fingerprint,
        "condition": condition, "workflow_id": workflow.get("workflow_id"),
        "state": workflow.get("state"), "accepted": accepted,
        "repair_success": bool(accepted and patch_request_count > 0),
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
        "tamarin_calls": int(workflow.get("tamarin_call_usage", 0) or 0),
        "model_calls": int(usage.get("call_count", 0) or 0),
        "prompt_tokens": int(usage.get("prompt_tokens", 0) or 0),
        "completion_tokens": int(usage.get("completion_tokens", 0) or 0),
        "tokens": int(usage.get("total_tokens", 0) or 0),
        "latency_seconds": round(elapsed, 3),
        "failure_codes": failure_codes,
        "terminal_reason": workflow.get("terminal_reason"),
        "effect_eligible": int(usage.get("usage_record_count", 0) or 0) > 0,
        "strict_acceptance": workflow.get("strict_acceptance"),
        "search_state_sha256": (workflow.get("search_state") or {}).get("state_sha256") if isinstance(workflow.get("search_state"), Mapping) else None,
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
            "model_calls": sum(row["model_calls"] for row in rows),
            "tamarin_calls": sum(row["tamarin_calls"] for row in rows),
            "tokens": sum(row["tokens"] for row in rows),
            "latency_seconds": round(sum(row["latency_seconds"] for row in rows), 3),
            "cost_per_accepted_tokens": (
                sum(row["tokens"] for row in eligible) / accepted if accepted else None
            ),
            "failure_code_distribution": dict(Counter(code for row in rows for code in row.get("failure_codes", []))),
        }
    return result


def terminal_record(
    *,
    task: Mapping[str, Any],
    condition: str,
    initial_source_sha256: str,
    run_key: str,
    experiment_fingerprint: str,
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
        "condition": condition,
        "state": state,
        "accepted": False,
        "repair_success": False,
        "repair_rounds": 0,
        "patch_request_count": 0,
        "candidate_generation_count": 0,
        "duplicate_state_rate": 0.0,
        "duplicate_candidate_count": 0,
        "model_generation_duplicate_count": 0,
        "ast_equivalent_duplicate_count": 0,
        "patch_no_op_count": 0,
        "search_state_duplicate_count": 0,
        "patch_schema_validation_failure_count": 0,
        "tamarin_calls": 0,
        "model_calls": 0,
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "tokens": 0,
        "latency_seconds": round(latency_seconds, 3),
        "failure_codes": [],
        "effect_eligible": False,
        "terminal_reason": terminal_reason,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:8788")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--max-provider-attempts", type=int, default=90)
    parser.add_argument("--model-call-budget", type=int, default=8)
    parser.add_argument("--tamarin-call-budget", type=int, default=8)
    parser.add_argument("--deadline-seconds", type=int, default=600)
    parser.add_argument(
        "--task-id", action="append", default=[],
        help="Run only the named frozen task; repeat for multiple tasks.",
    )
    parser.add_argument(
        "--condition", action="append", choices=CONDITIONS, default=[],
        help="Run only the named frozen condition; repeat for multiple conditions.",
    )
    parser.add_argument(
        "--max-total-tokens", type=int, default=2_000_000,
        help="Global recorded token ceiling for this invocation.",
    )
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args()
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
    schedule = [
        (task, condition)
        for task in dataset["tasks"]
        if not requested_tasks or str(task["task_id"]) in requested_tasks
        for condition in CONDITIONS
        if not requested_conditions or condition in requested_conditions
    ]
    task_inputs = {str(task["task_id"]): task_input(task) for task in dataset["tasks"]}
    records_path = output / "records.jsonl"
    contract_path = output / "EXPERIMENT-CONTRACT.json"
    results_path = output / "ABLATION-RESULTS.json"
    contract = build_experiment_contract(
        dataset=dataset,
        health=health,
        schedule=schedule,
        task_inputs=task_inputs,
        base_url=args.base_url,
        model_call_budget=args.model_call_budget,
        tamarin_call_budget=args.tamarin_call_budget,
        deadline_seconds=args.deadline_seconds,
        max_provider_attempts=args.max_provider_attempts,
        max_total_tokens=args.max_total_tokens,
    )
    experiment_fingerprint = str(contract["experiment_fingerprint"])
    expected_runs: dict[str, dict[str, Any]] = {}
    for task, condition in schedule:
        initial_hash = task_inputs[str(task["task_id"])]["broken_source_sha256"]
        run_key = run_key_for(
            experiment_fingerprint=experiment_fingerprint,
            task=task,
            condition=condition,
            initial_source_sha256=initial_hash,
        )
        if run_key in expected_runs:
            raise ValueError("experiment schedule produced a duplicate run_key")
        expected_runs[run_key] = {
            "task_id": task["task_id"],
            "task_sha256": task["content_sha256"],
            "initial_source_sha256": initial_hash,
            "condition": condition,
        }
    if args.resume:
        records = load_resume_records(
            records_path=records_path,
            contract_path=contract_path,
            expected_contract=contract,
            expected_runs=expected_runs,
        )
    else:
        if records_path.exists() or contract_path.exists() or results_path.exists():
            raise ValueError(
                "output already contains experiment state; use --resume or a new output directory"
            )
        records = []
        write_json(contract_path, contract)
    completed = {str(row["run_key"]) for row in records}
    provider_attempts = sum(row.get("state") != "blocked_without_call" for row in records)
    total_tokens = sum(int(row.get("tokens", 0) or 0) for row in records)
    provider_blocker: str | None = None
    runtime_model = str(contract["generation"]["model"])
    prompt_version = str(contract["generation"]["prompt_version"])
    for index, (task, condition) in enumerate(schedule, start=1):
        controlled_input = task_inputs[str(task["task_id"])]
        run_key = run_key_for(
            experiment_fingerprint=experiment_fingerprint,
            task=task,
            condition=condition,
            initial_source_sha256=controlled_input["broken_source_sha256"],
        )
        if run_key in completed:
            print(f"[{index}/{len(schedule)}] {task['task_id']} / {condition}: resumed-skip", flush=True)
            continue
        if (
            provider_blocker
            or provider_attempts >= args.max_provider_attempts
            or total_tokens >= args.max_total_tokens
        ):
            budget_reason = (
                "global recorded token ceiling reached"
                if total_tokens >= args.max_total_tokens
                else "provider attempt ceiling reached"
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
                    state="blocked_without_call",
                    terminal_reason=provider_blocker or budget_reason,
                )
            )
            write_records(records_path, records)
            print(
                f"[{index}/{len(schedule)}] {task['task_id']} / {condition}: blocked_without_call",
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
        )
        provider_attempts += 1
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
                        state="failed",
                        terminal_reason=message,
                        latency_seconds=time.monotonic() - started,
                    )
                )
        total_tokens = sum(int(item.get("tokens", 0) or 0) for item in records)
        write_records(records_path, records)
        print(f"[{index}/{len(schedule)}] {task['task_id']} / {condition}: {records[-1]['state']}", flush=True)
    report = {
        "schema_version": RUNNER_SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "dataset_sha256": dataset["dataset_sha256"],
        "benchmark_build_version": dataset["build_version"],
        "experiment_fingerprint": experiment_fingerprint,
        "schedule_size": len(schedule),
        "scheduled_test_count": len(schedule),
        "dataset_task_count": len(dataset["tasks"]),
        "selected_task_count": len(
            {str(task["task_id"]) for task, _condition in schedule}
        ),
        "selected_condition_count": len(
            {condition for _task, condition in schedule}
        ),
        "completed_test_count": sum(
            row.get("state") != "blocked_without_call" for row in records
        ),
        "blocked_test_count": sum(
            row.get("state") == "blocked_without_call" for row in records
        ),
        "provider_attempts": provider_attempts, "provider_blocker": provider_blocker,
        "total_tokens": total_tokens,
        "budget": dict(contract["budget"]),
        "runtime": dict(contract["runtime"]),
        "generation": dict(contract["generation"]),
        "rag": dict(contract["rag"]),
        "search": dict(contract["search"]),
        "summary": summarize(
            records,
            conditions=list(
                dict.fromkeys(condition for _task, condition in schedule)
            ),
        ),
        "records": records,
        "claim": "Only effect_eligible rows contain a paid model response and may enter effect metrics.",
    }
    write_records(records_path, records)
    write_json(results_path, report)
    print(json.dumps({"output": str(output), "provider_attempts": provider_attempts, "provider_blocker": provider_blocker, "summary": report["summary"]}, ensure_ascii=False, indent=2))
    return 0 if not provider_blocker else 3


if __name__ == "__main__":
    raise SystemExit(main())
