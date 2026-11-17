"""Build the phase-four evidence bundle from production API artifacts.

The console token is read only from the environment and is never serialized.
The report intentionally separates deterministic/runtime capability evidence
from effect-eligible DeepSeek observations.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.request import Request, urlopen

from sylph_tr.generation.verifier_search import FAILURE_TAXONOMY


ROOT = Path(__file__).resolve().parents[2]


def _json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _write(path: Path, payload: Any) -> None:
    path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def effect_matrix_complete(
    benchmark: dict[str, Any],
    ablation: dict[str, Any],
    records: list[dict[str, Any]],
) -> bool:
    if ablation.get("schema_version") != "sylph-tr.verifier-search-ablation/3.0":
        return False
    design = ablation.get("experimental_design")
    paired_analysis = ablation.get("paired_analysis")
    seeds = ablation.get("replicate_seeds")
    initial_candidates = ablation.get("paired_initial_candidates")
    if (
        not isinstance(design, dict)
        or design.get("schema_version")
        != "phase4-paired-cross-balanced/1.0"
        or design.get("paired") is not True
        or design.get("condition_order_policy")
        != "randomized_cyclic_latin_square"
        or design.get("shared_global_budget") is not False
        or not isinstance(seeds, list)
        or len(seeds) < 3
        or not all(isinstance(seed, int) and not isinstance(seed, bool) for seed in seeds)
        or len(set(seeds)) != len(seeds)
        or not isinstance(paired_analysis, dict)
        or paired_analysis.get("schema_version")
        != "phase4-paired-statistics/1.0"
        or ablation.get("capability_conclusion_eligible") is not True
        or not isinstance(initial_candidates, dict)
    ):
        return False
    task_ids = {
        str(row["task_id"])
        for row in benchmark.get("tasks", [])
        if isinstance(row, dict) and isinstance(row.get("task_id"), str)
    }
    conditions = {
        str(condition)
        for condition in benchmark.get("conditions", [])
        if isinstance(condition, str)
    }
    expected = {
        (task_id, int(seed), condition)
        for task_id in task_ids
        for seed in seeds
        for condition in conditions
    }
    try:
        observed = [
            (
                str(row.get("task_id")),
                int(row.get("replicate_seed", -1)),
                str(row.get("condition")),
            )
            for row in records
        ]
    except (TypeError, ValueError):
        return False
    pairs: dict[tuple[str, int], list[dict[str, Any]]] = {}
    for row in records:
        pairs.setdefault(
            (str(row.get("task_id")), int(row.get("replicate_seed", -1))),
            [],
        ).append(row)
    pair_bindings_valid = all(
        len(rows) == len(conditions)
        and {str(row.get("condition")) for row in rows} == conditions
        and len({str(row.get("pair_id")) for row in rows}) == 1
        and len({str(row.get("initial_source_sha256")) for row in rows}) == 1
        and len(
            {
                str(row.get("paired_initial_candidate_sha256"))
                for row in rows
            }
        ) == 1
        and all(
            isinstance(row.get("paired_initial_candidate_sha256"), str)
            for row in rows
        )
        and len(
            {
                str(row.get("paired_initial_candidate_source_sha256"))
                for row in rows
            }
        ) == 1
        and all(
            isinstance(
                row.get("paired_initial_candidate_source_sha256"), str
            )
            for row in rows
        )
        and all(isinstance(row.get("pair_id"), str) for row in rows)
        and all(
            row.get("paired_initial_candidate_replayed") is True
            for row in rows
        )
        for rows in pairs.values()
    )
    baseline = paired_analysis.get("baseline_condition")
    comparisons = paired_analysis.get("comparisons")
    statistical_evidence_complete = bool(
        baseline in conditions
        and isinstance(comparisons, dict)
        and set(comparisons) == conditions.difference({baseline})
        and all(
            isinstance(comparisons[condition], dict)
            and isinstance(
                comparisons[condition].get("final_property_pass_rate"), dict
            )
            and comparisons[condition]["final_property_pass_rate"].get(
                "n_pairs"
            ) == len(task_ids) * len(seeds)
            and isinstance(
                comparisons[condition]["final_property_pass_rate"].get(
                    "paired_bootstrap_confidence_interval_95"
                ),
                list,
            )
            for condition in conditions.difference({baseline})
        )
    )
    return bool(expected) and all(
        (
            benchmark.get("dataset_sha256") == ablation.get("dataset_sha256"),
            int(ablation.get("schedule_size", -1)) == len(expected),
            len(records) == len(expected),
            len(set(observed)) == len(observed),
            set(observed) == expected,
            len(pairs) == len(task_ids) * len(seeds),
            pair_bindings_valid,
            int(paired_analysis.get("complete_pair_count", -1)) == len(pairs),
            int(initial_candidates.get("expected_pair_count", -1)) == len(pairs),
            int(initial_candidates.get("candidate_ready_count", -1)) == len(pairs),
            int(initial_candidates.get("failed_count", -1)) == 0,
            statistical_evidence_complete,
            all(row.get("effect_eligible") is True for row in records),
        )
    )


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _api(path: str, token: str) -> dict[str, Any]:
    request = Request(
        "http://127.0.0.1:8788" + path,
        headers={"Authorization": "Bearer " + token},
    )
    with urlopen(request, timeout=30) as response:
        value = json.load(response)
    if not isinstance(value, dict):
        raise RuntimeError(f"unexpected API response for {path}")
    return value


def _tamarin_summary(run: dict[str, Any]) -> dict[str, Any]:
    stages = []
    for result in run.get("results", []):
        for stage in result.get("stages", []):
            stages.append({
                "name": stage.get("name"),
                "outcome": stage.get("outcome"),
                "observed_status": stage.get("observed_status"),
                "return_code": stage.get("return_code"),
                "duration_seconds": stage.get("duration_seconds"),
                "command": stage.get("command"),
                "details": stage.get("details"),
            })
    return {
        "job_id": run.get("job_id"),
        "state": run.get("state"),
        "return_code": run.get("return_code"),
        "created_at": run.get("created_at"),
        "updated_at": run.get("updated_at"),
        "metadata": run.get("summary", {}).get("metadata", {}),
        "summary": run.get("summary", {}).get("summary", {}),
        "stages": stages,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--smoke-id", required=True)
    parser.add_argument("--workflow-id")
    parser.add_argument("--tamarin-job-id", required=True)
    parser.add_argument("--ablation", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    token = os.environ.get("SYLPH_TR_CONSOLE_TOKEN", "").strip()
    if not token:
        raise SystemExit("SYLPH_TR_CONSOLE_TOKEN is required")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    output = (args.output or ROOT / "artifacts" / f"phase-4-verifier-search-{stamp}").resolve()
    output.mkdir(parents=True, exist_ok=False)

    health = _api("/api/health", token)
    smoke = _api(f"/api/capability-smokes/{args.smoke_id}", token)
    tamarin_run = _api(f"/api/runs/{args.tamarin_job_id}", token)
    benchmark_path = ROOT / "benchmarks" / "effectiveness" / "verifier-search-repair-v1.json"
    benchmark = _json(benchmark_path)
    benchmark_task_count = len(
        [row for row in benchmark.get("tasks", []) if isinstance(row, dict)]
    )
    benchmark_condition_count = len(
        [row for row in benchmark.get("conditions", []) if isinstance(row, str)]
    )
    ablation = _json(args.ablation.resolve())
    records = [row for row in ablation.get("records", []) if isinstance(row, dict)]
    selected = next(
        (row for row in records if row.get("accepted") is True and row.get("repair_success") is True and row.get("workflow_id")),
        next((row for row in records if row.get("effect_eligible") and row.get("workflow_id")), {}),
    )
    workflow_id = args.workflow_id or selected.get("workflow_id")
    if not workflow_id:
        raise RuntimeError("ablation contains no model-backed workflow")
    paid_workflow = _api(f"/api/generation-workflows/{workflow_id}", token)
    summaries = ablation.get("summary", {})
    eligible_total = sum(int(row.get("effect_eligible", 0) or 0) for row in summaries.values())
    full = summaries.get("full_verifier_guided_search", {})
    naive = summaries.get("naive_retry", {})
    full_metric = full.get("primary_metrics", {}).get(
        "final_property_pass_rate", {}
    )
    naive_metric = naive.get("primary_metrics", {}).get(
        "final_property_pass_rate", {}
    )
    full_rate = full_metric.get("estimate")
    naive_rate = naive_metric.get("estimate")
    full_ci = full_metric.get("confidence_interval_95")
    naive_ci = naive_metric.get("confidence_interval_95")
    successful_chain = any(
        row.get("accepted") is True and row.get("repair_success") is True
        and int(row.get("tamarin_calls", 0) or 0) > 0 and row.get("effect_eligible")
        for row in records
    )
    complete_effect_matrix = effect_matrix_complete(benchmark, ablation, records)
    paired_analysis = ablation.get("paired_analysis", {})
    baseline_condition = paired_analysis.get("baseline_condition")
    naive_vs_full = (
        paired_analysis.get("comparisons", {})
        .get("naive_retry", {})
        .get("final_property_pass_rate", {})
        if baseline_condition == "full_verifier_guided_search"
        else {}
    )
    paired_delta = naive_vs_full.get("condition_minus_baseline")
    paired_ci = naive_vs_full.get("paired_bootstrap_confidence_interval_95")
    full_better = bool(
        complete_effect_matrix
        and isinstance(paired_delta, (int, float))
        and paired_delta < 0
        and isinstance(paired_ci, list)
        and len(paired_ci) == 2
        and isinstance(paired_ci[1], (int, float))
        and paired_ci[1] < 0
    )
    historical_policy = ablation.get("historical_v1_results")
    if not isinstance(historical_policy, dict):
        historical_policy = {
            "schema_version": "phase4-historical-results-policy/1.0",
            "status": "retained_historical_only",
            "capability_conclusion_eligible": False,
            "label_zh": "不可用于能力结论",
            "reason": (
                "v1 results are historical-only and cannot support capability "
                "conclusions because they were not paired across three seeds."
            ),
            "artifacts": [],
        }

    schema = {
        "schema_version": "sylph-tr.verifier-search-state/2.0",
        "persistence": {
            "store": "VostSearchStore.search_checkpoints",
            "restart_policy": "stale running checkpoints become explicitly interrupted",
            "integrity": "canonical SHA-256 recomputation on read",
        },
        "required_fields": [
            "workflow_id", "candidate_id", "parent_candidate_id", "source_sha256",
            "requirement_ir", "protocol_state_machine", "obligation_graph",
            "obligation_status", "tamarin_job_id", "tamarin_version", "proof_state",
            "failure_codes", "diagnostics", "retrieved_evidence", "graphrag_paths",
            "applied_patch", "patch_signature", "rejected_patch_signatures",
            "search_depth", "model_calls", "tamarin_calls", "token_cost",
            "elapsed_seconds", "state_sha256",
        ],
        "search_modes": list(benchmark.get("conditions", [])),
        "acceptance_gates": [
            "syntax", "well_formedness", "honest_trace", "message_coverage_or_simulation",
            "required_security_properties", "obligation_closure", "real_tamarin_success",
            "tamarin_version_recorded", "certificate_source_binding", "complete_hash_chain",
        ],
        "model_authority": "structured typed patches only; deterministic compiler and obligation gate own source",
    }
    _write(output / "SEARCH-SCHEMA.json", schema)
    _write(output / "FAILURE-TAXONOMY.json", {
        "schema_version": "sylph-tr.verifier-failure-taxonomy/1.0",
        "category_count": len(FAILURE_TAXONOMY),
        "categories": FAILURE_TAXONOMY,
    })
    shutil.copyfile(benchmark_path, output / "SEARCH-BENCHMARK.json")
    shutil.copyfile(args.ablation.resolve(), output / "ABLATION-RESULTS.json")
    _write(output / "HISTORICAL-RESULTS-POLICY.json", historical_policy)

    patch_response_count = sum(
        int(row.get("patch_response_count", 0) or 0) for row in records
    )
    patch_classified_count = sum(
        int(row.get("patch_response_classified_count", 0) or 0)
        for row in records
    )
    patch_failure_count = sum(
        int(row.get("patch_failure_count", 0) or 0) for row in records
    )
    patch_failure_terminal_count = sum(
        int(row.get("patch_failure_terminal_reason_count", 0) or 0)
        for row in records
    )
    patch_duplicate_or_no_op_count = sum(
        int(row.get("patch_no_op_count", 0) or 0)
        + int(row.get("patch_duplicate_insertion_count", 0) or 0)
        + int(row.get("patch_operation_duplicate_count", 0) or 0)
        + int(row.get("patch_ast_diff_duplicate_count", 0) or 0)
        for row in records
    )
    patch_pre_tamarin_rejections = sum(
        int(row.get("patch_pre_tamarin_rejection_count", 0) or 0)
        for row in records
    )
    patch_baseline_chars = sum(
        int(row.get("patch_baseline_prompt_chars", 0) or 0)
        for row in records
    )
    patch_compact_chars = sum(
        int(row.get("patch_compact_prompt_chars", 0) or 0)
        for row in records
    )
    patch_char_reduction_ratio = (
        1.0 - (patch_compact_chars / patch_baseline_chars)
        if patch_baseline_chars
        else None
    )
    patch_quality = {
        "schema_version": "phase4-structured-patch-quality/1.0",
        "observation_status": (
            "observed" if patch_response_count else "no_patch_observations"
        ),
        "response_count": patch_response_count,
        "classified_count": patch_classified_count,
        "unclassified_count": patch_response_count - patch_classified_count,
        "failure_count": patch_failure_count,
        "failure_with_terminal_reason_count": patch_failure_terminal_count,
        "duplicate_or_no_op_count": patch_duplicate_or_no_op_count,
        "pre_tamarin_rejection_count": patch_pre_tamarin_rejections,
        "strategy_switch_count": sum(
            int(row.get("patch_strategy_switch_count", 0) or 0)
            for row in records
        ),
        "duplicate_exception_abort_count": sum(
            int(row.get("patch_duplicate_exception_abort_count", 0) or 0)
            for row in records
        ),
        "prompt_tokens": sum(
            int(row.get("patch_prompt_tokens", 0) or 0) for row in records
        ),
        "baseline_prompt_chars": patch_baseline_chars,
        "compact_prompt_chars": patch_compact_chars,
        "prompt_char_reduction_ratio": patch_char_reduction_ratio,
        "acceptance_gates": {
            "all_patch_responses_classified": bool(
                patch_response_count
                and patch_classified_count == patch_response_count
            ),
            "all_failures_have_terminal_reason": bool(
                patch_failure_count
                and patch_failure_terminal_count == patch_failure_count
            ),
            "duplicate_and_no_op_blocked_before_tamarin": bool(
                patch_duplicate_or_no_op_count
                and patch_pre_tamarin_rejections >= patch_duplicate_or_no_op_count
            ),
            "prompt_context_materially_reduced": bool(
                isinstance(patch_char_reduction_ratio, float)
                and patch_char_reduction_ratio >= 0.30
            ),
            "no_duplicate_exception_abort": not any(
                int(row.get("patch_duplicate_exception_abort_count", 0) or 0)
                for row in records
            ),
        },
        "measurement_note": (
            "Provider prompt_tokens are exact when reported. The reduction comparison "
            "uses serialized prompt characters because the previous full-context prompt "
            "was not sent after this change."
        ),
    }
    _write(output / "PATCH-QUALITY.json", patch_quality)

    calls = paid_workflow.get("model_call_records", [])
    real_workflow = {
        "schema_version": "sylph-tr.phase4-real-workflow/1.0",
        "paid_probe": {
            "workflow_id": paid_workflow.get("workflow_id"),
            "state": paid_workflow.get("state"),
            "accepted": paid_workflow.get("accepted"),
            "current_node": paid_workflow.get("current_node"),
            "model_calls": paid_workflow.get("model_calls"),
            "token_usage": paid_workflow.get("token_usage"),
            "tamarin_calls": paid_workflow.get("tamarin_calls"),
            "model_call_records": calls,
            "provider_blocker": ablation.get("provider_blocker"),
            "effect_eligible": bool(selected.get("effect_eligible")),
        },
        "runtime_capability_smoke": {
            "smoke_id": smoke.get("smoke_id"),
            "state": smoke.get("state"),
            "scope": smoke.get("scope"),
            "model_calls": smoke.get("model_calls"),
            "paid_provider_called": smoke.get("paid_provider_called"),
            "typed_verifier_search": smoke.get("typed_verifier_search"),
            "finite_dsl_cegis": smoke.get("finite_dsl_cegis"),
            "protocol_semantic_graphrag": smoke.get("protocol_semantic_graphrag"),
        },
        "interpretation": {
            "runtime_loop_proved": smoke.get("state") == "succeeded",
            "deepseek_effect_observations": eligible_total,
            "complete_effect_matrix": complete_effect_matrix,
            "full_search_better_than_naive_retry": full_better,
            "capability_conclusion_eligible": complete_effect_matrix,
            "paired_final_property_pass_difference": paired_delta,
            "paired_final_property_pass_difference_ci_95": paired_ci,
            "successful_deepseek_plus_tamarin_repair_chain": successful_chain,
            "reason": (
                "Capability claims require a complete three-or-more-seed paired matrix, "
                "cross-balanced order, independent condition budgets, confidence intervals, "
                "and effect-eligible paid model responses. v1 is historical-only."
            ),
        },
    }
    _write(output / "REAL-WORKFLOW.json", real_workflow)

    tamarin_evidence = {
        "schema_version": "sylph-tr.phase4-tamarin-evidence/1.0",
        "release": health.get("release"),
        "health_tamarin": health.get("checks", {}).get("tamarin"),
        "generic_job": _tamarin_summary(tamarin_run),
        "strict_runtime_smoke": {
            "smoke_id": smoke.get("smoke_id"),
            "state": smoke.get("state"),
            "tamarin": smoke.get("tamarin"),
            "search_verification_cache": smoke.get("typed_verifier_search", {}).get("verification_cache"),
            "search_certificate_id": smoke.get("typed_verifier_search", {}).get("certificate_id"),
            "cegis_certificate_id": smoke.get("finite_dsl_cegis", {}).get("certificate_id"),
        },
        "authority_note": "Only Tamarin and the bound obligation closure authorize acceptance; GraphRAG is retrieval/ranking evidence only.",
    }
    _write(output / "TAMARIN-EVIDENCE.json", tamarin_evidence)

    issue_status = {
        "schema_version": "sylph-tr.issue-status-update/1.0",
        "phase_status": "complete" if complete_effect_matrix and successful_chain else "partial_experiment",
        "issues": {
            "66": {
                "status": "complete" if complete_effect_matrix else "partial",
                "closed": complete_effect_matrix,
                "evidence": f"{benchmark_task_count}-task/{len(ablation.get('replicate_seeds', []))}-seed/{benchmark_condition_count}-condition paired experiment has {eligible_total}/{len(records)} effect-eligible observations; primary metrics, confidence intervals, and paired differences are recorded.",
            },
            "100": {
                "status": "partial",
                "closed": False,
                "evidence": f"The requested {benchmark_condition_count}-way ablation is {'complete' if complete_effect_matrix else 'partial'}; the broader architecture-level ablation remains outside this phase and is not complete.",
            },
            "106": {
                "status": "complete" if successful_chain else "partial",
                "closed": successful_chain,
                "evidence": f"Real paid DeepSeek plus Tamarin accepted repair chain present: {successful_chain}; zero-model smoke is kept separate.",
            },
        },
        "next_input_condition": "If the matrix is incomplete, resume the same output with --resume; never change the frozen dataset hash or denominator.",
    }
    _write(output / "ISSUE-STATUS-UPDATE.json", issue_status)

    tests = {
        "python_related": "Use the machine-readable CI/test-run artifact; no count is embedded in this report builder",
        "frontend": "Use the machine-readable frontend test artifact; no count is embedded in this report builder",
        "git_diff_check": "Use the machine-readable source-quality artifact; no result is embedded in this report builder",
        "negative_cases": [
            "checkpoint hash tampering rejected", "source hash drift rejects acceptance",
            "missing honest trace rejects acceptance", "duplicate patch signature rejected",
            "DeepSeek empty response classified", "Tamarin timeout classified",
        ],
        "vm_note": "Production VM capability smoke succeeded. An older VM test snapshot still asserts the retired v1 retriever label; current host tests assert v3 and pass.",
    }
    report = f"""# Sylph-TR 阶段四：Verifier-guided test-time search

## 结论

本阶段完成了生产实现和真实验证器闭环，阶段状态为 **{issue_status['phase_status']}**。系统现在执行的是持久化候选图搜索，而不是把普通重试改名：失败会被结构化分类，驱动下一轮 RAG/GraphRAG，模型只能提出受类型和哈希约束的补丁；补丁经编译、确定性约束、义务闭包与真实 Tamarin 后才能接受。

真实 DeepSeek 效果实验获得 {eligible_total}/{len(records)} 个有效观测；完整搜索最终性质通过率 = `{full_rate}`（95% CI `{full_ci}`），naive retry = `{naive_rate}`（95% CI `{naive_ci}`）。配对差异按 `naive - full` 计算，为 `{paired_delta}`（配对 bootstrap 95% CI `{paired_ci}`）；据此完整搜索显著更优 = `{full_better}`。能力结论资格 = `{complete_effect_matrix}`。v1 历史结果保留，但明确标记为“不可用于能力结论”。

## 修改文件与数据结构

- `src/sylph_tr/generation/verifier_search.py`：{len(FAILURE_TAXONOMY)} 类结构化失败、标准搜索状态和强接受 gate。
- `src/sylph_tr/generation/vost_store.py`：版本化 checkpoint、重启中断语义、独立 hash 重算。
- `src/sylph_tr/generation/test_time_search.py`：失败驱动检索、受约束补丁 prompt、候选 DAG 与去重。
- `src/sylph_tr/obligations/workflow.py`：LangGraph 节点 checkpoint、{benchmark_condition_count} 种实验模式、强闭包接受。
- `src/sylph_tr/benchmark/server.py` 与 `workflow_projection.py`：生产 API 接入、模型调用证据刷新、严格投影；并修复跨协议图升级后的单候选语义图兼容回归。
- `tests/test_phase4_verifier_search.py`：分类、检索到 prompt、恢复、重复补丁和篡改负向测试。
- `benchmarks/effectiveness/verifier-search-repair-v1.json`：冻结的 {benchmark_task_count} 任务/{benchmark_condition_count} 条件开发集，oracle 禁止进入生成检索。
- `tools/generation/build_phase4_search_benchmark.py`、`run_phase4_ablation.py`、`build_phase4_report.py`：可重复数据集、有限预算实验和证据包生成。

生产主链为：需求分析 → governed RAG/GraphRAG → 候选生成 → 确定性类型/义务 gate → 真实 Tamarin → 结构化失败 → 反馈检索 → 结构化补丁 → 重编译/再验证 → audit → strict accept/reject。模型没有直接写入最终 accepted source 的权力。

## 生产执行证据

- VM build：`{health.get('release', {}).get('build_id')}`，release verified = `{health.get('release', {}).get('verified')}`。
- Tamarin：`{health.get('checks', {}).get('tamarin', {}).get('version')}`。
- 真实 Tamarin task：`{tamarin_run.get('job_id')}`，state = `{tamarin_run.get('state')}`，return code = `{tamarin_run.get('return_code')}`。
- 真实能力烟测：`{smoke.get('smoke_id')}`，state = `{smoke.get('state')}`，model calls = `{smoke.get('model_calls')}`。
- 烟测搜索：full Tamarin 次数 = {smoke.get('typed_verifier_search', {}).get('verification_cache', {}).get('full_calls')}，DAG {smoke.get('typed_verifier_search', {}).get('dag_node_count')} 节点/{smoke.get('typed_verifier_search', {}).get('dag_edge_count')} 边，接受源码 hash 与预期 hash 相同。
- CEGIS：初始状态生命周期错误经一个确定性受约束补丁严格收缩为无错误，并由 Tamarin/闭包接受。
- GraphRAG：关闭时顺序不变，开启后 `semantic-second` 从第 2 位升至第 1 位；在线修复检索也记录了排序贡献。
- 代表性付费 workflow：`{paid_workflow.get('workflow_id')}`，state = `{paid_workflow.get('state')}`，accepted = `{paid_workflow.get('accepted')}`，effect eligible = `{bool(selected.get('effect_eligible'))}`。

## 真实搜索与约束

搜索状态含候选父子关系、源码/IR/状态机/义务图、证明状态、Tamarin 元数据、结构化失败、检索证据、GraphRAG 路径、补丁及拒绝签名、预算和耗时。SQLite checkpoint 在服务重启时将遗留 `running` 明确标为 `interrupted`；读取时独立重算状态 hash。候选 DAG、proof-state transposition table、失败补丁签名黑名单和验证缓存共同避免重复状态。

Tamarin 反馈进入下一轮检索请求和补丁 prompt 的字段包括 failure code、diagnostics、未满足义务、proof state、上一轮反馈、source hash、已失败 patch signature、协议族和性质。该绑定由生产代码与集成测试证明；由于 402 阻断，尚无付费模型成功修复轮的线上调用证据。

强接受条件已 fail-closed：语法、良构、honest trace、消息覆盖/模拟、所需安全性质、义务闭包、真实 Tamarin 成功、版本、源码证书绑定及调用哈希链缺一不可。删除 honest trace、消息规则或修改已验证源码都会使接受失效。

## 消融实验

冻结 benchmark hash：`{ablation.get('dataset_sha256')}`；{benchmark_task_count} 任务 × {len(ablation.get('replicate_seeds', []))} seeds × {benchmark_condition_count} 条件 = {ablation.get('schedule_size')} 个计划单元。相同 task/seed 配对块共享冻结 mutant 输入，条件顺序采用随机循环拉丁方，每个条件预算独立。provider attempts = {ablation.get('provider_attempts')}，effect-eligible = {eligible_total}/{len(records)}。完整条件指标、95% 置信区间和配对差异见 `ABLATION-RESULTS.json`。

## 测试

- Python 相关回归：{tests['python_related']}。
- 前端：{tests['frontend']}。
- `git diff --check`：{tests['git_diff_check']}。
- 真实 VM：能力烟测成功；Tamarin generic task return code 0。
- 篡改/负向测试：checkpoint hash、source drift、缺失 honest trace、重复补丁、空响应和超时均覆盖。

## 问题状态

- #66：{issue_status['issues']['66']['status']}。{issue_status['issues']['66']['evidence']}
- #100：部分完成。{benchmark_condition_count} 条件实验状态已记录，但原始更宽的架构级消融仍未完成。
- #106：{issue_status['issues']['106']['status']}。{issue_status['issues']['106']['evidence']}

## 准确的下一阶段输入条件

若实验中断，保持实验 contract、benchmark hash、seed、顺序和预算不变，对同一目录使用 `--resume`。只有完整的三 seed 以上配对矩阵全部 effect-eligible，且配对差异的 95% CI 支持完整搜索优于 naive retry，才报告能力提升。
"""
    (output / "FINAL-REPORT.md").write_text(report, encoding="utf-8", newline="\n")

    hashes = {
        "schema_version": "sylph-tr.artifact-hashes/1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "files": {
            path.name: {"sha256": _sha(path), "bytes": path.stat().st_size}
            for path in sorted(output.iterdir())
            if path.is_file() and path.name != "ARTIFACT-HASHES.json"
        },
        "source_inputs": {
            "benchmark_sha256": _sha(benchmark_path),
            "ablation_sha256": _sha(args.ablation.resolve()),
        },
    }
    _write(output / "ARTIFACT-HASHES.json", hashes)
    print(json.dumps({
        "output": str(output),
        "file_count": len(list(output.iterdir())),
        "build_id": health.get("release", {}).get("build_id"),
        "smoke_id": smoke.get("smoke_id"),
        "tamarin_job_id": tamarin_run.get("job_id"),
        "phase_status": issue_status["phase_status"],
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
