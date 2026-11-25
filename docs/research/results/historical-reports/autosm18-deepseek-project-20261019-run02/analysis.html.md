# AutoSM DeepSeek 实验分析

<h1>AutoSM 18 × 当前项目 × DeepSeek：阶段实验报告</h1>
<p>本报告保留真实调用和所有失败。生产解译、允许的修复、直接生成已按实际记录；需求确认与独立评审留空。原生编译、RAG对照与故障实验需后续准入，官方 Tamarin 的硬内存约束预检仍未通过。这里没有完整系统成功率或安全正确性结论。</p>
<p><span>打开明早待填写审阅表</span> · <span>空白 JSON 模板</span> · <a href="report.html.md">逐项记录</a> · <span>调用输入输出索引</span> · <span>数据完整性审计</span></p>
<table><tr><th>组</th><th>登记数</th><th>实际阶段结果</th></tr>
<tr><td>S</td><td>54</td><td>{"extraction_failed": 28, "draft_requires_correction": 26}</td></tr>
<tr><td>S0</td><td>54</td><td>{"extraction_failed": 28, "draft_requires_correction": 26}</td></tr>
<tr><td>D</td><td>54</td><td>{"generated_unverified": 53, "generation_failed": 1}</td></tr>
</table><p>S：当前六类解译与有界修复；S0：共享首次草稿、无诊断模型修复；D：相同协议文本的直接生成基线。共享数据不算两次模型调用。原文首尾空白的显式处理对所有组一致，官方原文件完整保留。</p>
<h2>证据与用量</h2><p>call_hash_integrity_passed 仅统计请求、响应、原文及记录链等哈希完整性；call_evidence_passed 保留生产证据验证器的完整结果。空 context/retrieval 未作为独立 JSON 子对象出现在提示中时，生产验证器仍可能报告 context_in_prompt=false；这里保留此诊断，不修改验证器或提升为通过。</p><pre>{
  "audited_utc": "2026-10-19T15:58:19.594547+00:00",
  "registered_trials": 162,
  "expected_trials": 162,
  "trial_ids_unique": true,
  "frozen_sources_unchanged": true,
  "frozen_source_files": 579,
  "original_and_effective_inputs_valid": true,
  "input_checks": {
    "example": true,
    "toy": true,
    "nspk": true,
    "nssk": true,
    "sigfox": true,
    "lake": true,
    "naxos": true,
    "x509_1": true,
    "ssh": true,
    "edhoc": true,
    "kemtls": true,
    "yahalom": true,
    "kao_chow": true,
    "splice_as": true,
    "otway_rees": true,
    "woo_lam": true,
    "denning_sacco": true,
    "stubblebine": true
  },
  "provider_attempts": 135,
  "call_evidence_passed": 16,
  "call_hash_integrity_passed": 135,
  "empty_context_only_diagnostics": 119,
  "observed_tokens": 2052981,
  "attempts_missing_usage": 0,
  "outcome_counts": {
    "S": {
      "extraction_failed": 28,
      "draft_requires_correction": 26
    },
    "S0": {
      "extraction_failed": 28,
      "draft_requires_correction": 26
    },
    "D": {
      "generated_unverified": 53,
      "generation_failed": 1
    }
  },
  "blank_review_entries": 54,
  "repair_statistics": {
    "jobs": 26,
    "rounds": 27,
    "stop_reasons": {
      "patch_rejected": 22,
      "repair.new_conflict": 2,
      "repeated_candidate_or_patch": 1,
      "repair.obligation_changed": 1
    },
    "paired_diagnostic_decreases": 0,
    "fidelity_improvement": "not_independently_evaluated"
  },
  "independent_fidelity_review": "pending",
  "official_tamarin": "blocked_by_actual_memory_enforcement_preflight",
  "model_returned_ids": [
    "deepseek-flash"
  ],
  "effective_configurations": [
    {
      "temperature": 0,
      "max_tokens": 4500,
      "response_format": "json_object",
      "calls": 81
    },
    {
      "temperature": 0.2,
      "max_tokens": 16000,
      "response_format": "json_object",
      "calls": 54
    }
  ],
  "comparison_scope": "stage execution and diagnostic records; no same-sampling end-to-end superiority claim",
  "caveat": "provider-reported model IDs are not immutable model revision attestations"
}</pre>
<p>实际采样配置以 call-index.json 和每次 wire request 为准：生产解译使用 temperature=0、4500 输出 token 上限、90 秒超时；D 基线使用 temperature=0.2、较高输出上限、180 秒超时。本轮因此只报告阶段执行与诊断，不能声称相同采样设置下的系统优势。正式端到端对照需在需求审阅后统一采样设置并重新冻结配置。</p>
<h2>完整方案的各项状态</h2><pre>[
  {
    "experiment": "E1",
    "status": "automatic_candidate_phase_recorded_user_review_pending",
    "registered_trials": 162,
    "final_system_success_rate": null
  },
  {
    "experiment": "E2",
    "status": "initial_and_final_review_artifacts_saved_independent_scoring_pending",
    "precision": null,
    "recall": null
  },
  {
    "experiment": "E3",
    "status": "awaiting_independently_audited_environment_and_action_plans",
    "registered_tasks": 18
  },
  {
    "experiment": "E4",
    "status": "awaiting_confirmed_workflows_and_corpus_isolation",
    "registered_trials": 54
  },
  {
    "experiment": "E5",
    "status": "awaiting_independently_audited_valid_models",
    "registered_tasks": 18
  },
  {
    "experiment": "E6",
    "status": "paired_diagnostic_and_repair_traces_saved",
    "statistics": {
      "jobs": 26,
      "rounds": 27,
      "stop_reasons": {
        "patch_rejected": 22,
        "repair.new_conflict": 2,
        "repeated_candidate_or_patch": 1,
        "repair.obligation_changed": 1
      },
      "paired_diagnostic_decreases": 0,
      "fidelity_improvement": "not_independently_evaluated"
    }
  }
]</pre>
<h2>S 组最终诊断代码（不等于独立正确性评分）</h2><pre>{
  "review.needs_clarification": 230,
  "review.source_evidence_insufficient": 193,
  "review.model_question": 156,
  "review.reference_unknown": 132,
  "review.source_quote_invalid": 87,
  "review.source_missing": 57,
  "review.unresolved_choice": 41,
  "review.address_unknown": 27,
  "provider.output_format_error": 22,
  "review.role_value_collision": 16,
  "requirement_plan.semantics_unsupported": 16,
  "review.unsupported_semantics": 11,
  "requirement_plan.value_initialization_unknown": 7,
  "review.source_semantic_conflict": 6,
  "requirement_plan.invalid_fresh_kind": 5,
  "extraction_invalid": 4,
  "requirement_plan.duplicate_value": 4,
  "requirement_plan.state_fields": 2,
  "review.schema_invalid": 2,
  "provider.output_incomplete": 2,
  "requirement_plan.shared_key_identity": 2,
  "requirement_plan.message_fields": 1,
  "requirement_plan.atomic_scope": 1,
  "requirement_plan.transcript": 1
}</pre>
<p>首轮适配故障数据保留在相邻的 run01，并有 run-disposition.json 说明，不与本轮混算。两个预检目录也保留。需求审阅与独立评审由用户后续安排。</p>
<p><span>输入输出包</span> · <span>完整可分享证据包</span> · <span>压缩包哈希</span></p>
