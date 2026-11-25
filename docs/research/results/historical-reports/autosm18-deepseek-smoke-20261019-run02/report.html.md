# AutoSM × DeepSeek 实验实时记录

<h1>AutoSM 18 × 当前项目 × DeepSeek</h1>
<p>真实生产六类解译入口；S/S0 共享首次草稿。所有请求、原始响应、候选和修复诊断独立保存。待确认不等于失败或通过。</p>
<p><span>注册与源码哈希</span> · <span>全部结果</span> · <span>CSV</span> · <span>模块实验状态</span> · <span>原始调用证据目录</span></p>
<pre>{
  "status": "generation_phase_finished_review_pending",
  "phase": "smoke",
  "started_utc": "2026-10-19T15:40:14.779288+00:00",
  "registered_trials": 6,
  "finished_trials": 6,
  "official_tamarin_calls": 0,
  "accepted": 0,
  "updated_utc": "2026-10-19T15:40:38.010719+00:00",
  "budget": {
    "name": "autosm18-deepseek-smoke",
    "elapsed_seconds": 23.35999999998603,
    "max_wall_seconds": 86400,
    "host_model_calls": 2,
    "max_host_model_calls": 2322,
    "tamarin_calls": 0,
    "max_tamarin_calls": 0,
    "observed_provider_tokens": 2841,
    "max_observed_provider_tokens": null,
    "usage_missing_host_calls": 0,
    "invocation_host_model_calls": 2,
    "invocation_tamarin_calls": 0,
    "invocation_observed_provider_tokens": 2841,
    "invocation_usage_missing_host_calls": 0,
    "invocation_elapsed_seconds": 23.35999999998603,
    "exact_token_usage_available": true,
    "provider_internal_retries_hard_bounded": false,
    "token_accounting": "provider_observed_when_available; estimates_are_not_exact_or_a_billing_cap"
  },
  "finished_utc": "2026-10-19T15:40:38.140433+00:00",
  "frozen_source_unchanged": true,
  "outcome_counts": {
    "awaiting_review": 2,
    "generated_unverified": 2,
    "extraction_failed": 2
  }
}</pre>
<table><tr><th>协议 / 重复</th><th>组</th><th>阶段状态</th><th>问题数</th><th>输入输出与诊断</th></tr>
<tr><td>example / 1</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>example / 1</td><td>S</td><td>awaiting_review</td><td>21</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>example / 1</td><td>S0</td><td>awaiting_review</td><td>21</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>nspk / 1</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>nspk / 1</td><td>S</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>nspk / 1</td><td>S0</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
</table><p>审阅确认、独立忠实性评价、原生编译及官方验证按实际到达阶段报告。阶段未执行不计为编译错误。</p>
