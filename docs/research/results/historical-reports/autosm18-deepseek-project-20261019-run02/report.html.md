# AutoSM × DeepSeek 实验实时记录

<h1>AutoSM 18 × 当前项目 × DeepSeek</h1>
<p>真实生产六类解译入口；S/S0 共享首次草稿。所有请求、原始响应、候选和修复诊断独立保存。待确认不等于失败或通过。</p>
<p><span>注册与源码哈希</span> · <span>全部结果</span> · <span>CSV</span> · <span>模块实验状态</span> · <span>原始调用证据目录</span></p>
<pre>{
  "status": "generation_phase_finished_review_pending",
  "phase": "main",
  "started_utc": "2026-10-19T15:43:36.790702+00:00",
  "registered_trials": 162,
  "finished_trials": 162,
  "official_tamarin_calls": 0,
  "accepted": 0,
  "updated_utc": "2026-10-19T15:56:51.185806+00:00",
  "caller_context_budget": {
    "name": "autosm18-deepseek-main",
    "elapsed_seconds": 794.6410000000033,
    "max_wall_seconds": 86400,
    "host_model_calls": 54,
    "max_host_model_calls": 2322,
    "tamarin_calls": 0,
    "max_tamarin_calls": 0,
    "observed_provider_tokens": 158422,
    "max_observed_provider_tokens": null,
    "usage_missing_host_calls": 0,
    "invocation_host_model_calls": 54,
    "invocation_tamarin_calls": 0,
    "invocation_observed_provider_tokens": 158422,
    "invocation_usage_missing_host_calls": 0,
    "invocation_elapsed_seconds": 794.6410000000033,
    "exact_token_usage_available": true,
    "provider_internal_retries_hard_bounded": false,
    "token_accounting": "provider_observed_when_available; estimates_are_not_exact_or_a_billing_cap"
  },
  "actual_provider_usage": {
    "provider_attempts": 135,
    "observed_total_tokens": 2052981,
    "attempts_missing_usage": 0,
    "exact_usage_available": true
  },
  "finished_utc": "2026-10-19T15:56:51.419900+00:00",
  "frozen_source_unchanged": true,
  "outcome_counts": {
    "extraction_failed": 56,
    "generated_unverified": 53,
    "draft_requires_correction": 52,
    "generation_failed": 1
  }
}</pre>
<table><tr><th>协议 / 重复</th><th>组</th><th>阶段状态</th><th>问题数</th><th>输入输出与诊断</th></tr>
<tr><td>denning_sacco / 1</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>denning_sacco / 1</td><td>S</td><td>draft_requires_correction</td><td>32</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>denning_sacco / 1</td><td>S0</td><td>draft_requires_correction</td><td>32</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>denning_sacco / 2</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>denning_sacco / 2</td><td>S</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>denning_sacco / 2</td><td>S0</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>denning_sacco / 3</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>denning_sacco / 3</td><td>S</td><td>draft_requires_correction</td><td>34</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>denning_sacco / 3</td><td>S0</td><td>draft_requires_correction</td><td>34</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>edhoc / 1</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>edhoc / 1</td><td>S</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>edhoc / 1</td><td>S0</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>edhoc / 2</td><td>D</td><td>generation_failed</td><td></td><td><span>结果</span></td></tr>
<tr><td>edhoc / 2</td><td>S</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>edhoc / 2</td><td>S0</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>edhoc / 3</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>edhoc / 3</td><td>S</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>edhoc / 3</td><td>S0</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>example / 1</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>example / 1</td><td>S</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>example / 1</td><td>S0</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>example / 2</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>example / 2</td><td>S</td><td>draft_requires_correction</td><td>13</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>example / 2</td><td>S0</td><td>draft_requires_correction</td><td>13</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>example / 3</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>example / 3</td><td>S</td><td>draft_requires_correction</td><td>15</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>example / 3</td><td>S0</td><td>draft_requires_correction</td><td>15</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>kao_chow / 1</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>kao_chow / 1</td><td>S</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>kao_chow / 1</td><td>S0</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>kao_chow / 2</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>kao_chow / 2</td><td>S</td><td>draft_requires_correction</td><td>32</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>kao_chow / 2</td><td>S0</td><td>draft_requires_correction</td><td>32</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>kao_chow / 3</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>kao_chow / 3</td><td>S</td><td>draft_requires_correction</td><td>33</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>kao_chow / 3</td><td>S0</td><td>draft_requires_correction</td><td>33</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>kemtls / 1</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>kemtls / 1</td><td>S</td><td>draft_requires_correction</td><td>52</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>kemtls / 1</td><td>S0</td><td>draft_requires_correction</td><td>52</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>kemtls / 2</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>kemtls / 2</td><td>S</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>kemtls / 2</td><td>S0</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>kemtls / 3</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>kemtls / 3</td><td>S</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>kemtls / 3</td><td>S0</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>lake / 1</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>lake / 1</td><td>S</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>lake / 1</td><td>S0</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>lake / 2</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>lake / 2</td><td>S</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>lake / 2</td><td>S0</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>lake / 3</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>lake / 3</td><td>S</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>lake / 3</td><td>S0</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>naxos / 1</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>naxos / 1</td><td>S</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>naxos / 1</td><td>S0</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>naxos / 2</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>naxos / 2</td><td>S</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>naxos / 2</td><td>S0</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>naxos / 3</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>naxos / 3</td><td>S</td><td>draft_requires_correction</td><td>5</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>naxos / 3</td><td>S0</td><td>draft_requires_correction</td><td>5</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>nspk / 1</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>nspk / 1</td><td>S</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>nspk / 1</td><td>S0</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>nspk / 2</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>nspk / 2</td><td>S</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>nspk / 2</td><td>S0</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>nspk / 3</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>nspk / 3</td><td>S</td><td>draft_requires_correction</td><td>28</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>nspk / 3</td><td>S0</td><td>draft_requires_correction</td><td>28</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>nssk / 1</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>nssk / 1</td><td>S</td><td>draft_requires_correction</td><td>30</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>nssk / 1</td><td>S0</td><td>draft_requires_correction</td><td>30</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>nssk / 2</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>nssk / 2</td><td>S</td><td>draft_requires_correction</td><td>39</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>nssk / 2</td><td>S0</td><td>draft_requires_correction</td><td>39</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>nssk / 3</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>nssk / 3</td><td>S</td><td>draft_requires_correction</td><td>35</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>nssk / 3</td><td>S0</td><td>draft_requires_correction</td><td>35</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>otway_rees / 1</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>otway_rees / 1</td><td>S</td><td>draft_requires_correction</td><td>28</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>otway_rees / 1</td><td>S0</td><td>draft_requires_correction</td><td>28</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>otway_rees / 2</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>otway_rees / 2</td><td>S</td><td>draft_requires_correction</td><td>24</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>otway_rees / 2</td><td>S0</td><td>draft_requires_correction</td><td>24</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>otway_rees / 3</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>otway_rees / 3</td><td>S</td><td>draft_requires_correction</td><td>28</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>otway_rees / 3</td><td>S0</td><td>draft_requires_correction</td><td>28</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>sigfox / 1</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>sigfox / 1</td><td>S</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>sigfox / 1</td><td>S0</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>sigfox / 2</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>sigfox / 2</td><td>S</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>sigfox / 2</td><td>S0</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>sigfox / 3</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>sigfox / 3</td><td>S</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>sigfox / 3</td><td>S0</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>splice_as / 1</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>splice_as / 1</td><td>S</td><td>draft_requires_correction</td><td>75</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>splice_as / 1</td><td>S0</td><td>draft_requires_correction</td><td>75</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>splice_as / 2</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>splice_as / 2</td><td>S</td><td>draft_requires_correction</td><td>72</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>splice_as / 2</td><td>S0</td><td>draft_requires_correction</td><td>72</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>splice_as / 3</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>splice_as / 3</td><td>S</td><td>draft_requires_correction</td><td>57</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>splice_as / 3</td><td>S0</td><td>draft_requires_correction</td><td>57</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>ssh / 1</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>ssh / 1</td><td>S</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>ssh / 1</td><td>S0</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>ssh / 2</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>ssh / 2</td><td>S</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>ssh / 2</td><td>S0</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>ssh / 3</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>ssh / 3</td><td>S</td><td>draft_requires_correction</td><td>64</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>ssh / 3</td><td>S0</td><td>draft_requires_correction</td><td>64</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>stubblebine / 1</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>stubblebine / 1</td><td>S</td><td>draft_requires_correction</td><td>61</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>stubblebine / 1</td><td>S0</td><td>draft_requires_correction</td><td>61</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>stubblebine / 2</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>stubblebine / 2</td><td>S</td><td>draft_requires_correction</td><td>75</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>stubblebine / 2</td><td>S0</td><td>draft_requires_correction</td><td>75</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>stubblebine / 3</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>stubblebine / 3</td><td>S</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>stubblebine / 3</td><td>S0</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>toy / 1</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>toy / 1</td><td>S</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>toy / 1</td><td>S0</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>toy / 2</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>toy / 2</td><td>S</td><td>draft_requires_correction</td><td>33</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>toy / 2</td><td>S0</td><td>draft_requires_correction</td><td>33</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>toy / 3</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>toy / 3</td><td>S</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>toy / 3</td><td>S0</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>woo_lam / 1</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>woo_lam / 1</td><td>S</td><td>draft_requires_correction</td><td>31</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>woo_lam / 1</td><td>S0</td><td>draft_requires_correction</td><td>31</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>woo_lam / 2</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>woo_lam / 2</td><td>S</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>woo_lam / 2</td><td>S0</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>woo_lam / 3</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>woo_lam / 3</td><td>S</td><td>draft_requires_correction</td><td>24</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>woo_lam / 3</td><td>S0</td><td>draft_requires_correction</td><td>24</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>x509_1 / 1</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>x509_1 / 1</td><td>S</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>x509_1 / 1</td><td>S0</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>x509_1 / 2</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>x509_1 / 2</td><td>S</td><td>draft_requires_correction</td><td>38</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>x509_1 / 2</td><td>S0</td><td>draft_requires_correction</td><td>38</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>x509_1 / 3</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>x509_1 / 3</td><td>S</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>x509_1 / 3</td><td>S0</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>yahalom / 1</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>yahalom / 1</td><td>S</td><td>draft_requires_correction</td><td>39</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>yahalom / 1</td><td>S0</td><td>draft_requires_correction</td><td>39</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>yahalom / 2</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>yahalom / 2</td><td>S</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>yahalom / 2</td><td>S0</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>yahalom / 3</td><td>D</td><td>generated_unverified</td><td></td><td><span>结果</span> · <span>Tamarin</span></td></tr>
<tr><td>yahalom / 3</td><td>S</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
<tr><td>yahalom / 3</td><td>S0</td><td>extraction_failed</td><td>1</td><td><span>结果</span> · <span>初始六类解译</span></td></tr>
</table><p>审阅确认、独立忠实性评价、原生编译及官方验证按实际到达阶段报告。阶段未执行不计为编译错误。</p>
