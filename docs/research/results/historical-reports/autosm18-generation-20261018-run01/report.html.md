# AutoSM 18 任务生成实验

<h1>AutoSM 18 个协议任务：生成实验报告</h1>
<p>全部 18 个官方任务均保留。此轮测量原始描述到候选模型的生成与当前编译组件准入情况；生成文件不等于语义正确或安全。两组调用预算不同，不作等成本优越性结论。</p>
<h2>汇总</h2>
<table><tr><th>条件</th><th>任务</th><th>需求准入</th><th>输出模型</th><th>内核通过</th><th>主机模型调用</th><th>观测 token</th></tr>
<tr><td>structured</td><td>18</td><td>0</td><td>0</td><td>0</td><td>18</td><td>601624</td></tr>
<tr><td>direct</td><td>18</td><td>None</td><td>18</td><td>None</td><td>18</td><td>206293</td></tr>
</table>
<p>structured：官方原文 → 当前需求语义计划 → 主机确定性需求环境 → 动作计划 → 原生编译器 → 可用内核检查。每阶段仅一次生成，RAG 和多轮修复关闭；未伪造需求人工确认。这是当前组件的生成试验，不是已接受的生产工作流。</p>
<p>direct：同一官方原文直接生成完整 Tamarin 模型，每任务一次；不要求遵守当前编译器的局部命名规范。有限解析器结果仅作诊断，不能当作官方 Tamarin 语法或安全结果。</p>
<h2>逐任务结果（所有失败与未到达阶段保留）</h2>
<table><tr><th>任务</th><th>条件</th><th>结果</th><th>输出模型</th><th>失败阶段</th><th>诊断</th></tr>
<tr><td>naxos</td><td>structured</td><td>candidate_rejected</td><td>False</td><td>requirement_elaboration</td><td>requirement_plan.value_initialization_unknown at base_values[2]: initial values require explicit provisioning policy, instance scope and holders</td></tr>
<tr><td>naxos</td><td>direct</td><td>generated_unverified</td><td>True</td><td></td><td></td></tr>
<tr><td>x509_1</td><td>direct</td><td>generated_unverified</td><td>True</td><td></td><td></td></tr>
<tr><td>x509_1</td><td>structured</td><td>candidate_rejected</td><td>False</td><td>requirement_elaboration</td><td>requirement_plan.value_initialization_unknown at base_values[1]: initial values require explicit provisioning policy, instance scope and holders</td></tr>
<tr><td>lake</td><td>structured</td><td>candidate_rejected</td><td>False</td><td>requirement_elaboration</td><td>requirement_plan.value_initialization_unknown at base_values[6]: initial values require explicit provisioning policy, instance scope and holders</td></tr>
<tr><td>lake</td><td>direct</td><td>generated_unverified</td><td>True</td><td></td><td></td></tr>
<tr><td>denning_sacco</td><td>direct</td><td>generated_unverified</td><td>True</td><td></td><td></td></tr>
<tr><td>denning_sacco</td><td>structured</td><td>candidate_rejected</td><td>False</td><td>requirement_elaboration</td><td>requirement_plan.shared_key_identity at shared_keys/0: global fixed reuse needs explicit at_most_once registration; repeatable registration needs explicit per-transition selection</td></tr>
<tr><td>splice_as</td><td>structured</td><td>candidate_rejected</td><td>False</td><td>requirement_elaboration</td><td>requirement_plan.value_initialization_unknown at base_values[4]: initial values require explicit provisioning policy, instance scope and holders</td></tr>
<tr><td>splice_as</td><td>direct</td><td>generated_unverified</td><td>True</td><td></td><td></td></tr>
<tr><td>edhoc</td><td>direct</td><td>generated_unverified</td><td>True</td><td></td><td></td></tr>
<tr><td>edhoc</td><td>structured</td><td>candidate_rejected</td><td>False</td><td>requirement_elaboration</td><td>requirement_plan.value_initialization_unknown at base_values[0]: initial values require explicit provisioning policy, instance scope and holders</td></tr>
<tr><td>toy</td><td>structured</td><td>candidate_rejected</td><td>False</td><td>requirement_elaboration</td><td>requirement_plan.semantics_unsupported at shared_keys/0: derived MAC keys are not lowered as independently pre-shared keys</td></tr>
<tr><td>toy</td><td>direct</td><td>generated_unverified</td><td>True</td><td></td><td></td></tr>
<tr><td>example</td><td>direct</td><td>generated_unverified</td><td>True</td><td></td><td></td></tr>
<tr><td>example</td><td>structured</td><td>candidate_rejected</td><td>False</td><td>requirement_elaboration</td><td>requirement_plan.threat_unsupported at threat_model: textual compromise/timing requires an explicit supported threat_model; it cannot remain audit-only</td></tr>
<tr><td>kao_chow</td><td>structured</td><td>generation_failed</td><td>False</td><td>requirements</td><td>Codex CLI timed out after 120.0s</td></tr>
<tr><td>kao_chow</td><td>direct</td><td>generated_unverified</td><td>True</td><td></td><td></td></tr>
<tr><td>woo_lam</td><td>direct</td><td>generated_unverified</td><td>True</td><td></td><td></td></tr>
<tr><td>woo_lam</td><td>structured</td><td>candidate_rejected</td><td>False</td><td>requirement_elaboration</td><td>requirement_plan.state_initialization at states[0]: initialization metadata applies only to an initial state</td></tr>
<tr><td>ssh</td><td>structured</td><td>generation_failed</td><td>False</td><td>requirements</td><td>structured response host rejected at $.transcripts[1].components[3]</td></tr>
<tr><td>ssh</td><td>direct</td><td>generated_unverified</td><td>True</td><td></td><td></td></tr>
<tr><td>stubblebine</td><td>direct</td><td>generated_unverified</td><td>True</td><td></td><td></td></tr>
<tr><td>stubblebine</td><td>structured</td><td>candidate_rejected</td><td>False</td><td>requirement_elaboration</td><td>requirement_plan.value_initialization_unknown at base_values[6]: initial values require explicit provisioning policy, instance scope and holders</td></tr>
<tr><td>otway_rees</td><td>structured</td><td>candidate_rejected</td><td>False</td><td>requirement_elaboration</td><td>requirement_plan.semantics_unsupported at shared_keys/2: derived MAC keys are not lowered as independently pre-shared keys</td></tr>
<tr><td>otway_rees</td><td>direct</td><td>generated_unverified</td><td>True</td><td></td><td></td></tr>
<tr><td>nspk</td><td>direct</td><td>generated_unverified</td><td>True</td><td></td><td></td></tr>
<tr><td>nspk</td><td>structured</td><td>candidate_rejected</td><td>False</td><td>requirement_elaboration</td><td>requirement_plan.threat_unsupported at threat_model: textual compromise/timing requires an explicit supported threat_model; it cannot remain audit-only</td></tr>
<tr><td>sigfox</td><td>structured</td><td>candidate_rejected</td><td>False</td><td>requirement_elaboration</td><td>requirement_plan.invalid_fresh_kind at base_values[1]: payload</td></tr>
<tr><td>sigfox</td><td>direct</td><td>generated_unverified</td><td>True</td><td></td><td></td></tr>
<tr><td>nssk</td><td>direct</td><td>generated_unverified</td><td>True</td><td></td><td></td></tr>
<tr><td>nssk</td><td>structured</td><td>generation_failed</td><td>False</td><td>requirements</td><td>Codex CLI timed out after 120.0s</td></tr>
<tr><td>yahalom</td><td>structured</td><td>candidate_rejected</td><td>False</td><td>requirement_elaboration</td><td>requirement_plan.shared_key_identity at shared_keys/0: global fixed reuse needs explicit at_most_once registration; repeatable registration needs explicit per-transition selection</td></tr>
<tr><td>yahalom</td><td>direct</td><td>generated_unverified</td><td>True</td><td></td><td></td></tr>
<tr><td>kemtls</td><td>direct</td><td>generated_unverified</td><td>True</td><td></td><td></td></tr>
<tr><td>kemtls</td><td>structured</td><td>candidate_rejected</td><td>False</td><td>requirement_elaboration</td><td>requirement_plan.value_initialization_unknown at base_values[0]: initial values require explicit provisioning policy, instance scope and holders</td></tr>
</table>
<h2>成本、来源和证据边界</h2>
<p>官方仓库 https://github.com/zerrymore/AutoSM；冻结提交 c0fd24320cbadea32e97012436395921a67f0516。下载的 18 份协议原文均核对 Git blob SHA-1 与 SHA-256。参考模型和历史判定未下载，也未进入提示。公开协议可能出现在模型训练或项目历史中，因此不是盲测。</p>
<p>模型请求配置 gpt-5.6-sol / low；执行端模型身份与采样种子不可核实。顺序种子 418，2 个并发独立任务，每调用 120 秒。最大 54 次主机调用、1,200,000 观测 token、7,200 秒；内部网络重试次数和计费上限不由该观测预算保证。</p>
<p>{"name": "autosm18-generation", "elapsed_seconds": 1252.2809999999881, "max_wall_seconds": 7200, "host_model_calls": 36, "max_host_model_calls": 54, "tamarin_calls": 0, "max_tamarin_calls": 0, "observed_provider_tokens": 807917, "max_observed_provider_tokens": 1200000, "usage_missing_host_calls": 2, "invocation_host_model_calls": 36, "invocation_tamarin_calls": 0, "invocation_observed_provider_tokens": 807917, "invocation_usage_missing_host_calls": 2, "invocation_elapsed_seconds": 1252.2809999999881, "exact_token_usage_available": false, "provider_internal_retries_hard_bounded": false, "token_accounting": "provider_observed_when_available; estimates_are_not_exact_or_a_billing_cap"}</p>
<p>运行中源码保持一致：False</p>
<p>官方 Tamarin 调用为 0：此前硬内存隔离预检未通过。无官方性质判定、无独立自然语言保真审查；内核通过也只覆盖已支持语义域。所有 accepted/security_proved/natural_language_fidelity_proved 保持 false。未执行安全验证不能记作安全失败，更不能记作成功。</p>
<p>如模型需求计划被拒绝，记录的是该次候选未通过具体约束，不能据一次失败断言整个协议不可表达。当前编译器的有限签名内核与 AutoSM 的加密、DH、XOR 等语言范围差异需另行分析。</p>
<p><span>冻结清单</span> · <span>原始结果</span> · <a href="measurements.csv">逐任务 CSV</a> · <span>官方输入来源</span></p>
