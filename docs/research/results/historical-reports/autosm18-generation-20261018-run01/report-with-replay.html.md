# AutoSM 18 任务生成实验

<h1>AutoSM 18 个协议任务：生成实验</h1>
<p>已完成全部 18 个任务、36 个条件记录。直接代码输出 18/18；结构化路径需求准入 0/18、原生模型输出 0/18。这些是生成与准入指标，不是协议正确率；本轮没有官方 Tamarin 安全结论。</p>
<p><strong>源码一致性异常：</strong>运行结束时冻结检查未通过。审核时差异文件：src/sylph_tr/requirements/requirement_semantic_plan.py, src/sylph_tr/requirements/semantic_action_environment.py, src/sylph_tr/requirements/threat_model.py, src/sylph_tr/verification/bounded_process.py。冻结原版和审核时当前版均保留，原始结果没有修改。本轮 Tamarin 实际调用 0，Lean 实际调用 0；这次变更不能被省略，本轮应作为带源码漂移限制的描述性生成试验，不能标为完全冻结复现。</p>
<h2>冻结代码回放：16/16 判定一致</h2><p>针对源码漂移，已在独立 Python 进程中只加载冻结快照的 SYLPH-TR 模块，重新检查所有可用需求输出。15 份需求语义候选的拒绝原因，以及 SSH 的响应 schema 拒绝原因，均与原运行完全一致；Kao–Chow 和 NSSK 的 2 次超时没有返回候选，不重新采样。</p><p>此次补充使用 0 次模型、Tamarin 或 Lean 调用，冻结文件和原始实验结果保持不变。这支持保存输出的需求判定可复现，但不会将原运行的源码一致性标志改为 true，也不构成官方安全验证。</p><p><span>回放登记</span> · <span>逐任务回放、加载模块路径与哈希核对</span></p><h2>逐任务产物</h2><p>原文按官方文件保留。点击“需求候选”可查看模型实际返回的结构化计划；未通过的候选没有被人工补齐。</p><div><table><tr><th>官方任务</th><th>直接代码</th><th>结构化路径</th><th>需求候选</th><th>首个失败位置 / 原因</th></tr>
<tr><td><span>CCITT-X509-1.txt</span></td><td><span>已生成，未验证</span></td><td>candidate_rejected</td><td><span>需求候选</span></td><td>requirement_elaboration: requirement_plan.value_initialization_unknown at base_values[1]: initial values require explicit provisioning policy, instance scope and holders</td></tr>
<tr><td><span>Denning-Sacco.txt</span></td><td><span>已生成，未验证</span></td><td>candidate_rejected</td><td><span>需求候选</span></td><td>requirement_elaboration: requirement_plan.shared_key_identity at shared_keys/0: global fixed reuse needs explicit at_most_once registration; repeatable registration needs explicit per-transition selection</td></tr>
<tr><td><span>EDHOC.txt</span></td><td><span>已生成，未验证</span></td><td>candidate_rejected</td><td><span>需求候选</span></td><td>requirement_elaboration: requirement_plan.value_initialization_unknown at base_values[0]: initial values require explicit provisioning policy, instance scope and holders</td></tr>
<tr><td><span>Example.txt</span></td><td><span>已生成，未验证</span></td><td>candidate_rejected</td><td><span>需求候选</span></td><td>requirement_elaboration: requirement_plan.threat_unsupported at threat_model: textual compromise/timing requires an explicit supported threat_model; it cannot remain audit-only</td></tr>
<tr><td><span>Kao-Chow v1.txt</span></td><td><span>已生成，未验证</span></td><td>generation_failed</td><td>未形成可用需求候选</td><td>requirements: Codex CLI timed out after 120.0s</td></tr>
<tr><td><span>KEMTLS.txt</span></td><td><span>已生成，未验证</span></td><td>candidate_rejected</td><td><span>需求候选</span></td><td>requirement_elaboration: requirement_plan.value_initialization_unknown at base_values[0]: initial values require explicit provisioning policy, instance scope and holders</td></tr>
<tr><td><span>LAK06.txt</span></td><td><span>已生成，未验证</span></td><td>candidate_rejected</td><td><span>需求候选</span></td><td>requirement_elaboration: requirement_plan.value_initialization_unknown at base_values[6]: initial values require explicit provisioning policy, instance scope and holders</td></tr>
<tr><td><span>Naxos.txt</span></td><td><span>已生成，未验证</span></td><td>candidate_rejected</td><td><span>需求候选</span></td><td>requirement_elaboration: requirement_plan.value_initialization_unknown at base_values[2]: initial values require explicit provisioning policy, instance scope and holders</td></tr>
<tr><td><span>Neuman-Stubblebine.txt</span></td><td><span>已生成，未验证</span></td><td>candidate_rejected</td><td><span>需求候选</span></td><td>requirement_elaboration: requirement_plan.value_initialization_unknown at base_values[6]: initial values require explicit provisioning policy, instance scope and holders</td></tr>
<tr><td><span>NSPK.txt</span></td><td><span>已生成，未验证</span></td><td>candidate_rejected</td><td><span>需求候选</span></td><td>requirement_elaboration: requirement_plan.threat_unsupported at threat_model: textual compromise/timing requires an explicit supported threat_model; it cannot remain audit-only</td></tr>
<tr><td><span>NSSK.txt</span></td><td><span>已生成，未验证</span></td><td>generation_failed</td><td>未形成可用需求候选</td><td>requirements: Codex CLI timed out after 120.0s</td></tr>
<tr><td><span>Otway-Rees.txt</span></td><td><span>已生成，未验证</span></td><td>candidate_rejected</td><td><span>需求候选</span></td><td>requirement_elaboration: requirement_plan.semantics_unsupported at shared_keys/2: derived MAC keys are not lowered as independently pre-shared keys</td></tr>
<tr><td><span>sigfox.txt</span></td><td><span>已生成，未验证</span></td><td>candidate_rejected</td><td><span>需求候选</span></td><td>requirement_elaboration: requirement_plan.invalid_fresh_kind at base_values[1]: payload</td></tr>
<tr><td><span>SPLICE.txt</span></td><td><span>已生成，未验证</span></td><td>candidate_rejected</td><td><span>需求候选</span></td><td>requirement_elaboration: requirement_plan.value_initialization_unknown at base_values[4]: initial values require explicit provisioning policy, instance scope and holders</td></tr>
<tr><td><span>SSH.txt</span></td><td><span>已生成，未验证</span></td><td>generation_failed</td><td>未形成可用需求候选</td><td>requirements: structured response host rejected at $.transcripts[1].components[3]</td></tr>
<tr><td><span>Toy.txt</span></td><td><span>已生成，未验证</span></td><td>candidate_rejected</td><td><span>需求候选</span></td><td>requirement_elaboration: requirement_plan.semantics_unsupported at shared_keys/0: derived MAC keys are not lowered as independently pre-shared keys</td></tr>
<tr><td><span>Woo-Lam.txt</span></td><td><span>已生成，未验证</span></td><td>candidate_rejected</td><td><span>需求候选</span></td><td>requirement_elaboration: requirement_plan.state_initialization at states[0]: initialization metadata applies only to an initial state</td></tr>
<tr><td><span>Yahalom.txt</span></td><td><span>已生成，未验证</span></td><td>candidate_rejected</td><td><span>需求候选</span></td><td>requirement_elaboration: requirement_plan.shared_key_identity at shared_keys/0: global fixed reuse needs explicit at_most_once registration; repeatable registration needs explicit per-transition selection</td></tr>
</table></div><h2>失败分布</h2><table><tr><th>条件</th><th>阶段</th><th>诊断代码 / 类型</th><th>任务数</th></tr>
<tr><td>structured</td><td>requirement_elaboration</td><td>requirement_plan.invalid_fresh_kind</td><td>1</td></tr>
<tr><td>structured</td><td>requirement_elaboration</td><td>requirement_plan.semantics_unsupported</td><td>2</td></tr>
<tr><td>structured</td><td>requirement_elaboration</td><td>requirement_plan.shared_key_identity</td><td>2</td></tr>
<tr><td>structured</td><td>requirement_elaboration</td><td>requirement_plan.state_initialization</td><td>1</td></tr>
<tr><td>structured</td><td>requirement_elaboration</td><td>requirement_plan.threat_unsupported</td><td>2</td></tr>
<tr><td>structured</td><td>requirement_elaboration</td><td>requirement_plan.value_initialization_unknown</td><td>7</td></tr>
<tr><td>structured</td><td>requirements</td><td>StructuredPlanResponseError</td><td>1</td></tr>
<tr><td>structured</td><td>requirements</td><td>TimeoutError</td><td>2</td></tr>
</table><h2>如何解释本轮结果</h2>
<p>直接代码组输出的 SPTHY 文件均未经过官方解析和证明；有限解析器不支持某种语法，并不等于代码在 Tamarin 中无效。结构化候选被主机拒绝，也不能仅凭一次尝试推断该协议完全不可表达。</p>
<p>结构化路径使用当前需求语义 schema、确定性 elaborator、动作计划和原生编译器组件。RAG 与多轮修复关闭，且没有伪造人工确认，因此本轮不代表完整生产工作流的最终接受率。未通过需求阶段的任务不继续生成动作，保留在 18 个任务的总分母中。</p>
<p>每任务直接代码最多一次调用，结构化路径最多两次（需求一次、准入后动作一次）；预算不同，不作等成本的架构优越性结论。所有任务使用相同请求模型 gpt-5.6-sol、low 推理配置、单次 120 秒上限；执行模型身份和内部重试次数无法独立核实。</p>
<p>官方原文从 AutoSM 固定提交下载并校验 Git blob SHA-1 与 SHA-256。没有下载或向模型提供参考程序和历史验证结果。数据是公开基准，存在训练或历史开发暴露可能，不能称为盲测。</p>
<p>此前环境未通过 Tamarin 硬内存隔离预检，本轮没有绕过该门槛。独立自然语言保真审查、官方安全性质重放与公平的等预算多轮基线仍待完成。失败不以替换协议、删除操作或追加信任假设来消除。</p>
<p>真实模型主机调用 36 次，观测 token 807,917，用量缺失 2 次，总耗时 1252.3 秒。登记源码文件 473 个；运行结束的源码一致性检查为 False；41 项相关实现测试通过。观测 token 不是调用前可保证的计费上限。</p>
<h2>可复核证据</h2><p><a href="report.html.md">完整机器报告</a> · <span>冻结清单</span> · <span>原始结果</span> · <a href="measurements.csv">逐任务 CSV</a> · <span>输入来源与校验</span> · <span>一致性审计</span> · <span>模型及需求候选</span> · <span>完整证据包</span></p>
<p><a href="https://github.com/zerrymore/AutoSM/tree/c0fd24320cbadea32e97012436395921a67f0516">AutoSM 官方固定版本</a></p>
