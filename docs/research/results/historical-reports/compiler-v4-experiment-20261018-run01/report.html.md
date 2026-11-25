# SYLPH-TR V4 实验报告

<h1>SYLPH-TR 编译器 V4 实验报告</h1><p>2026-10-18 · 公开开发实验 · 真实 Lean / 模型调用收据</p>
<p><span>原始结果</span> · <a href="measurements.csv">逐行 CSV</a> · <span>冻结清单</span> · <span>运行预检</span></p>
<h2>本次结论与适用边界</h2>
<p>本报告记录当前工作区一次冻结后的开发实验。结果支持有限签名配置下的编译一致性、具体迹对应及故障拒绝能力；不能据此宣称原生编译器已完全正确，也不能宣称协议安全或自然语言需求保真已得到证明。</p>
<p>源码快照保持一致：True。登记时间：2026-10-18T13:52:43.397332+00:00；结束时间：2026-10-18T13:59:44.792021+00:00。所有输入均为公开、合成的开发案例，没有隐藏测试集。</p>
<table><thead><tr><th>实验</th><th>登记</th><th>已执行</th><th>符合预期</th><th>不符合</th><th>未执行/缺失</th></tr></thead><tbody>
<tr><td>形式化定理审计</td><td>1</td><td>1</td><td>1</td><td>0</td><td>0</td></tr>
<tr><td>E1 编译与范围覆盖</td><td>11</td><td>11</td><td>11</td><td>0</td><td>0</td></tr>
<tr><td>E2 实际目标故障检测</td><td>18</td><td>18</td><td>17</td><td>1</td><td>0</td></tr>
<tr><td>E2 数值见证负对照</td><td>4</td><td>4</td><td>4</td><td>0</td><td>0</td></tr>
<tr><td>E3 双向具体迹重放</td><td>128</td><td>128</td><td>128</td><td>0</td><td>0</td></tr>
<tr><td>E3 闭合 Lean 实例</td><td>8</td><td>8</td><td>8</td><td>0</td><td>0</td></tr>
<tr><td>E3 Python / Lean 规范化</td><td>1</td><td>1</td><td>1</td><td>0</td><td>0</td></tr>
<tr><td>E4 官方 Tamarin 对照</td><td>4</td><td>0</td><td>0</td><td>0</td><td>4</td></tr>
<tr><td>E5 修复开关对照</td><td>4</td><td>4</td><td>4</td><td>0</td><td>0</td></tr>
<tr><td>E5 模型表示试验</td><td>12</td><td>1</td><td>0</td><td>0</td><td>11</td></tr>
<tr><td>E6 性能测量</td><td>18</td><td>18</td><td>15</td><td>3</td><td>0</td></tr>
</tbody></table>
<p>“符合预期”包括应拒绝输入被拒绝。E5 模型试验没有预设成功结论，表内的符合预期列不用于表示模型成功率。阶段 finished 仅表示调度结束，各试验的未执行状态均保留在分母中。</p>
<p>本次的主要未完成项是官方 Tamarin 对照和模型组比较：前者在内存隔离预检中被阻塞；后者首个真实调用超时后停止了剩余调用。因此这份报告属于当前编译器的开发验证报告，尚不是完整论文实验结果。</p>
<h2>E1 编译覆盖与源语言范围</h2>
<p>登记 11 个输入，其中 8 个预期属于现有有限签名配置，3 个用于刻画范围边界。8 个支持案例来自同一 SignedChallenge 家族，包含角色改名、保留字卫生、嵌套 transcript、多密钥、源步骤重排及字段宽度变化。它们不能作为 8 个独立协议家族统计。</p>
<table><thead><tr><th>案例</th><th>预期支持</th><th>实际状态</th><th>符合预期</th></tr></thead><tbody>
<tr><td>challenge-base</td><td>是</td><td>passed</td><td>True</td></tr>
<tr><td>role-alpha</td><td>是</td><td>passed</td><td>True</td></tr>
<tr><td>reserved-value</td><td>是</td><td>passed</td><td>True</td></tr>
<tr><td>nested-transcript</td><td>是</td><td>passed</td><td>True</td></tr>
<tr><td>two-registered-keys</td><td>是</td><td>passed</td><td>True</td></tr>
<tr><td>raw-step-order</td><td>是</td><td>passed</td><td>True</td></tr>
<tr><td>state-width-4</td><td>是</td><td>passed</td><td>True</td></tr>
<tr><td>state-width-16</td><td>是</td><td>passed</td><td>True</td></tr>
<tr><td>signed-receipt</td><td>否</td><td>unsupported</td><td>True</td></tr>
<tr><td>out-at-most-once</td><td>否</td><td>unsupported</td><td>True</td></tr>
<tr><td>out-persistent-state</td><td>否</td><td>unsupported</td><td>True</td></tr>
</tbody></table>
<p>signed-receipt 是另一种无状态非单射收据设计；当前 source_semantics 接受合同要求会话状态，故该设计在源合同检查阶段被拒绝。它仍保留在覆盖分母中。其他边界为一次性注册和持久状态。未删改源合同以促成通过。</p>
<h2>E2 实际目标代码与证书的独立负对照</h2>
<p>固定双密钥案例的需求、动作计划、IR 与 DSL，只修改实际 .spthy 字节。随后从修改后的字节重新解析代码与属性元数据，避免仅因陈旧哈希触发拒绝。4 个无害控制为原样、空白、前提顺序和私有绑定改名；14 个故障覆盖状态、事件参数、验证守卫、密钥、输出、注册、目标、额外限制及语法终止。</p>
<table><thead><tr><th>干预</th><th>元数据重读</th><th>实际状态</th><th>符合预期</th></tr></thead><tbody>
<tr><td>unchanged</td><td>True</td><td>passed</td><td>True</td></tr>
<tr><td>whitespace</td><td>True</td><td>passed</td><td>True</td></tr>
<tr><td>premise_order</td><td>True</td><td>passed</td><td>True</td></tr>
<tr><td>private_binder_alpha</td><td>True</td><td>passed</td><td>True</td></tr>
<tr><td>state_persistent</td><td>True</td><td>rejected</td><td>True</td></tr>
<tr><td>state_duplicated</td><td>True</td><td>rejected</td><td>True</td></tr>
<tr><td>state_consume_removed</td><td>True</td><td>rejected</td><td>True</td></tr>
<tr><td>event_arguments_swapped</td><td>True</td><td>rejected</td><td>True</td></tr>
<tr><td>event_argument_duplicated</td><td>True</td><td>rejected</td><td>True</td></tr>
<tr><td>verification_removed</td><td>True</td><td>rejected</td><td>True</td></tr>
<tr><td>wrong_key_identity</td><td>True</td><td>rejected</td><td>True</td></tr>
<tr><td>private_key_published</td><td>True</td><td>rejected</td><td>True</td></tr>
<tr><td>output_duplicated</td><td>True</td><td>rejected</td><td>True</td></tr>
<tr><td>setup_removed</td><td>True</td><td>rejected</td><td>True</td></tr>
<tr><td>owner_changed</td><td>True</td><td>rejected</td><td>True</td></tr>
<tr><td>goal_weakened</td><td>True</td><td>rejected</td><td>True</td></tr>
<tr><td>extra_restriction</td><td>True</td><td>rejected</td><td>True</td></tr>
<tr><td>missing_end</td><td>False</td><td>execution_error</td><td>False</td></tr>
</tbody></table>
<p>missing_end 是语法负对照，不能算作语义缺陷检出。其余故障应在真实字节重读后检查语义。单一源案例和人工故障矩阵只能说明这些故障类别受到约束，不能估计未知编译器错误的总体检出率。独立的数值证书干预还包含事件顺序、守卫和 fresh 绑定，直接交由真实 Lean 检查器判定。</p>
<p>主实验的 missing_end 行记录为 execution_error：目标解析器已报“缺少终止 end”，随后实验器仍尝试绑定规范报告，导致二次异常。这是实验器分类问题，不是错误模型被接受。主实验原始结果保留 17/18 符合预期，不作事后改写。v1.1 将语法拒绝单独记录，修复与边界复核另行登记在补充实验中。</p>
<h2>E3 双向具体迹与形式证据</h2>
<p>本次记录 128/128 个具体调度，逐前缀比较 720 次世界快照；其中完整执行 64，按调度被拒绝 64。两个方向分别使用源码解释器、实际目标解释器产生输入，再交叉重放。</p>
<p>场景包含单会话、两个顺序会话、两个及三个并发会话、重放、跨会话错配、错误密钥实例和攻击者构造的未约简投影项。对比线性/持久事实的完整参数与重数、fresh 使用、攻击者知识以及有序事件参数，不仅比较事件名称。负场景还要求在登记的最后一步拒绝，避免两个执行器提前失败造成假一致。</p>
<table><thead><tr><th>证据</th><th>实测状态</th></tr></thead><tbody>
<tr><td>V4 定理审计</td><td>[{"trial_id": "all-v4-theorems", "status": "audited", "theorems": 56, "matches_expectation": true, "group": "formal-audit"}]</td></tr>
<tr><td>闭合 Lean 实例</td><td>8/8 个编译符合预期</td></tr>
<tr><td>Python / Lean 规范化</td><td>133 个项实例，去重 121 个；符合预期 1 次</td></tr>
</tbody></table>
<p>源码解释器直接执行原始动作，不读取编译器见证；目标解释器读取实际规则及 let 展开。两者共享项表示、规范化器和有限目标解析器，存在共同错误风险。规范化的 Lean 差分检查降低这一风险，但没有消除共享可信基。有限调度和有限项检查均不构成穷尽性证明。</p>
<p>已有 V4 证明覆盖核心项编码/解码、等式与规范化、替换、Dolev-Yao 推导、单步及任意有限核心迹的双向对应，以及核心事件性质。闭合实例把当前候选绑定到这些核心定理。尚缺原始 DSL 调度到核心语义、官方 Tamarin 规则/攻击者/管理步、实际公式解释和自然语言合同来源的连接证明。</p>
<h2>E4 官方 Tamarin 对照</h2>
<p>真实运行预检 ready=False。本次 Tamarin 证明调用计数：0。登记 canonical 与持久状态故障的可执行性/单射认证共 4 行；未执行行不得当作已证明、攻击未找到或实验通过。</p>
<p>预检阻塞原因：{"type": "ValueError", "code": null, "message": "unsupported memory enforcement: guest hard address-space limit was not demonstrated"}</p>
<p>本机 guest 诊断：{"kernel": "4.4.0-26100-Microsoft", "cgroup_v2": false, "limit_bytes": 67108864, "attempt_bytes": 134217728, "probe_return_code": 4, "probe_stdout": "", "probe_stderr": ""}</p>
<p>独立内存探针在成功设置并重读 64 MiB 的 RLIMIT_AS 后尝试分配 128 MiB，返回码 4 表示超限分配仍成功。现有证明运行器因此拒绝启动。未降低内存保障门槛，未将静态检查替代为官方工具结果。需修复真实硬内存隔离环境后另行登记 E4。</p>
<table><thead><tr><th>登记试验</th><th>实际状态</th></tr></thead><tbody>
<tr><td>canonical-HostDerivedExecutability</td><td>not_executed</td></tr>
<tr><td>canonical-InjectiveAgreement</td><td>not_executed</td></tr>
<tr><td>persistent-target-fault-HostDerivedExecutability</td><td>not_executed</td></tr>
<tr><td>persistent-target-fault-InjectiveAgreement</td><td>not_executed</td></tr>
</tbody></table>
<h2>E5 修复对照与真实模型小样本</h2>
<p>修复对照对同一个冻结候选主动删除一个 transcript 字段，比较修复关闭/开启；开启只允许根据编译器的字段不匹配诊断修复动作计划，再重新编译，需求环境保持固定。这是修复机制的独立证据，不是整体系统收益或所有模块有效性的证明。</p>
<table><thead><tr><th>登记试验</th><th>修复开启</th><th>实际状态</th><th>符合预期</th></tr></thead><tbody>
<tr><td>challenge-base-repair-off</td><td>False</td><td>rejected</td><td>True</td></tr>
<tr><td>challenge-base-repair-on</td><td>True</td><td>conformant</td><td>True</td></tr>
<tr><td>nested-transcript-repair-off</td><td>False</td><td>rejected</td><td>True</td></tr>
<tr><td>nested-transcript-repair-on</td><td>True</td><td>conformant</td><td>True</td></tr>
</tbody></table>
<p>模型登记为 2 个公开案例 × 2 次重复 × 3 种表示：直接输出 Tamarin、动作计划、动作计划加确定性 transcript 修复。每次只调用一次生成接口，不提供参考动作计划或目标答案；调用请求、响应、原始 CLI 日志、用量记录与校验报告分别存档。三组只对有限规范符合度进行比较。直接代码组需要满足当前规范化命名和结构，因此不能把拒绝率解释为一般 Tamarin 建模准确率。</p>
<table><thead><tr><th>表示</th><th>登记</th><th>调用</th><th>内核通过</th><th>未执行</th></tr></thead><tbody>
<tr><td>direct_spthy</td><td>4</td><td>1</td><td>0</td><td>3</td></tr>
<tr><td>action_plan</td><td>4</td><td>0</td><td>0</td><td>4</td></tr>
<tr><td>action_plan_transcript_correction</td><td>4</td><td>0</td><td>0</td><td>4</td></tr>
</tbody></table>
<p>请求模型为 gpt-5.6-sol，推理档位 low。CLI 未提供可信执行模型身份，seed/temperature 不受本次控制，提供方内部重试无法完整计数。主机调用上限 12，单次 90 秒，观测 token 上限 120000；观测用量不是计费硬上限。</p>
<p>样本仅用于发现格式和实现问题，不作统计显著性推断。未评估 RAG 消融、完整代理闭环、隐藏协议泛化、自然语言保真或最终安全性。缺少这些指标时不作零值填补。</p>
<table><thead><tr><th>实际派发的模型试验</th><th>状态 / 原因</th></tr></thead><tbody>
<tr><td>challenge-base-direct_spthy-r1</td><td>generation_or_candidate_rejected: {'type': 'TimeoutError', 'code': None, 'message': 'Codex CLI timed out after 90.0s'}</td></tr>
</tbody></table>
<p>生成调用在 90 秒内没有完成且未返回候选，无法据此判断模型质量，也不足以区分连接问题与慢速推理。剩余 11 个登记试验停止派发；本次不计算三组的准确率或修复收益。用量未返回时，观测 token 为 0 不代表实际消耗或费用为 0。</p>
<h2>E6 性能与资源</h2>
<p>6 个配置各登记 3 次顺序运行。编译和 lower_candidate 用 Python 单调时钟计时；Lean gate 包含重新绑定、真实子进程、模块导入及结果复核，不等于纯定理求值时间。内存使用 tracemalloc 的 Python 分配峰值，不含 Lean 子进程 RSS。没有冷热缓存随机化，不作渐近复杂度结论。</p>
<table><thead><tr><th>字段/密钥</th><th>n / 通过</th><th>编译 ms</th><th>lower ms</th><th>Lean gate s</th><th>Python KiB</th></tr></thead><tbody>
<tr><td>1/1</td><td>3/3</td><td>55.80 [55.45, 55.87]</td><td>154.08 [153.49, 156.01]</td><td>9.64 [9.63, 9.68]</td><td>480.60 [480.60, 613.51]</td></tr>
<tr><td>1/2</td><td>3/3</td><td>57.06 [56.44, 57.82]</td><td>160.61 [158.87, 160.85]</td><td>9.70 [9.67, 9.74]</td><td>518.36 [517.22, 611.51]</td></tr>
<tr><td>1/4</td><td>3/3</td><td>57.72 [57.48, 57.73]</td><td>165.68 [164.27, 166.09]</td><td>9.69 [9.61, 9.93]</td><td>563.27 [563.27, 569.58]</td></tr>
<tr><td>4/1</td><td>3/3</td><td>58.20 [57.48, 59.00]</td><td>161.12 [159.75, 163.90]</td><td>9.65 [9.61, 9.66]</td><td>514.40 [507.75, 657.02]</td></tr>
<tr><td>16/1</td><td>3/3</td><td>65.71 [65.68, 66.19]</td><td>178.41 [177.19, 178.53]</td><td>9.77 [9.75, 9.78]</td><td>845.09 [838.76, 845.11]</td></tr>
<tr><td>32/1</td><td>3/0</td><td>-</td><td>-</td><td>-</td><td>-</td></tr>
</tbody></table>
<p>各性能格给出中位数 [最小值, 最大值]；精确逐次数据在 measurements.csv 和 results.json。字段宽度与注册密钥数量是两组独立扩展，不是二维完整交叉设计。</p>
<p>字段宽度 32 的 3 次运行在编译阶段均被 AST 参数上限拒绝：状态包含 owner，32 个字段形成 33 参数事实，超过当前每个事实最多 32 项的上限。该配置没有编译/Lean 耗时样本，表内用缺失符号显示；不能填为 0 毫秒，也不能从性能分母删除。字段宽度 31/32 的后续边界复核单列，不替换这些主实验失败。</p>
<h2>补充复核：报告分类与字段边界</h2>
<p>该补充实验在观察主实验异常后登记，属于探索性复核，不是新的隐藏样本。主实验采用实验器 v1.0；v1.1 只修复语法负对照的报告分类。编译器及证明语义没有为追求通过而扩大上限。两个清单、源码快照与结果分别保留。</p>
<table><thead><tr><th>登记复核</th><th>实际状态</th><th>符合预期</th></tr></thead><tbody>
<tr><td>missing_end</td><td>syntax_rejected</td><td>True</td></tr>
<tr><td>width-31</td><td>passed</td><td>True</td></tr>
<tr><td>width-32</td><td>arity_rejected</td><td>True</td></tr>
</tbody></table>
<p>补充源快照未变：True。预算与调用：{"name": "compiler-v4", "elapsed_seconds": 10.125, "max_wall_seconds": 300, "host_model_calls": 0, "max_host_model_calls": 0, "tamarin_calls": 0, "max_tamarin_calls": 0, "observed_provider_tokens": 0, "max_observed_provider_tokens": 0, "usage_missing_host_calls": 0, "invocation_host_model_calls": 0, "invocation_tamarin_calls": 0, "invocation_observed_provider_tokens": 0, "invocation_usage_missing_host_calls": 0, "invocation_elapsed_seconds": 10.125, "exact_token_usage_available": true, "provider_internal_retries_hard_bounded": false, "token_accounting": "provider_observed_when_available; estimates_are_not_exact_or_a_billing_cap"}</p>
<h2>失败、未完成项及后续实施顺序</h2>
<p>E2 实际目标故障检测：不符合预期 1，未执行或缺失 0。详细原因按原始行保存，不从分母删除。</p>
<p>E4 官方 Tamarin 对照：不符合预期 0，未执行或缺失 4。详细原因按原始行保存，不从分母删除。</p>
<p>E5 模型表示试验：不符合预期 0，未执行或缺失 11。详细原因按原始行保存，不从分母删除。</p>
<p>E6 性能测量：不符合预期 3，未执行或缺失 0。详细原因按原始行保存，不从分母删除。</p>
<p>下一步依次为：修复可审计的 Tamarin 硬内存执行环境并补跑 E4；对源码合同到核心规则的调度连接给出证明；接通官方目标语义与性质解释；扩展无状态接受、持久状态和更多密码构造；最后使用人工审核的多协议家族及冻结外部基准进行盲测、RAG/代理消融。以上工作完成前，生产端 full_compiler_correctness / protocol_security / natural_language_fidelity 标志仍为 false。</p>
<h2>复现与证据索引</h2>
<p>固定清单：frozen-manifest.json；源码副本：source-snapshot/；输入：inputs/；逐行结果：results.json、measurements.csv；事件日志：observations.jsonl。E1/E2/E3/E5/E6 子目录保存实际模型、内核报告、具体前缀及调用响应；正式定理审计为 formal-audit.json。</p>
<p>清单 SHA-256：8cf56913ea93fc1945944ac0aeea375142c43d0a0a0eba6d941b8aceddef0ccb</p>
<p>源码集合 SHA-256：b869defa48794666a6226c13d9c5adb8711d865662b4cc0b76cf40a2f9140c38</p>
<p>本次预算与实际计数：{"name": "compiler-v4", "elapsed_seconds": 421.375, "max_wall_seconds": 3600, "host_model_calls": 1, "max_host_model_calls": 12, "tamarin_calls": 0, "max_tamarin_calls": 16, "observed_provider_tokens": 0, "max_observed_provider_tokens": 120000, "usage_missing_host_calls": 1, "invocation_host_model_calls": 1, "invocation_tamarin_calls": 0, "invocation_observed_provider_tokens": 0, "invocation_usage_missing_host_calls": 1, "invocation_elapsed_seconds": 421.375, "exact_token_usage_available": false, "provider_internal_retries_hard_bounded": false, "token_accounting": "provider_observed_when_available; estimates_are_not_exact_or_a_billing_cap"}</p>
<p>Lean 实验预留 55 次，观测正式查询/编译子进程 41 次。Lean 工具版本探测另行包含在实际传输收据内，未计入查询次数。</p>
<p>在源码快照对应的仓库环境安装项目依赖，配置同版 Lean 与受支持的 Tamarin 运行器后，可执行 .venv/Scripts/python.exe tools/evaluation/run_compiler_v4_experiments.py --output &lt;新目录&gt;。每次新运行重新登记清单，拒绝覆盖旧实验；恢复后补跑应另建清单，不能改写本次结果。</p>
