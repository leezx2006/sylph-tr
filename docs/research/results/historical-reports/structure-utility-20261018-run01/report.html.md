# 结构有效性配对实验

<h1>SYLPH-TR 结构有效性：配对消融实验</h1><p>2026-10-18 · 公开开发集 · 保留失败与未执行项</p>
<p><span>冻结清单</span> · <span>原始结果</span> · <a href="measurements.csv">逐行 CSV</a></p>
<h2>能够回答的问题</h2>
<p>本次检验同一候选经过不同校验层的错误接纳率，以及同一缺陷输入经过诊断修复后的恢复率。所有弱校验结果均为离线反事实观测，没有进入生产接受流程。模型部分补充直接代码与结构化计划在当前有限规范下的生成结果。</p>
<p>4 个案例是此前已见的同一 SignedChallenge 家族变体，并非 4 个独立协议。人工故障有已知干预标签；具体执行反例提供额外核查。结果是机制证据，不作为隐藏基准泛化、自然语言保真或协议安全结论。</p>
<h2>同候选配对：校验结构的增益</h2>
<table><thead><tr><th>校验条件</th><th>已记录/登记</th><th>语义故障</th><th>错误接纳</th><th>无害控制</th><th>误拒绝</th><th>执行错误</th></tr></thead><tbody>
<tr><td>syntax_only</td><td>72/72</td><td>52</td><td>52</td><td>16</td><td>0</td><td>0</td></tr>
<tr><td>source_semantics</td><td>72/72</td><td>52</td><td>0</td><td>16</td><td>0</td><td>0</td></tr>
<tr><td>full_kernel</td><td>72/72</td><td>52</td><td>0</td><td>16</td><td>0</td><td>0</td></tr>
</tbody></table>
<p>语法负对照 missing_end 单列在原始数据中，不进入语义错误接纳率分母。每个候选字节及源码绑定在各条件中完全相同；弱条件只是少执行一层检查，绝不修改需求以获得通过。</p>
<p>独立源码/实际目标解释器为 44/44 个动态故障找到具体状态或事件分歧；包含伪造签名、重放和错配输入。目标性质弱化与额外限制使用预先声明的干预标签，未冒充官方 Tamarin 反例。</p>
<p>在本面板中，语义检查相对仅语法检查减少错误接纳 52 个；完整内核检查相对语义检查进一步减少 0 个。若后者为零，本实验就没有显示额外的检出率提升；Lean 的证明保证应由形式定理支撑，不能捏造成消融收益。</p>
<h2>同输入配对：诊断修复的增益</h2>
<table><thead><tr><th>案例</th><th>缺陷/控制</th><th>关闭修复后恢复</th><th>开启修复后恢复</th><th>同一初始输入</th></tr></thead><tbody>
<tr><td>challenge-base</td><td>clean</td><td>True</td><td>True</td><td>True</td></tr>
<tr><td>challenge-base</td><td>missing_component</td><td>False</td><td>True</td><td>True</td></tr>
<tr><td>challenge-base</td><td>swapped_components</td><td>False</td><td>True</td><td>True</td></tr>
<tr><td>challenge-base</td><td>missing_verification</td><td>False</td><td>False</td><td>True</td></tr>
<tr><td>nested-transcript</td><td>clean</td><td>True</td><td>True</td><td>True</td></tr>
<tr><td>nested-transcript</td><td>missing_component</td><td>False</td><td>True</td><td>True</td></tr>
<tr><td>nested-transcript</td><td>swapped_components</td><td>False</td><td>True</td><td>True</td></tr>
<tr><td>nested-transcript</td><td>missing_verification</td><td>False</td><td>False</td><td>True</td></tr>
<tr><td>two-registered-keys</td><td>clean</td><td>True</td><td>True</td><td>True</td></tr>
<tr><td>two-registered-keys</td><td>missing_component</td><td>False</td><td>True</td><td>True</td></tr>
<tr><td>two-registered-keys</td><td>swapped_components</td><td>False</td><td>True</td><td>True</td></tr>
<tr><td>two-registered-keys</td><td>missing_verification</td><td>False</td><td>False</td><td>True</td></tr>
<tr><td>state-width-16</td><td>clean</td><td>True</td><td>True</td><td>True</td></tr>
<tr><td>state-width-16</td><td>missing_component</td><td>False</td><td>True</td><td>True</td></tr>
<tr><td>state-width-16</td><td>swapped_components</td><td>False</td><td>True</td><td>True</td></tr>
<tr><td>state-width-16</td><td>missing_verification</td><td>False</td><td>False</td><td>True</td></tr>
</tbody></table>
<p>配对改善 8 个，退化 0 个。恢复要求完整编译与源码约束检查通过，并在独立解释器的登记调度中与冻结原计划一致。该修复模板只针对 transcript 组件；缺少签名验证作为不可修复负对照。</p>
<h2>真实模型生成：表示方式与配对修复</h2>
<table><thead><tr><th>表示</th><th>修复</th><th>登记</th><th>返回候选</th><th>完成评估</th><th>内核通过</th><th>具体迹一致</th></tr></thead><tbody>
<tr><td>direct_spthy</td><td>False</td><td>4</td><td>4</td><td>4</td><td>0</td><td>0</td></tr>
<tr><td>action_plan</td><td>False</td><td>4</td><td>4</td><td>4</td><td>1</td><td>1</td></tr>
<tr><td>action_plan</td><td>True</td><td>4</td><td>4</td><td>4</td><td>1</td><td>1</td></tr>
</tbody></table>
<p>直接代码与动作计划各登记 4 次生成，使用相同模型、任务、推理档位与每次 120 秒上限。结构化输出的修复开/关复用同一次采样，未增加生成调用。顺序由种子 417 打乱；这只是执行顺序种子，不是模型采样种子。请求中没有提供参考完整计划或目标代码。</p>
<p>直接代码组必须满足本系统有限解析器的命名、事件及公式规范，结构化组由编译器实现这些细节。因此该指标表示接入本系统的规范符合度，不能等同于一般 Tamarin 建模准确率。样本量仅 4 次/表示且来自同一家族，报告描述性差异，不作显著性或泛化断言。</p>
<table><thead><tr><th>试验</th><th>状态</th><th>原因</th></tr></thead><tbody>
<tr><td>nested-transcript-action_plan-r2</td><td>response_received</td><td></td></tr>
<tr><td>nested-transcript-action_plan-r2-initial</td><td>passed</td><td>[]</td></tr>
<tr><td>nested-transcript-action_plan-r2-repair</td><td>passed</td><td>[]</td></tr>
<tr><td>nested-transcript-direct_spthy-r2</td><td>response_received</td><td></td></tr>
<tr><td>nested-transcript-direct_spthy-r2-initial</td><td>candidate_rejected</td><td>unsupported formula declaration or attributes</td></tr>
<tr><td>challenge-base-direct_spthy-r2</td><td>response_received</td><td></td></tr>
<tr><td>challenge-base-direct_spthy-r2-initial</td><td>candidate_rejected</td><td>empty let declaration</td></tr>
<tr><td>nested-transcript-direct_spthy-r1</td><td>response_received</td><td></td></tr>
<tr><td>nested-transcript-direct_spthy-r1-initial</td><td>candidate_rejected</td><td>unsupported formula declaration or attributes</td></tr>
<tr><td>nested-transcript-action_plan-r1</td><td>response_received</td><td></td></tr>
<tr><td>nested-transcript-action_plan-r1-initial</td><td>candidate_rejected</td><td>lifecycle.terminal_state_output at steps[0].operations[3]: ['PendingChallenge']</td></tr>
<tr><td>nested-transcript-action_plan-r1-repair</td><td>candidate_rejected</td><td>lifecycle.terminal_state_output at steps[0].operations[3]: ['PendingChallenge']</td></tr>
<tr><td>challenge-base-action_plan-r2</td><td>response_received</td><td></td></tr>
<tr><td>challenge-base-action_plan-r2-initial</td><td>candidate_rejected</td><td>lifecycle.terminal_state_output at steps[0].operations[3]: ['PendingChallenge']</td></tr>
<tr><td>challenge-base-action_plan-r2-repair</td><td>candidate_rejected</td><td>lifecycle.terminal_state_output at steps[0].operations[3]: ['PendingChallenge']</td></tr>
<tr><td>challenge-base-direct_spthy-r1</td><td>response_received</td><td></td></tr>
<tr><td>challenge-base-direct_spthy-r1-initial</td><td>candidate_rejected</td><td>empty let declaration</td></tr>
<tr><td>challenge-base-action_plan-r1</td><td>response_received</td><td></td></tr>
<tr><td>challenge-base-action_plan-r1-initial</td><td>candidate_rejected</td><td>lifecycle.terminal_state_output at steps[0].operations[3]: ['PendingChallenge']</td></tr>
<tr><td>challenge-base-action_plan-r1-repair</td><td>candidate_rejected</td><td>lifecycle.terminal_state_output at steps[0].operations[3]: ['PendingChallenge']</td></tr>
</tbody></table>
<h2>运行、限制与下一步</h2>
<p>源码快照保持一致：True；真实模型主机调用 8/8；观测 token 101356/160000；未报告用量的调用 0；实际 Lean 查询 18。</p>
<p>此前连通性探针另用 1 次调用，返回合法 JSON，但固定上下文令观测用量达到 8265，超过探针预设 4000 上限，已原样保留记录。正式实验预算在观察实验结果前重新登记；观测 token 上限不是逐次调用前可保证的计费上限。代理仅使用已有系统配置并限于当前进程。</p>
<p>本次 Tamarin 证明调用为 0。上轮真实预检未能证明 WSL 的硬内存隔离；没有绕过该门槛。独立解释器仍共享有限目标解析器和项规范化器，且只覆盖具体调度。完整编译器正确性、自然语言保真和协议安全标志均保持 false。</p>
<p>下一步需要独立多家族盲测、人工审核源合同、支持隔离的官方 Tamarin 运行以及更大规模的配对模型试验。尤其要区分：约束校验有效、某个修复模板有效、生成表示有益、整个代理系统优于基线，这四个结论需要各自的证据。</p>
<p>清单 SHA-256：5b701d12a586d70461de9e28fb402ccdba42ebf59b918ff851881b3cf317a3d4</p>
