# Semantic v3 唯一主链接入状态

## 已完成

Web、命令行和后续实验共享同一个入口：

```text
自然语言需求 + 目标协议族
→ 已签名 Requirement AST / Threat Model
→ 目标族隔离的 RAG
→ LLM 仅返回 semantic_choices
→ 主机补全固定骨架
→ Online 语义约束
→ 确定性编译
→ Tamarin Rule Seal
→ 逐引理、可恢复的 Tamarin 证明队列
→ semantic_fidelity_passed ∧ executability_proved ∧ security_goal_proved
```

权威 Python 入口是 `sylph_tr.benchmark.semantic_v3_workflow.run_semantic_v3_workflow`。Web 使用 `workflow_kind=semantic_v3`；命令行使用 `tools/generation/run_semantic_v3_canonical.py`。旧 `sketch`、`typed_dsl` 和 `online` 只保留为历史兼容和消融入口，不再定义论文主方法的成功。

## 长时证明队列

每个引理单独持久化以下状态：`pending`、`running`、`verified`、`falsified`、`timeout`、`unknown`、`tool_error` 和 `interrupted`。只有 `verified` 可作为正证明缓存。缓存键绑定精确模型文本、Tamarin 工具链、额外参数、引理名和轨迹量词。相同时限不会盲目重跑 timeout；提高单引理时限后可恢复。服务重启时，`running` 被恢复为 `interrupted`，不会伪装成完成。

## 盲测隔离修复

主机请求和模型请求已经分离。盲测时模型看不到目标 Requirement AST、隐藏威胁模型、Property AST、证据哈希、mutant、repair 或攻击轨迹；模型只获得自然语言需求、无标签语义空间和来自其他协议族的公开 RAG。隐藏材料仅在模型输出冻结后由主机用于编译和评分。

## 真实冒烟证据

`needham-schroeder-lowe/v3` 已通过真实 Tamarin 1.12.0 / Maude 3.2.1 主链冒烟：目标族从 14 个 RAG 单元中排除，Online 约束通过，Rule Seal 与静态检查通过，`session_key_setup_possible`、`nonce_secrecy`、`injective_agree` 三个引理均为 `verified`，严格三端点全部通过。第二个相同模型实例的三个引理全部命中已验证缓存，新增证明尝试数为零。

另有一个真实 `gpt-5.6-sol` 接口冒烟。模型只返回三个语义选择：`responder_identity_binding=included`、`nonce_origin_policy=fresh_per_session`、`peer_key_source=certified_registry`；调用记录显示 provider 为 `codex_app_cli`、无工具调用污染。主机补全后，Rule Seal、静态检查和上述三个 Tamarin 引理全部通过，严格三端点闭合。该单样本只证明接口和主链可工作，不是模型成功率估计。

证据目录：`artifacts/semantic-v3-canonical-smoke/`。

## 盲测执行状态

正式实验已冻结为 5 个消融臂 × 15 个 leave-one-family-out 任务，共 75 个运行单元。生成阶段只读取 `blind-splits.json` 和公开需求文本；`blind-oracle.json` 仅允许在所有待评分输出冻结后由独立评分步骤读取。计划哈希为 `9a24ebd7d6018b031330f22aa6def7d588640c4e9725e3ea6d18110bb2147f3f`。

完整作业于 2026-08-31 14:41（Asia/Shanghai）启动，并于 20:19 完成。75 个输出全部冻结后才读取隐藏 oracle。状态、逐样本结果和评分报告持久化在 `artifacts/semantic-v3-blind-ablation-20260831/`。

在正式作业前完成了 5 组 × 1 个 NSL 门禁试跑。五组都首轮选对并通过严格三端点；修复激活数为零。因此它只证明五条执行路径可运行，不提供方法间效果差异证据。门禁证据位于 `artifacts/semantic-v3-blind-ablation-gate/`。

### 冻结结果

| 组 | 严格成功 | 语义选择精确匹配 | 证明超时 | 基础设施失败 | Online 重试 | 修复激活 |
|---|---:|---:|---:|---:|---:|---:|
| A | 13/15 (86.7%) | 15/15 | 2 | 0 | 0 | 0 |
| B | 11/15 (73.3%) | 13/15 | 2 | 2 | 0 | 0 |
| C | 13/15 (86.7%) | 15/15 | 2 | 0 | 0 | 0 |
| D | 12/15 (80.0%) | 15/15 | 3 | 0 | 0 | 0 |
| E | 12/15 (80.0%) | 15/15 | 3 | 0 | 0 | 0 |

总体为 61/75 个严格成功、12 个证明 timeout、2 个模型传输失败。两次传输失败均发生在 B 组（IKEv2 与 NSL），没有模型输出，因此不是语义选择错误；在 73 次实际得到模型输出的调用中，语义选择为 73/73 精确匹配。5G-AKA 和 ISO 9798-2-4 AEAD 在五组中都达到 180 秒证明门限；WireGuard 在 D/E 两组达到门限。

这轮实验没有证明 RAG 或 Online 带来成功率提升。原因不是观察到方法无效，而是当前 15 个有限语义空间对 5.6-sol 出现选择天花板：所有成功返回的选择均首轮正确，因此 Online 重试和 Tamarin 修复都没有机会激活。组间严格成功率差异主要来自证明 timeout 和 B 组的两次传输故障。该结果可证明主链能够端到端工作，但不能作为 RAG/Online 的因果效果证据。

评分报告 SHA-256：`84b874f1b1779c5b9983b307bb6fa8100c5d83c2139bf4763fcd6c0691145f40`。

## 仍未完成

1. 当前单次 5×15 设计存在选择天花板，下一轮需要增加真正有歧义的族外组合任务、受控错误注入或独立 repair benchmark，并增加重复运行，才能测量 RAG/Online 的增量效果。
2. `Verifier-Conditioned RAG + Tamarin repair` 实验臂仍需把真实反例重新送回语义选择/局部 patch 循环；本轮修复激活为零，不能声称验证了修复能力。
3. 当前结构化语义保真证明绑定的是签名 Requirement AST 到固定符号模型骨架；任意自然语言到 Requirement AST 的完整 refinement 和完整标准合规仍未证明。
4. 5G-AKA、ISO 9798-2-4 AEAD 和部分 WireGuard 长引理需要在与本轮冻结预算分离的补充实验中提高单引理时限续跑。
