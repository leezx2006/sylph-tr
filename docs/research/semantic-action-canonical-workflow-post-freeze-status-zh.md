# Semantic Action canonical workflow：冻结后修复状态

更新时间：2026-09-01（Asia/Shanghai）

## 结论摘要

冻结的两任务陌生协议试验结果仍为严格成功 `0/2`，不得改写。冻结后进行的架构修复审计表明，两项任务的最新候选均已通过真实 Tamarin 的完整 Rule Seal、可执行性和全部安全目标证明，但都缺少独立、候选绑定且签名可信的语义保真证据。因此当前只能报告：

- 冻结原始严格成功率：`0/2`；
- 冻结后证明门恢复：`2/2`；
- 冻结后严格三端点成功：`0/2`；
- 两项最新状态：`awaiting_fidelity`；
- 隐藏 oracle：本轮未读取；
- timeout、unknown、tool error 和缺失证据：均未计为成功。

严格成功仍唯一地定义为：

```text
semantic_fidelity_passed
AND executability_proved
AND security_goal_proved
```

## 本轮通用架构修复

1. LLM 输出边界保持为高层 Requirement Semantic Plan 和 Semantic Action Plan；变量名、类型、密钥能力、状态参数、知识流、Tamarin 规则和性质公式由主机确定性生成。
2. checkpoint 在 Requirement 编译契约演进时重新 elaboration，并把旧证明标为不可复用；迁移后的端点失败关闭。
3. 局部修复允许先消除原诊断、再暴露下一项主机诊断；只有反事实重验确认原错误消失后才提交候选。
4. 每次模型局部补丁后重新进入确定性修复闭包，避免可由主机解决的 transcript、生命周期和同规则依赖问题继续消耗模型调用。
5. `sign`/`verify` 接受经显式 `compare_bound_field` 证明与 Requirement 规范消息相等的重建 transcript 别名，但不接受无证据别名。
6. 新增 transcript 组件确定性修复和同一 transition 内纯 producer 的拓扑前移；不自动创建未知变量。
7. `HostDerivedExecutability` 不再重复展开同一规则内的所有 Running、Commit、Secret 和 Eq 动作。主机为诚实轨迹的每条 transition 原子加入唯一 `HostStepReached_<transition>` 标记，见证按规则顺序要求这些标记，并携带跨 transition 共享的接口变量。标记名、数量和参数均由验证器重新计算，缺失、冒名或断开绑定都会失败。
8. Web、陌生协议实验和新增 CLI 都调用 `/api/generation-workflows` 的 `workflow_kind=semantic_action` 分支。`typed_dsl`、`semantic_v3`、`online` 和 `sketch` 仅保留为历史/消融兼容入口，不拥有论文主端点的独立成功真值。

## 真实 Tamarin 结果

工具链：Tamarin Prover 1.12.0；单条 Rule Seal、静态检查和单引理证明门限均为 180 秒；推导检查门限为 120 秒。

### NovelDelegatedDeviceRecovery01

- workflow：`3429f126d2e64189990aac35`
- retry of：`750017f5f79445a2b10636ba`
- 模型调用：`0`
- Rule Seal：`14/14`，通过
- model SHA-256：`6b4aea944e3c0991e6b053c9d64ee6596f4eb2d6503290ad21581a011078d9ad`
- result SHA-256：`91a175c6c6142f1808c912744915f0bd96224a02e2c909c19b42c92b5a77c57c`

| 引理 | 结果 | 时间（秒） |
|---|---:|---:|
| `HostDerivedExecutability` | verified | 46.500702 |
| `recovery_session_key_secrecy` | verified | 39.217676 |
| `injective_owner_delegation_agreement` | verified | 36.509091 |
| `injective_device_possession_agreement` | verified | 37.286071 |
| `recovery_session_key_consistency` | verified | 29.109091 |

同一候选在旧可执行性编码下于 180.715667 秒超时；规则标记编码在不改变协议规则和安全引理的情况下把该证明恢复为 46.500702 秒 verified。

### NovelCrossDomainWorkloadJoin02

- workflow：`c5487078811644c3a5045e02`
- retry of：`a8a01cc0cc5045789091456d`
- 模型调用：`1`（25,499 prompt tokens；301 completion tokens）
- 可审计修复：`4` 次，其中 1 次局部模型修复、3 次主机 transcript 组件修复
- Rule Seal：`14/14`，通过
- model SHA-256：`3fc150f82ce9424a64aa8960ddab50cd9200a1e76d1e63f4e81e3d855c3600d6`
- result SHA-256：`5bbbca7c9cd355e79a77a6ccd8e81570edb14a8191d1c6e97b877a265011a548`

新编译器首先拒绝了旧 checkpoint 中由 `Workload` 验证本应由 `ForeignGateway` 验证的 capability 签名这一认证关系错位。局部修复消除该诊断后，主机依次把三个 transcript 恢复为 Requirement semantic relation 的规范组件。

| 引理 | 结果 | 时间（秒） |
|---|---:|---:|
| `HostDerivedExecutability` | verified | 34.702121 |
| `session_key_secrecy` | verified | 11.552955 |
| `foreign_gateway_injective_agreement` | verified | 7.485961 |
| `workload_injective_agreement` | verified | 10.398716 |
| `peer_session_key_consistency` | verified | 6.730152 |

## Benchmark RAG 隔离

两个最新 workflow 均满足：

- `benchmark_mode=true`；
- 目标 task id 和 protocol family 均在检索排除表；
- `retrieved_target_family=false`；
- `hidden_contract_in_prompt=false`；
- `forbidden_oracle_material_present=false`；
- RAG 权限为 advisory only，不能绕过 Requirement 或 Action 验证器。

第一项只检索到 signed one-pass authentication、5G-AKA 和 Bluetooth SC passkey；第二项只检索到 signed one-pass authentication、WPA3-SAE 和 IKEv2。

## 接口收敛状态

- Web canonical 页：`workflow_kind=semantic_action`。
- CLI：`tools/generation/run_semantic_action_canonical.py`，调用同一 `/api/generation-workflows` API。
- 陌生协议盲测：`tools/evaluation/run_semantic_action_novel_blind.py`，调用同一 API；生成阶段只读 public split。
- 统一查询、取消、重试和语义保真提交：`/api/generation-workflows/{workflow_id}` 子资源。
- `/api/direct-generation-workflows`：仅兼容别名。
- 旧 `typed_dsl`、`semantic_v3`、`online`、`sketch`：仍存在，明确标为历史/消融；所以不能声称源码层面已经删除所有旧链。

## 回归测试

- Python 相关回归：`151 passed, 3 subtests passed`。
- Web 同源代理和 canonical 合约渲染测试：`4 passed`。
- 两项最新候选：均执行 14 条真实 Tamarin Rule Seal 和 5 条真实完整模型证明。

复现命令：

```powershell
python -m pytest tests/test_requirement_semantic_plan.py tests/test_semantic_action_plan.py tests/test_semantic_action_pipeline.py tests/test_semantic_action_server_adapter.py tests/test_protocol_dsl.py tests/test_semantic_action_cli.py tests/test_semantic_action_novel_blind.py -q

python tools/generation/run_semantic_action_canonical.py --protocol-id NovelProtocol --requirement-file requirement.txt --model gpt-5.6-sol --reasoning-effort low --proof-timeout 180 --confirm-model-calls
```

## 仍未完成

1. 两项候选都缺少独立签名的 semantic fidelity evidence。不得由生成器、修复器或本报告作者自签后冒充独立专家审查。
2. 隐藏 oracle 尚未在本轮读取；只有冻结输出后，独立评分流程才可读取并生成候选绑定报告。
3. 原始两任务冻结记录保持 `0/2`；冻结后的修复运行是工程恢复证据，不是对原实验结果的追溯改写。
4. 工作树不是干净 Git 快照。当前分支为 `codex/paper-b-semantic-core`，基线 HEAD 为 `ee995ffc586b4285ce21f389110e5274317d7ff2`，存在大量此前阶段和用户修改。为避免覆盖或误提交无关工作，本轮没有声称“clean Git rerun”。
5. 两任务样本过小，且第一项参与过调试；即使将来取得 2/2 严格成功，也只能作为探索性 OOD pilot，不能推出任意新协议生成能力。

## 可以声称与不能声称

可以声称：确定性 elaborator 和局部闭包修复已把两个冻结后候选推进到 Rule Seal、executability 和全部声明安全目标均由 Tamarin 验证；规则标记显著降低了该样本上的 executability 证明时间；目标族未进入 RAG 或提示词。

不能声称：两项协议已严格成功；自然语言需求已被机器完全忠实建模；通过的是完整标准合规、计算安全或实现安全；系统已证明对任意陌生协议有效；旧 workflow 已从仓库完全移除。
