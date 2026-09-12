# 签名协议诚实消息路由、状态化认证与有限新鲜值证据

日期：2026-09-05。状态：有限开发子目标已验证；完整 Python→Tamarin refinement、自然语言保真认证和生成能力评价仍未完成。

## 本阶段结论

本阶段继续完善现有签名草图／需求合同经确定性 elaborator 产生的实际 DSL、IR 和 Tamarin 编译产物，
没有创建第二条生成架构。开发签名样例现已形成以下可执行的有限 Lean 轨迹：

```text
实际 Fr(~challenge) 对照
→ 有限 fresh 注入
→ Bob 保存 PendingChallenge
→ 实际 Out 构造模式对应的 packet 入队
→ 调度器选择并交付与实际 In 构造模式相等的 packet
→ Alice 构造 transcript、签名并发射 Running
→ 第二个实际 packet 入队并由调度器交付
→ Bob 读取 PendingChallenge、验签并保存 VerifiedPending
→ Bob 读取 VerifiedPending、要求 Verified 能力并发射 Commit
```

轨迹从空局部环境开始，不再由测试手工预置 challenge。源机器和编译后目标机器均执行成功，
最终 `verified_auth=true`，观察到 Running 和 Commit 两个事件。该结论只覆盖抽取后的有限 ground 构造语义；
它不是 Tamarin 网络攻击者、全局新鲜性、MSR 调度或规则原子性的完整证明。

## 修复的两个真实缺口

### 1. 状态化 Verified 不能被错误要求在消费规则内重新出现 Eq

`Step_BobCommitLater` 的真实 Tamarin 规则只有 `State_VerifiedPending(...)` 前提和 `Event_BobCommit(...)`，
没有也不应再出现 `Eq(verified_auth,true)`。验证依据来自前一条 `Step_BobVerify` 中受 Equality restriction
约束的验签结果，并经内部线性状态传递。

导出器现在区分两类来源：

- 同规则 `verify_registered_signature`：仍强制匹配唯一的成功 `Eq(ref,true)`；
- `consume_state`／`read_persistent_state`：必须匹配独立抽取的实际 State 前提、相同 Verified 槽位、
  相同字段位置和实际 fact 路径，不伪造本规则不存在的 Eq。

此外修复了临时代码可能提前激活后续状态字段的问题：只有越过对应状态读取操作后，
其 Verified 字段才进入随后局部块。

开发报告中的 BobCommit link 明确保存 `producer_kind=consume_state`、`actual_eq_arguments=null`、
`state_guard_route_index=3` 和实际 `codegen_units[4].premises[0]`。同时保持
`state_route_refinement_proved=false`，因为原始 Tamarin marker 到 Lean typed cell 的全局对应尚未证明。
guard link 及 Verified provenance 投影现在还绑定实际事件位置
`codegen_units[4].actions[0]` 和参数
`['alice_id','bob_id',challenge,auth_transcript]`；保存和恢复投影分别绑定
`codegen_units[3].conclusions[0]` 与 `codegen_units[4].premises[0]`。导出器在筛选规则时保留原始
`codegen_units` 索引，避免把局部筛选序号误报成实际产物路径。

导出器还把这条实际链投影到既有 `VerifiedStateFlow` 有限来源策略：

```text
verify(verified_auth)
→ save(VerifiedPending,[verified_auth])
→ enterRule
→ restore(VerifiedPending)
→ emit(verified_auth)
```

Lean 的具体执行检查通过，并由 `observations_have_origin` 得到所有已观察能力均存在验证来源。
删除 `verify` 后仍宣称该流可执行的负控被内核拒绝。若 guarded event 跨越未证局部边界，投影器不会报成完整，
而是设置 `projection_complete=false` 并记录边界。投影中的 verify 还独立要求实际规则恰有
`Eq(verified_auth,true)`，保存 `codegen_units[3].actions[1]`；绕过上游一致性检查并删除该 Eq 的负例仍失败关闭。
该投影仍不是原始 Tamarin 语义的全局 refinement。

### 2. 新鲜挑战值不再由测试手工提供

导出器新增对每个 `fresh_value` 与实际线性 `Fr(~ref)` 前提的精确匹配，保存实际产物路径和实参。
有限机器新增 `fresh` 操作；编译把源消息值编码为目标值，并由 `fresh_compilation` 和既有机器组合定理证明对应。

每个抽取声明分配不同的有限 witness atom，仅用于一次具体可执行轨迹。报告明确设置
`global_freshness_refinement_proved=false`；未证明名义新鲜性、跨轨迹唯一性、Tamarin substitution 或 Fr 的全局语义。

## 诚实消息路由与有限攻击者

新增 `SignatureHonestRouting.lean`，对声明消息字段、实际 Out 构造模式和实际 In 构造模式建立有限对应。
签名开发样例的两条路由为：

1. `ChallengeMessage`：BobChallenge 的 `Out(~challenge)` 到 AliceResponse 的 `In(challenge)`；
2. `AuthenticationMessage`：AliceResponse 的 `Out(alice_signature)` 到 BobVerify 的 `In(alice_signature)`。

每条路由都独立保存实际 fact 路径，并由 Lean 检查源字段模式编译、实际 send 模式、实际 receive 模式和
send/receive 相等性。每条实际路由还实例化一条 `message_route_enqueue_compilation_*` 和一条
`message_route_observe_compilation_*`，后者把该 route 的 packet 构造接到攻击者知识观察。

`sourceEnqueue`／`targetEnqueue` 只从发送方状态构造 packet 并追加到显式有限队列；`sourceDeliver`／
`targetDeliver` 由调度器按索引选择并删除一包，再逐槽绑定到接收方。因而延迟和乱序已成为显式选择，越界交付失败；
签名开发轨迹的两次消息交接均已改为“入队→选择第 0 包→出队”，不再调用立即交付的 `sourceTransmit`。
源／目标两侧的入队、按索引删除与交付均有编译对应定理。`sourceReplayDeliver`／`targetReplayDeliver`
交付指定包但保留原队列，从而显式表达复制重放并证明编码对应。状态池和既有事件被保留，切换角色时验证标志被清除。

有限攻击者可以观察 packet 字段，并执行显式的 pair、fst、snd、sign、asymmetric encrypt/decrypt 动作；每个动作按索引
引用已有知识，sign/decrypt 要求相应私钥，encrypt 要求公钥。一串有限动作由 `sourceKnowledgeClosure`／
`targetKnowledgeClosure` 执行并具有编译对应。普通签名没有恢复消息的 destructor；测试确认对签名做 fst 或 decrypt 均失败，
且实际 ChallengeMessage 被观察后，仅持 Alice 公钥的攻击者仍不能执行签名动作。这里的“closure”是给定有限动作程序，
不是 Dolev-Yao 最小不动点；任意包合成、无界搜索和原始 In/Out substitution 仍在证明边界外。

## 形式化结果

新增或扩展的具体定理包括：

- `fresh_compilation`；
- `reference_expression_compilation`；
- `route_pattern_from_compilation`；
- `route_pattern_compilation`；
- `route_input_compilation`；
- `handoff_compilation`；
- `routed_machine_compilation`；
- `packet_compilation`；
- `packet_input_compilation`；
- `transmit_compilation`；
- `removePacketAt_compilation`；
- `enqueue_compilation`；
- `deliver_compilation`；
- `replay_deliver_compilation`；
- `observe_packet_compilation`；
- `observe_route_packet_compilation`；
- `knowledge_lookup_compilation`；
- `deduce_compilation`；
- `knowledge_step_compilation`；
- `knowledge_closure_compilation`。

真实 Lean 4.33.0 检查通过。`#print axioms` 只显示 Lean 标准的 `propext`、`Quot.sound`；
部分纯构造等式不依赖任何公理。正向形式化文件和 Witness 中不存在 `sorry`、`admit` 或用户 `axiom`。
失败负控输出中的 `sorryAx` 是 Lean 对未闭合错误定理的诊断，不属于正向证明。

固定开发 artifact：`artifacts/lean-bridge-upqdvmro/`。后续最终 Tamarin 表层核对产物见
`artifacts/lean-bridge-rw7avf49/` 和
`docs/research/signature-tamarin-surface-crosscheck-20260905-zh.md`。

最终表层核对又把 5 条实际规则导入有限 Lean scope 与 substitution 语义：5/5 scope theorem、
5/5 substitution theorem 通过，分别加入 5 个无来源变量负控并全部拒绝。该 substitution 只覆盖
有限构造项的顺序绑定实例化，不覆盖 Tamarin premise matching、统一、等式理论或 MSR 执行。
后续有限 fact-pool 层已对 5 条实际规则逐条执行：精确匹配事实名／persistent／参数项，检查重复变量一致，
消费 linear premise、保留 persistent premise，并在全部检查通过后原子插入 conclusion。5/5 规则 theorem 通过，
5/5 缺失 premise 负控拒绝；它们仍是逐规则独立 ground pool，不是共享池上的完整协议轨迹。
最终又把 5 条规则放入同一个有限共享池：两枚不同 Fr witness、两次显式 Out 入队／In 交付、签名方程 Eq guard、
Verified 状态传递和 Running／Commit 事件在一条具体轨迹内执行成功。删除交付、替换消息、签错误 transcript
但正常交付的三个完整轨迹负控全部拒绝。该结果仍只是存在性诚实轨迹，不是注入认证安全证明。

后续 [类型化签名桥](signature-tamarin-typed-bridge-20260905-zh.md) 又显式连接共享轨迹与本报告中的实际类型化块：
表层 transcript/signature/pk 经公开的 atom/key 重命名投影到现有 `Target` 项；同一表层 Eq guard 与
`verifyTarget` 相等，实际发送块计算出同一 transcript/signature，实际接收块产生同一 Verified 槽位。
这一有限终态对应缩小了两套语义之间的缺口，但还没有证明每个路由、状态和规则步骤都保持统一模拟关系。

| 指标 | 结果 |
|---|---:|
| 局部密码／事件块 | 3 |
| 局部块原口径覆盖操作 | 6 |
| 有限机器覆盖操作（含 receive/fresh/state） | 13/16 |
| 状态声明 | 4 |
| 接收声明 | 2 |
| fresh 声明 | 1 |
| 完整消息路由 | 2（各有实际入队和观察定理） |
| 有限攻击者检查 | `candidate_finite_adversary_checked=true` |
| 有限机器片段 | 4 |
| Verified 来源投影操作 | 5（complete） |
| 正向 Witness | 返回码 0 |
| 局部块负控 | 3/3 拒绝 |
| guard 负控 | 1/1 拒绝 |
| 状态负控 | 12/12 拒绝 |
| transcript 负控 | 2/2 拒绝 |
| receive 负控 | 2/2 拒绝 |
| Fr 槽位负控 | 1/1 拒绝 |
| message route 负控 | 2/2 拒绝 |
| machine 负控 | 4/4 拒绝 |
| 实际规则 scope theorem／负控 | 5/5 通过；5/5 拒绝 |
| 实际规则 substitution theorem／负控 | 5/5 通过；5/5 拒绝 |
| 实际规则 fact-pool execution theorem／负控 | 5/5 通过；5/5 拒绝 |
| 共享 fact-pool 有限轨迹／负控 | 1/1 通过；3/3 拒绝 |
| 表层签名项→typed sign/verify 块／负控 | 1/1 通过；1/1 拒绝 |
| Verified 来源删除负控 | 1/1 拒绝 |

仍未计入 `source_machine_*` 内部操作覆盖的三个源操作是两次 `send_message` 和最终 `terminate`；两个 send 已在组合轨迹中
落实为显式队列入队和调度交付，但尚未成为统一机器指令。terminate 对当前局部状态无安全语义，也未静默计为已证。

## Tamarin 证据边界

本阶段没有重新调用 Tamarin，也没有模型调用。现有固定证据
`artifacts/verified-state-_smvtsgg/summary.json` 所绑定的 `semantic_action_plan.py` SHA-256
与当前文件仍完全一致。该真实 Tamarin 1.12.0／Maude 3.2.1 运行中：

- Signature：HostDerivedExecutability verified，InjectiveAgreement verified，退出码均为 0；
- MAC：HostDerivedExecutability verified，InjectiveAgreement verified，退出码均为 0；
- 网络／公开伪造 Verified 的旧漏洞快照认证均 falsified。

两项正常模型仍是 `semantic_fidelity_required`、`accepted=false`。Tamarin 证明的是固定模型和威胁模型，
不能代替自然语言需求保真；本轮 Lean 有限对应也没有改变该判定。

## 回归、版本与哈希

21 个相关测试文件在复制重放、有限攻击者知识和实际路由观察定理接入后重新完成广泛回归：
334 passed、0 failed、0 errors、0 skipped，425.14 秒。
JUnit：`artifacts/signature-finite-adversary-regression-20260905.xml`。
另有针对导出器、有限机器和 Verified provenance 的 43 项集中回归全部通过，177.06 秒。

Git HEAD：`40542017b67da64916caa342f77213570c0f45e4`；保留原脏工作区，未提交、未清理用户文件。
Lean 4.33.0 commit `d8b18978322de05a8f3dba51ef03cf5461676c17`。

| 文件 | SHA-256 |
|---|---|
| `lean_block_export.py` | `8b1eddb96e7932bb5e2df2967c48f3d82ed9888fec860db87b80bab44ed33a1a` |
| `run_lean_block_bridge.py` | `3e2ef96703c35947b1a848dd4c5a317f3903a5d6a963854b0350e7012288aa02` |
| `SignatureStateMachine.lean` | `2455c19cc9901d961b2ece296f277fd17bfaaeebaf18405fa1a2bc1343b5f2ce` |
| `SignatureHonestRouting.lean` | `e759a5d557b95f6d1e8c625f85e85f4ba24ae15cc6e3d29da0b5c3f8cf6099cf` |
| `SignatureHonestRoutingTests.lean` | `2d3995656bac1af2d7d26ac8263cdde647926b66f8d5539517bbbe723049ef5a` |
| `test_lean_machine_segments.py` | `6ffc9bc74f141a541bc0fa7dff18cd2bed237fce6dd6b5636e7b26495276fe57` |
| `test_lean_block_export.py` | `0dec654b438c7c6e9d6a75c821d4b788a306880838d26074ced05d5065db0584` |
| JUnit | `cfc17554adbf99219d81d1c8b150caf478f9114d5763f58af90d6f7993727ba1` |
| artifact summary | `ac01677ee5a99c0159d0774a1a80e06a5c490b8eb4334e2b618ab54e49a9a82c` |
| positive Witness | `00ac8aa923e4468701539902884a67c36fec3b01172bddcff095dd6a862f2101` |

## 尚未证明与下一步

1. 最终 `.spthy` 的 5 条规则现已由独立有限表层解析器读取，与全部 codegen 规则逐项核对，并通过 Python 与 Lean 两层有限变量来源审计；但 Python 解析器到 Tamarin 官方解析 AST、substitution 和可推导性语义的完整 refinement 尚未完成。
   当前新增的有限 substitution 证明只说明导出的 ground 实例化可完成，尚未证明 Tamarin 的 premise fact matching、变量统一和等式归约与之对应。
   新增 fact-pool 执行进一步覆盖精确构造匹配和线性／持久消费，但仍未证明官方匹配器、内建事实、restriction 或跨规则调度对应。
   共享轨迹已覆盖本次诚实规则顺序和窄化签名 Eq，但没有攻击者知识、无界重放或官方 MSR 调度，不能替代 Tamarin 安全证明。
2. typed Verified cell 与 Tamarin 中由 verify/Eq/restriction 产生并跨 State fact 传递的全局来源不变量尚未形式化闭合。
3. 有限 witness atom 不等于完整 Fr 语义；需要证明同一执行中的注入分配及其与原始 fresh substitution 的对应。
4. Out/In 构造模式相等、有限队列、复制重放和有界显式推导仍不等于 Dolev-Yao 网络；最小不动点知识闭包、任意包合成、无界轨迹、并发和 MSR 原子性未证明。
5. 两个 send 已进入显式有限队列组合轨迹，但尚未成为统一机器指令；terminate 也未进入，完整原始 MSR 覆盖仍不是 16/16。
6. semantic fidelity 尚需独立证据，Sigfox 完整原文歧义仍不能静默选择。
7. 未做公平新 LLM 实验，不能声称陌生签名协议生成成功率提高。

下一步优先把已建立的签名项与两个实际类型化块终态对应扩展成共享 fact-pool 轨迹与现有有限状态机／
消息队列／Verified 来源组合轨迹的逐操作前向模拟，再加入
持久攻击者知识、截获、复制和重放；随后处理 typed Verified 到实际 Tamarin
verify/Eq/restriction/State 链以及官方 MSR 语义的全局 refinement。
