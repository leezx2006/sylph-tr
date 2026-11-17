# 接收消息与状态字段的有限绑定证据

日期：2026-09-05。有限子目标已验证；完整 Python→Tamarin refinement、协议认证与生成能力评价均未完成。

## 结论

本阶段修复了 Lean 开发桥中的一个真实断点：同一 Tamarin 规则的 `In(...)` 网络前提和 `State_*(...)`
状态前提此前会被 `receive_message` 边界切成两个互不关联的有限片段。现在，规则开头唯一的接收操作被显式归一化为
`enterRule`，先绑定有限 ground 输入，再执行状态匹配、局部密码块和状态保存。

这使有限机器能够拒绝“网络输入值与状态中已保存的同槽位值不同”的执行。它没有证明原始网络攻击者语义、
Tamarin 规则 substitution 或完整 MSR 原子执行，因此 `receive_message` 仍保留为完整协议的未证明边界，
`full_refinement_proved=false`、`certification_unlocked=false`。

## 根因与实际规则

开发签名样例的 `BobVerify` 源动作顺序为：

```text
consume PendingChallenge
receive AuthenticationMessage
build transcript
verify signature
create VerifiedPending
```

Tamarin 中状态与网络读取都是同一规则的并列前提，并不存在先后时间。旧导出器把 `receive_message` 视为硬边界，
生成两个机器片段：单独读取状态，以及单独构造 transcript／验签／保存状态。两者之间没有共享 locals，故不能证明
输入字段和状态字段的相等约束。

真实夹具同时确认：`AuthenticationMessage` 只携带 `alice_signature`；`challenge` 来自 `PendingChallenge` 状态，
身份是公开值。没有为了测试而虚构四字段网络消息。

## 实现

- `lean_block_export.py` 报告升级为 `sylph-tr.lean-block-export/1.8`。
- 每个源 `receive_message` 与实际编译规则中唯一的线性 `In(term)` 独立提取；保存真实 `codegen_units` 路径、
  原始实参、声明字段、源打包表达式和实际目标表达式。
- 生成 `receive_pattern_translation_i`，由 Lean 检查实际 `In` 构造项是否等于声明消息模式的 `compileExpr`。
- 只对规则开头由 `receive_message`、`consume_state`、`read_persistent_state` 组成的前提区做归一化；最多允许一个接收，
  其他位置或多接收失败关闭，不扩张生产 DSL 的 transition cardinality。
- 有限机器函数显式接受 `frameIndices` 与 `input`；目标输入逐槽使用 `encode`，并复用既有 `compileOp` 和
  `run_machine_compilation`，没有创建平行生产语言。
- `run_lean_block_bridge.py` 新增逐接收模式负控，并显式执行 `SignatureStateMatchingTests.lean`，不再只编译匹配模块。

## Lean 证据

固定开发 artifact：`artifacts/lean-bridge-2l29yf1c/`。

| 用例 | 局部块 | 接收声明 | 有限机器片段 | 篡改负控 | 结果 |
|---|---:|---:|---:|---:|---|
| VerifiedStateDevelopmentSignature | 2 | 2 | 4 | 22/22 拒绝 | 通过 |
| AuthorizationTrial（状态＋网络共享值） | 3 | 2 | 3 | 23/23 拒绝 | 通过 |

两份正向 Witness 返回码均为 0。依赖构建、`SignatureBlockTests`、`SignatureStateFramesTests`、
`SignatureStateMatchingTests`、`SignatureStateMachineTests` 返回码均为 0。45 个负控分别篡改局部指令、验证 guard、
状态 owner／布局／引用来源、transcript、机器状态动作和实际接收模式，全部被 Lean 拒绝。

两条接收模式定理均显示“不依赖任何公理”。机器执行定理只显示 Lean 标准的 `propext`、`Quot.sound`。
正向形式化源与 Witness 中没有 `sorry`、`admit` 或用户 `axiom`。失败负控的错误输出会出现 `sorryAx`，
这是 Lean 对未闭合错误定理的诊断，未被计入正向证明。

签名样例 `BobVerify` 当前有限片段为：

```text
enterRule(Bob, input)
load PendingChallenge
build transcript + verify signature
save VerifiedPending
```

`source_operation_indices=[0,2,3,4]`，接收动作 1 记录为 `normalized_input_operation_index=1`，
但不计入完整已证明覆盖数。`raw_input_refinement_proved=false`、`raw_msr_refinement_proved=false`。

签名方 `AliceResponse` 也形成 `enterRule(Alice,input) → build transcript → sign → emit Running` 片段。
具体 Lean 执行检查显示：提供 challenge 槽位时源／目标机器成功，缺少该输入时源机器失败。因而该输入不是仅记录在 JSON 中，
而是确实供后续 transcript 和签名计算使用。

## Tamarin ground-matching 对照

新鲜运行目录：`artifacts/state-matching-probe-cfou4xdq/`。真实工具为 Tamarin 1.12.0、Maude 3.2.1；
三项进程返回码均为 0，良构检查成功：

| exists-trace 目标 | 结果 |
|---|---|
| SameVariableExecutable | verified |
| DifferentSharedVariableExecutable | falsified |
| IndependentVariablesExecutable | verified |

含义分别是：相同常量可满足两个同名变量前提；不同常量不能被同一个共享变量同时匹配；两个独立变量可分别匹配。
这是 ground 匹配语义对照，不是协议安全认证。模型和运行器 SHA-256 与本轮源文件一致，模型调用为 0。

## 回归与版本

与上一阶段相同的 21 个测试文件完整回归：326 passed、0 failed、0 errors、0 skipped，344.66 秒。
JUnit：`artifacts/signature-receive-binding-regression-20260905.xml`。

Git HEAD：`40542017b67da64916caa342f77213570c0f45e4`；原脏工作区保留，未提交。
Lean 4.33.0 commit `d8b18978322de05a8f3dba51ef03cf5461676c17`；二进制 SHA-256：
`dd86e9b24990b1da425ea4af910f016e4db8f9a25c9ddad27bc6bee3690e677f`。

| 文件 | SHA-256 |
|---|---|
| `lean_block_export.py` | `f1a58088427fd3e9bedba46237763e9ca26eac41b70f1b042d8d976d3b167b86` |
| `run_lean_block_bridge.py` | `b8902cc1a1b6563348bfa67283c5e39ad4a93e03d6dc71a43ed5a19e7e41940a` |
| `test_lean_machine_segments.py` | `6b1b5f22ac8bb878328e1f6985ab6f0100b2867862ceda75e66bb7a743949595` |
| `SignatureStateMatching.lean` | `34d96f26e28a25e11b33bfdbe2d5514d6ff0f43d025070baf6572decbd4130e0` |
| `SignatureStateMatchingTests.lean` | `ee359cb95fb6f80a76af6afb322fdd114a2fdce365b7b228ba919b357d5460ab` |
| `SignatureStateMachine.lean` | `cd3b01b9f6ba24b52d7ab69ef271b736f7de6cbb4f7189604ecb473b7eaeb643` |
| `state-variable-matching.spthy` | `56bb9d69862b1b9ad053470bee238542127f2e28f9bce99c21f92c3b6558a098` |
| `run_state_matching_development.py` | `98dc409bc47f47ca251aee50a9837418c5d6b7706c9d8877c226dc517ad8e4db` |
| JUnit | `9ec2f9f581b8c033053c5614eeb57e5bd53bd8f24117e6ec9852e0160f48de5e` |

Artifact 内的导出器、桥接器、Lean 模块和测试快照均已逐项核对，未发现哈希不一致；两份 Witness 的哈希分别为
`ff369206d0ebf4cbe5c492a4b1f29dcae3f3db6f42c5adb6dca24b699f58aa65` 和
`6cc08a75525aa218e306d03e52b5891259f4e859af2ed9c032d4fba041beffb1`。

## 仍未证明与下一步

1. 本阶段没有把 Tamarin 的 `In(term)` substitution、攻击者可推导性和消息来源证明为有限 `input` 函数。
2. Tamarin 的同规则原子性、fresh 分配、初始状态准入和跨规则调度尚未 refinement。
3. Verified marker 从实际 Tamarin guard 经状态存取到后续事件的全局来源链仍未闭合。
4. 生产 DSL 仍只支持单 pre-state／post-state；本阶段没有绕过这一限制。
5. 未调用 LLM、未读取 blind oracle、未改变冻结实验；不能声称陌生协议生成成功率提高。

下一步应对接实际规则前提 substitution 与发送／接收消息来源，再闭合 Verified 全局来源。
完成这些前，签名协议试点仍不能进入认证路径。
