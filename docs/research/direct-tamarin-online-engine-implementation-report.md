# Direct-Tamarin 在线语义约束器：实现与证明报告

日期：2026-08-23  
实现分支：`codex/paper-b-semantic-core`

## 1. 已实现的系统

本实现不让模型输出任意 `.spthy` 字符串，而是让模型逐步提交封闭、结构化的
Tamarin 操作。状态机维护声明表、单个可编辑 draft、已封存规则、协议契约、开放
义务和内容哈希。每一步返回三种互不混淆的结果：

- `proposal_rejected`：当前操作非法，但原状态仍可继续；
- `branch_rejected`：存在 Lean 可验证的稳定错误证书，该分支不可完成；
- `accept` / `finish_ready`：操作被接受；Finish 还要求全部终态义务成立。

核心运行路径如下：

```text
LLM structured action
  -> dynamic closed JSON Schema
  -> Python proposal/state checks
  -> candidate-local Seal
  -> Lean executable predicate
  -> immutable sealed state + hash-chained evidence
  -> Finish predicate + contract coverage
  -> canonical .spthy renderer
  -> hash-bound Tamarin checkpoint
```

## 2. 证明先于实现的边界

| 工程门 | Lean 定义/定理 | 实现位置 |
|---|---|---|
| 原子 Seal | `commitAllowedB_iff`, `commitRuleChecked_preserves_invariant` | `direct_tamarin_actions.py`, `online_constraint_engine.py` |
| 运行不变量 | `direct_boundary_runs_preserve`, `direct_generated_finish_sound` | `DirectOnline.lean`, `ProofBackedConstraintEngine` |
| 九类稳定错误 | `verifyStableErrorCert_iff`, `stable_error_certificate_sound`, `rejection_sound` | `stable_certificates.py`, `LeanKernelClient.verify_certificate` |
| 不误剪可完成前缀 | `no_false_rejection_prefix_tolerance`, `no_false_rejection_for_goal` | 仅稳定证书触发 `branch_rejected` |
| 输出变量可构造 | `outputVariablesConstructibleB_sound/complete` | Seal 静态诊断和证书 |
| `Fr/In/Out` 固定形状 | `specialFactShapesLegalB_sound/complete` | 声明约束、Seal、稳定证书 |
| 线性前提有生产者 | `linearPremisesProducedB_iff` | producer-consumer 图；只阻塞 Finish，不剪枝 |
| Finish | `readyToFinishB_iff`, `finishChecked_sound/complete` | `ready_to_finish`, Lean Finish boundary |
| 契约 action 覆盖 | `contractCoveredB_iff`, `finalAcceptB_sound` | `RequireAction`, Finish contract check |
| beam 不削弱安全 | `direct_boundary_beam_inherits_safety` | 搜索可以排序，但不能绕过同一 step relation |

Lean 工件当前包含 126 个 theorem 声明、126 个 `#print axioms` 审计项，且
`sorry/admit/项目 axiom` 数量为 0。

## 3. 九类已证明稳定证书

1. 同名事实 arity 冲突；
2. 同名事实 persistence 冲突；
3. occurrence 实参数量与签名不符；
4. 特殊事实出现在非法 rule position；
5. action fact 不是 ordinary linear fact；
6. sealed rule 中变量未绑定；
7. fresh 变量没有同规则 `Fr` 来源；
8. action/conclusion 变量没有同规则 premise provider；
9. `Fr/In/Out` 不满足固定 Tamarin 形状。

第 6–8 类只有在规则封存后才稳定，因为 draft 仍可补 binder、`Fr` 或 provider。
“线性 premise 尚无 producer”不属于稳定错误：未来规则可以补 producer，所以它
只阻塞 Finish。这一划分是机械化证明迫使系统作出的关键修正。

## 4. 支持的 direct fragment

- term：变量、公开常量、pair、一元/二元自由函数；
- sort：`msg/fresh/pub/nat`；`time` 是公式专用，在 rule term 边界拒绝；
- fact：ordinary，以及固定形状的 `Fr/In/Out`；
- rule：premise/action/conclusion 和规则内 binder；
- contract：必需 action 名称与 arity；
- final rendering：backend-owned deterministic renderer；使用 `nat` 时自动加入
  `builtins: natural-numbers`。

原始字符串 term、自由 `.spthy` 片段、任意 lemma 文本和隐藏 escape hatch 均不在
模型输出面内。

## 5. 工程证据

本次本地验证结果：

- Lean `lake build`：通过；
- Lean `Audit.lean`：126/126 条定理可审计；
- proof placeholders / project axioms：0；
- direct-online 测试：13/13 通过；
- 九类证书 Python↔真实 Lean 差分：全部同判；
- 正常 Seal、contract、Finish：真实 Lean boundary 通过；
- 内容寻址 snapshot、hash-chain、恢复和 deterministic replay：通过；
- 旧 online generation / protocol DSL / checker 回归：46/46 实际测试通过；
- canonical Tamarin checkpoint：进程适配、状态/契约/source/version/output hash
  绑定测试通过。

当前 Windows 会话没有本机 `tamarin-prover`；已有 VirtualBox VM 正在运行，但
本会话没有可用 SSH 凭据且 8788 API 未启动，因此本轮没有把新 renderer 的样例
记为“真实 Tamarin 1.12.0 已验证”。测试使用 fake Tamarin 只验证进程协议和证据
绑定，不冒充真实语法或安全证明。

## 6. 明确不声称的结论

- 没有证明 Python 代码与 Lean 状态机的完整 refinement；当前采用关键边界调用
  Lean、封闭数值投影和差分测试降低漂移风险。
- 没有证明 arbitrary `.spthy` parse/render round trip；renderer 只接受受限 typed
  fragment。
- Tamarin syntax/wellformedness checkpoint 不等于安全 lemma 已证明。
- `BoundVerifier.sound` 仍是具体 Tamarin adapter 必须履行的外部证明义务。
- 不声称九类证书覆盖所有 Tamarin 语义错误，也不声称有限 beam 完备。

这些不是遗漏后被隐藏，而是论文中必须保留的可信边界。下一阶段若要把结论提升
为端到端正式保证，应优先完成 Python projection refinement、真实 Tamarin
renderer conformance corpus，以及具体 `BoundVerifier` 的证据解释器。
