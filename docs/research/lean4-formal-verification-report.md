# Paper B Lean 4 机械化验证报告

Updated: 2026-08-23

## 1. 结论

本轮已将论文 B 的核心定理模式整理为独立 Lean 4 工程，并由 Lean
4.33.0 内核检查。当前结果是：

- 9 个形式化模块成功构建；
- 94 个 `theorem` 声明编译通过；
- 全部 94 个定理和回归见证已通过 `#print axioms` 逐项审计；
- 形式化源码中没有 `sorry`、`admit` 或项目自定义 `axiom`；
- 构建结果为 `Build completed successfully (12 jobs)`。

这证明了下表中的**数学定理模式**。它尚不自动证明 Python 实现已精确符合
Lean 定义，也不证明当前 DSL→Tamarin 编译器已建立双向模拟。

## 2. 可复现工件

- Lean 项目：`formal/`
- 工具链：`leanprover/lean4:v4.33.0`
- 外部 Lean package：无
- 主定理审计：`formal/Audit.lean`
- 初始五个核心模块的组合 SHA-256：
  `f5a8b891f738452bc39160ed4891f57487bc2c411d4085d498a309cb905965c0`
- 直接 Tamarin 构造模块 SHA-256：
  `8718d50fbc26b74c5440a0e313efccec4de5760ac890d292121f6a47e1449c15`
- 直接构造回归见证模块 SHA-256：
  `a2f23d703de818c2d0574c3e285fec734b1d945ff324779eb4e6a097d16b5900`
- 协议契约模块 SHA-256：
  `2fe2838204abc3bd59a2596c39dcc5ce3573f18f3481314e1d5c715e0a409f40`
- 协议契约回归见证模块 SHA-256：
  `12607f2592e440a162d7ebd18afb78546e25e8464967acbf21f7c0f34a7c8ff3`

复现命令：

```powershell
$env:ELAN_HOME = 'D:\Lean4\elan'
lake build
lake env lean Audit.lean
```

## 3. 定理映射

| 论文结果 | Lean 定理 | 机械化状态 | 边界 |
|---|---|---|---|
| 2.1 α-不变性 | `alpha_typing_invariance` | 已验证 | 有限 term calculus 的 typing；实际 compiler trace 部分未证 |
| state interface 名称无关 | `state_interface_alpha_invariance` | 已验证 | interface 仅保留 state ID、位置和类型 |
| 2.2 显式访问安全 | `explicit_state_access_safety` | 已验证 | owner 或显式 `accessRoles` |
| 2.4 子序列传递 | `ordered_subsequence_trans` | 已验证 | focused witness 规则 |
| 3.2 未产生 action 的空洞性 | `unproduced_event_absent`, `unproduced_action_vacuity` | 已验证 | 有限 rule list 执行模型 |
| 3.3 证书相对健全性 | `bounded_certificate_soundness` | 已验证 | 假设每个 evaluator 对其 predicate 健全 |
| 3.4 需求盲 gate 不充分 | `requirement_blind_gate_insufficiency` | 已验证 | 同一 observation、不同正确标签 |
| 4.1 action preservation | `runs_preserve_invariant` | 已验证 | 假设每个注册 step 保持 invariant |
| 4.1 `Finish` soundness | `constrained_generation_finish_sound` | 已验证 | kernel 级条件定理 |
| batch 授权 `Finish` | `finish_from_batch_iff`, `finish_from_batch_sound` | 已验证 | 具体定义：只有 projection 和 batch check 成功才返回 |
| 4.2 bounded prefix tolerance | `bounded_prefix_tolerance` | 已验证（迭代后） | 增加严格下降 rank，保证有限到达 |
| 5.1 hole completion soundness | `hole_completion_sound` | 已验证 | domain 和 global constraint 都成立 |
| 5.2 pruning 不丢解 | `safe_forward_pruning_preserves_solutions` | 已验证（迭代后） | 显式要求 `keep` 可判定，与有限候选域一致 |
| 6.1 有限 beam 不完备 | `finite_beam_incomplete_counterexample` | 已验证 | 构造成功分支排在保留的 `width` 个分支之后 |
| 6.3 Semantic Beam 安全继承 | `semantic_beam_inherits_safety` | 已验证 | 排序不改变所用 step relation |
| 8.1 字典序 repair 终止 | `strict_lex_repair_measure_well_founded` | 已验证 | 四维自然数字典序为良基关系 |
| 8.2 repair preservation | `repair_invariant_preservation` | 已验证 | 假设单个 repair 保持 invariant |
| 9.1 规范输入确定性 | `canonical_input_byte_determinism` | 已验证 | 纯函数同参同值，不推出语义保持 |
| 9.3 observable trace preservation | `observable_trace_equivalence_of_two_simulations` | 条件结论已验证 | 实际 forward/reverse compiler simulation 仍未建立 |
| τ 不可观测 | `tau_is_unobservable` | 已验证 | 对 observable projection 的定义定理 |
| 15.1 端到端条件安全 | `end_to_end_conditional_safety` | 已验证 | 前提 1–5 仍需分层提供证据 |
| 可执行静态检查反映 | `staticGoodB_iff` | 已验证 | 七项有限静态约束 |
| 可执行 Finish 反映 | `readyToFinishB_iff`, `finishChecked_sound` | 已验证 | committed/sealed 直接 Tamarin fragment |
| Fresh 来源稳定错误 | `stable_error_certificate_sound` | 已验证 | 仅在规则 sealed、facts 冻结后稳定 |
| 协议 action 覆盖 | `contractCoveredB_iff` | 已验证 | 有限 required-action contract |
| 最终组合接受 | `finalAcceptB_sound` | 条件结论已验证 | 具体 Tamarin adapter 必须提供 `BoundVerifier.sound` |

## 4. 由 Lean 触发的公式迭代

### 4.1 α-renaming 的逆映射方向

草稿中对环境恢复时一处使用了错误的 inverse law。对

\[
renameEnv(r^{-1},renameEnv(r,\Gamma))=\Gamma
\]

的点态化计算实际需要

\[
r^{-1}(r(x))=x,
\]

即 `leftInv`，而不是反方向的 `rightInv`。修正后 Lean 通过 typing 双向不变性。

### 4.2 Typed-hole 剪枝需要可判定性

原条件：

\[
\neg Keep(d)\Rightarrow\forall r.\neg\mathcal C(d,r).
\]

在构造逻辑中，由已知解 `\mathcal C(d,r)` 只能先得到 `\neg\neg Keep(d)`，不能无条件消去双重否定。由于论文的 typed-hole domain 本就是有限的，迭代后定理显式加入：

\[
Decidable(Keep(d)).
\]

这不改变工程设定，但消除了论文中未声明的经典逻辑假设。

### 4.3 Prefix tolerance 增加有限进度度量

原式

\[
Viable(p)\Rightarrow\exists a\in Next(p).Viable(pa)
\]

只保证存在一个仍可补全的下一步。若要得到“有限步内存在完成路径”，还需要排除永远只保留 viable 但不结束的链。迭代后使用：

\[
Decidable(WF(p))\land\neg WF(p)\Rightarrow
\exists a.\ Allowed(p,a)\land Viable(pa)\land rank(pa)<rank(p).
\]

Lean 已证明该条件下存在有限 allowed suffix 到达 `WF`。

### 4.4 `Finish` 改为可执行定义

原安全定理把 `Finish⇒WF` 当作前提，容易成为循环表述。Lean 工件另外定义：

\[
FinishFromBatch(s)=
\begin{cases}
Some(c),&project(s)=Some(c)\land batch(c)=true\\
None,&\text{otherwise}
\end{cases}
\]

并机械证明 `FinishFromBatch(s)=Some(c)` 当且仅当 projection 与 batch check 均成功。

## 5. 公理审计

当前 `Audit.lean` 审计全部 94 个定理和回归见证：

- 一部分计算性或构造性定理不依赖任何公理；
- 其余定理只依赖 Lean 标准逻辑基础中的 `propext`、`Quot.sound`；
- bounded prefix tolerance 通过显式有限 `fuel` 和可判定 `WF` 进行构造性归纳，不再需要 `Classical.choice`；
- 无项目自定义公理，无证明占位符。

## 6. 尚未被该工件证明的结论

1. Python batch validator 与 online kernel 对完整 DSL 的逐字段等价性。
2. 当前 Python 动作实现对 Lean `IncrementalKernel.step` 前提的 refinement。
3. `.spthy` renderer/parser 的 α-equivalent round-trip。
4. 完整 constructability、destructor、函数签名和等式理论。
5. producer/consumer、线性消费、compromise exception 与公式 guardedness 证书族。
6. 具体 Tamarin 调用器对 `BoundVerifier.sound` 接口的实现证据。
7. 若保留旧 DSL 路线，真实 forward simulation 和 reverse provenance 仍未建立。

## 7. 下一步

最有价值的下一轮不是继续增加抽象定理，而是建立实现对应：

1. 建立 Python direct-Tamarin state/action 到 Lean `PartialTheory` 的 refinement；
2. 移除 Python AST 的 raw-string term escape hatch，并证明 `.spthy` round-trip；
3. 为具体 Tamarin 调用器实现 digest 绑定和 `BoundVerifier.sound` 适配层；
4. 再扩展 constructability、producer/consumer 和 guardedness 证书族。

## 8. 直接 Tamarin 构造证明扩展（2026-08-23）

为支持摒弃独立 DSL 后的新论文路线，新增
`formal/SylphTRFormal/TamarinConstruction.lean`。该模块不经过
Protocol DSL，直接形式化部分 Tamarin theory 的 term、fact、规则位置、
显式 binder、sealed rule、holes 和开放义务。

### 8.1 提交扩展关系

`Extends(S,M)` 要求完整模型 `M` 保留 `S` 的全部 committed fact 和
binder；对 sealed rule，binder 和 fact membership 均双向保持，未来完成
不能通过补加 binder 或 `Fr` premise 修复已提交规则。Lean 已验证：

- `committed_fact_preserved`；
- `sealed_binder_membership_preserved`；
- `sealed_fact_membership_preserved`；
- `materialize_extends`。

这解释了为什么未关闭 draft 中的未绑定变量不能形成稳定错误，而 sealed
规则中的同类错误可以形成稳定证书。

### 8.2 七类可执行稳定错误证书

`verifyStableErrorCert` 是可计算的 Boolean verifier，目前覆盖：

1. 同名 fact 的 arity 冲突；
2. 同名 fact 的 linear/persistent 冲突；
3. occurrence 参数数量与声明 arity 不符；
4. `Fr`、`In`、`Out` 等特殊 fact 位置非法；
5. action fact 使用特殊或 persistent 形态；
6. sealed rule 中出现未绑定变量。
7. sealed rule 中 fresh-sort 变量缺少同规则 `Fr` premise 来源。

`stable_error_certificate_sound` 已机械证明：

\[
verifyStableErrorCert(S,c)=true
\Rightarrow
\forall M.\ Extends(S,M)\Rightarrow\neg StaticGood(M).
\]

### 8.3 拒绝健全性与无误剪

由证书健全性直接推出：

\[
Rejects(S)\Rightarrow\neg StaticViable(S),
\]

以及逆否形式：

\[
StaticViable(S)\Rightarrow\neg Rejects(S).
\]

模块还证明了对任意附加完成目标 `goal : Theory → Prop` 的更强形式：

\[
ViableFor(goal,S)\Rightarrow\neg Rejects(S).
\]

因此后续可以把有限协议契约或其他接受目标代入 `goal`，而无需修改稳定
错误证明。该定理只保证硬拒绝不会删除满足声明目标的静态良构完成，不宣称
精确决定完整、无界 Tamarin 可补全性。

### 8.4 动作与 Finish 边界

`commit_rule_preserves_invariant` 验证原子规则提交保持静态不变量。
`staticGoodB_iff` 与 `readyToFinishB_iff` 已证明布尔检查和逻辑规格双向等价；
`finishChecked_sound` 证明可执行 Finish 返回 theory 时必然满足
`StaticGood`，`finishChecked_complete` 证明所有 ready 状态都会被接受。

### 8.5 机械回归见证

`TamarinConstructionTests.lean` 由 Lean kernel 直接计算并验证：

- 具体 arity 冲突证书返回 `true`，且该状态不存在静态良构完成；
- 相同未绑定变量在规则未 sealed 时证书返回 `false`；
- sealed 后证书返回 `true`。
- fresh 来源缺失在未 sealed 时不稳定、sealed 后稳定且无静态良构完成；
- 显式 `Fr` premise 使可执行 Finish 通过；
- required action 缺失、过期 theory digest 均被最终检查拒绝。

### 8.6 协议契约与最终证据绑定

`contractCoveredB_iff` 证明有限 required-action contract 的布尔检查与逻辑
覆盖条件等价。`finalAcceptB_sound` 组合：

1. 可执行 Finish；
2. required-action 覆盖；
3. 外部证据 accepted bit；
4. theory digest 与 contract digest 绑定；
5. `BoundVerifier.sound` 给出的安全目标。

因此最终接受不能与任何已验证稳定拒绝共存。该结论没有把 Tamarin 可靠性
伪装成 Lean 内部事实；具体适配器仍必须实现并证明 `BoundVerifier.sound`。

### 8.7 新边界

本扩展已经关闭“稳定错误证书推出无误剪”的抽象证明，但尚未关闭：

1. Python Tamarin AST 与 Lean `PartialTheory` 的 refinement；
2. `.spthy` renderer/parser round-trip；
3. partial theory sealer 的透明性和诊断反映；
4. 协议知识 constructability、producer/consumer、action/lemma 依赖与
   guardedness 的完整证书族；
5. 具体 Tamarin 进程与已证明 `BoundVerifier` 适配器。
