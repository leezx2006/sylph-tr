# 论文 C：关系型隐私理论 Lean 4 验证报告

验证日期：2026-08-23  
工具链：Lean 4.33.0，Lake 5.0.0  
构建结果：`Build completed successfully (12 jobs).`  
独立验证退出码：0  
公理审计：23 个报告定理均为 `does not depend on any axioms`  
源码占位符：未发现 `sorry`、`admit`、用户声明的 `axiom` 或 `unsafe`

## 1. 最终数学结论

本次验证修正了最初过强的直觉。下面这个推导一般不成立：

```text
ML ≈ MR
EL ≼ ML
ER ≼ MR
────────
EL ≈ ER          错误
```

其中 `ML/MR` 是左右符号模型，`EL/ER` 是左右实现。Lean 中已经构造反例：

```text
ML = MR = {false, true}
EL = {false}
ER = {true}
```

于是左右符号模型等价，两个实现也分别 refinement 对应模型，但左右实现明显
可区分。定理 `UnaryCounterexample.unary_refinement_is_insufficient` 对这个反例
给出了零公理依赖证明。

所以，符号不可区分性不能仅靠两个普通、单向的 implementation-to-model
trace inclusion 传递。必须提供能够同步左右选择的关系型证据。

## 2. 形式对象

### 2.1 带静默步的系统

标签定义为：

```text
Label O ::= silent | visible(o),  o ∈ O
```

`SilentClosure` 表示有限个静默步的自反传递闭包。一个弱可见步定义为：

```text
s ==τ*==> s1 --visible(o)--> s2 ==τ*==> s'
```

`SaturatedWeakStep` 同时包含静默闭包与上述弱可见步。

### 2.2 有限可见弱双模拟

关系 `R(sL,sR)` 是 `SaturatedWeakBisimulation`，当且仅当左右任意一个
saturated weak step 都能在另一侧找到具有相同标签的匹配步，并保持 `R`。

Lean 已证明：

```text
SaturatedWeakBisimulation(stepL, stepR, R)
∧ R(initialL, initialR)
──────────────────────────────────────────
FiniteVisibleTraces(L) ≈ FiniteVisibleTraces(R)
```

对应定理为：

- `saturatedWeakBisimulation_implies_finite_trace_equivalence`；
- 中间提升定理 `weakBisimulation_implies_finite_trace_equivalence`。

### 2.3 四层关系型 refinement square

定义一个四元关系：

```text
Q(eL, mL, mR, eR)
```

它同时关联：

- 左实现状态 `eL`；
- 左符号模型状态 `mL`；
- 右符号模型状态 `mR`；
- 右实现状态 `eR`。

`FourLayerRelationalRefinement` 要求：从 `Q` 关联的状态出发，左实现或右实现
的每个 saturated weak step，都能在另外三层找到相同可见标签的匹配步，且
后继四元组继续满足 `Q`。

Lean 已证明该四层关系投影到两端实现后形成 saturated weak bisimulation：

```text
FourLayerRelationalRefinement(Q)
────────────────────────────────────────
SaturatedWeakBisimulation(EL, ER, ∃mL mR. Q)
```

对应定理为：

- `fourLayerRelationalRefinement_projects_to_bisimulation`。

进一步得到核心充分条件：

```text
FourLayerRelationalRefinement(Q)
∧ Q(initialEL, initialML, initialMR, initialER)
───────────────────────────────────────────
FiniteVisibleTraces(EL) ≈ FiniteVisibleTraces(ER)
```

对应定理为：

- `four_layer_refinement_implies_implementation_privacy`。

这里的“privacy”严格限定为所选攻击者观察域上的有限可见轨迹等价。

## 3. 观察边界反例

Lean 还验证了：如果把真实差异从观察函数中擦除，可区分的实现会表现为等价。

```text
fine observation:   false ≠ true       可区分
erased observation: () = ()            等价
```

对应定理为 `UnaryCounterexample.coarse_observation_can_hide_a_leak`。

因此，在任何实例化中，网络消息、长度、错误、终止、调用顺序或时间等信息只有
明确进入 `Observation` 类型和标签后，才受到上述定理保护。不能从擦除后的等价
推出更精细观察下的隐私。

## 4. 已证明与未证明的边界

### 已由 Lean 内核证明

- 普通单向 refinement 不足以保持左右不可区分性；
- 粗粒度观察可能隐藏实现泄漏；
- saturated weak bisimulation 导出有限可见轨迹等价；
- 两侧 trace equivalence 在两边 conformance 下可组合；
- 四层关系型 refinement square 投影为实现弱双模拟；
- 四层初始状态相关时，两端实现具有有限观察轨迹等价。

### 当前尚未证明

- Tamarin `diff`/bi-system 的完整操作语义与本 Lean LTS 的对应；
- Tamarin 的 observational equivalence proof 如何产生四层关系 `Q`；
- Tamigloo 如何生成关系型而非一元 I/O specification；
- Gobra、VeriFast 或其他代码验证器如何检查 `Q` 的实现侧义务；
- 纯 divergence、termination-sensitive 或 infinite-trace equivalence；
- 未进入 `Observation` 的 timing、长度、错误和微架构侧信道；
- 符号不可区分性到计算密码学不可区分性的 computational soundness；
- 任一真实协议实现的关系型验证。

所以当前准确结论是：

> 已经机器证明了有限观察语义下，端到端实现隐私成立所需的一个关系型充分
> 条件，并机器证明了普通 unary refinement 条件不足；尚未证明真实 Tamarin、
> Tamigloo 和程序验证器满足该充分条件。

## 5. 下一阶段 proof obligations

1. 给 Tamarin bi-system 定义可与本 LTS 对接的 attacker-view semantics。
2. 证明选定 Tamarin fragment 的 diff-equivalence 导出模型层关系。
3. 将模型层关系编译成 relational I/O obligations。
4. 选择 self-composition、product program 或 relational separation logic 检查实现。
5. 对一个隐私协议构造实际的四层关系 `Q` 并完成实例化证明。
6. 根据目标主张逐步加入 termination、长度、错误或 timing observations。

## 6. 复现命令

```powershell
& 'D:\Lean4\lean\bin\lake.exe' build
& 'D:\Lean4\lean\bin\lake.exe' env lean Verification.lean
```
