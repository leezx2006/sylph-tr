# 论文 C：Lean 4 公式验证报告

验证日期：2026-08-23  
工具链：Lean 4.33.0，Lake 5.0.0  
项目：`sylph_tr_refinement`  
外部 Lean 依赖：无

## 1. 验证结论

当前版本通过 Lean 内核检查：

```text
Build completed successfully (10 jobs).
```

独立验证入口 `Verification.lean` 返回退出码 0。对报告涉及的全部 15 个
定理执行了 `#print axioms`；全部结果均为：

```text
does not depend on any axioms
```

源码扫描未发现 `sorry`、`admit`、用户声明的 `axiom` 或 `unsafe`。

这表示下列“逻辑框架定理”和“最小编译器 fragment 定理”已被 Lean
内核验证；不表示尚未建模的 Python 编译器、Tamigloo、Gobra、密码库和
运行环境已经被证明正确。

## 2. 论文公式与 Lean 定理的对应

设 `TrD`、`TrT`、`TrI`、`TrE` 分别是 DSL、Tamarin、I/O specification
和实现允许的轨迹集合，`πD`、`πT`、`πI`、`πE` 是到共同观察域的投影。

| 论文公式或主张 | Lean 表示 | 结果 |
|---|---|---|
| `πT(TrT) ≈ πD(TrD)` | `ObservableEquivalent trD trT πD πT` | 定义并作为组合定理的显式前提 |
| `πI(TrI) ≼ πT(TrT)` | `ObservableRefines trI trT πI πT` | 定义并作为组合定理的显式前提 |
| `πE(TrE) ≼ πI(TrI)` | `ObservableRefines trE trI πE πI` | 定义并作为组合定理的显式前提 |
| `πE(TrE) ≼ πD(TrD)` | `end_to_end_refinement` | 已证明 |
| DSL 上的观察性质传递到实现 | `end_to_end_property_transfer` | 已证明，零公理依赖 |
| 单步 forward simulation 提升到有限轨迹 | `execution_forward_simulation` | 已证明 |
| 单步模拟导出 reachable trace refinement | `reachable_trace_refinement` | 已证明 |
| 最小 DSL rule 编译保持观察轨迹 | `compiler_trace_refinement` | 已证明，零公理依赖 |
| artifact 被不同 digest 的对象替换时拒绝 | `changed_digest_rejects_substitution` | 已证明 |
| hash 相同时对象唯一 | `bound_artifact_unique_of_injective_hash` | 已证明，但明确要求 hash 函数单射 |
| 任一证据层缺失时不能得到最终 verified | `missing_verifier_prevents_end_to_end` | 已证明，零公理依赖 |
| source map 为 unknown 时不能得到最终 verified | `unknown_source_map_prevents_end_to_end` | 已证明 |

这里的 `A ≼ B` 定义为：A 中的每条允许轨迹，都存在 B 中的一条允许轨迹，
且两条轨迹在各自投影后具有相同观察。因此它表达“实现不产生模型之外的
可观察行为”。`≈` 定义为两个方向的 `≼`。

## 3. 已验证的推导链

Lean 中的组合推导是：

```text
TrE ≼ TrI
TrI ≼ TrT
TrT ≼ TrD       （由 TrD ≈ TrT 取反向 refinement）
──────────
TrE ≼ TrD
```

再由一般性质传递定理：

```text
TrE ≼ TrD    ∧    ∀ d ∈ TrD, Φ(πD(d))
──────────────────────────────────────
            ∀ e ∈ TrE, Φ(πE(e))
```

这正是论文中应声称的“有前提的性质传递”，而不是无条件部署安全。

## 4. 具体证明与抽象 proof obligation 的边界

本次已经对一个最小 role-local 编译 fragment 给出具体证明。它包含：

- 有限状态和事件；
- DSL rule 的 source、event、target；
- 逐规则编译为 Tamarin-shaped state/action/step；
- 单步观察保持；
- 有限执行和 reachable trace 的观察保持。

以下内容当前只以组合定理的前提存在，尚没有连接到生产代码的机械证明：

- 生产 Python `Protocol DSL -> Tamarin` 编译器实现符合 `CoreFragment`；
- Tamarin 模型确实满足对应安全性质；
- Tamigloo 的 `Tamarin -> I/O specification` 生成满足 profile adequacy；
- I/O obligation 与 Gobra/VeriFast obligation 的逐项 correspondence；
- 具体实现通过真实 verifier；
- source map 从 DSL 节点连续覆盖到实现检查结果；
- SHA-256 的碰撞抗性；当前 uniqueness 定理只在 hash 单射的数学前提下成立；
- serialization、parser、crypto adapter、network、并发、runtime 和部署环境；
- 无限轨迹与 liveness。

因此，当前可以准确表述为：**组合定理与最小 DSL→Tamarin fragment 已经
machine-checked；完整 Sylph-TR 工具链仍需逐层 discharge 其 proof obligations。**

## 5. 公式迭代记录

1. 初始模块把文档命令放在 `import` 之前，Lean 拒绝模块；已移动 import。
2. 有限轨迹归纳中，自动化没有使用尾轨迹相等证据；改为显式重写头事件
   相等与尾轨迹相等，完成 `execution_forward_simulation`。
3. 初始 `accepted` 用六分支模式匹配定义，fail-closed 定理通过自动化证明时
   引入了 `propext`。将其等价地重写为 `status = success`，并改为直接证据
   消去后，相关定理均为零公理依赖。

这些修正没有削弱结论；第三项使证据条件更直接，并加强了内核依赖审计结果。

## 6. 复现命令

在本目录运行：

```powershell
& 'D:\Lean4\lean\bin\lake.exe' build
& 'D:\Lean4\lean\bin\lake.exe' env lean Verification.lean
```

第一条命令应显示 `Build completed successfully (10 jobs).`；第二条命令应
打印全部定理签名、返回退出码 0，并显示第 1 节中的零公理依赖结果。
