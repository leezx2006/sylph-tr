# Paper A 方法与架构改进：小样本验证报告

## 结论先行

本轮把 Paper A 的生产保证收敛为：

\[
Supported_F(A)\land ValidEvidence(A)\land Accept(Cert)
\Rightarrow Adeq^{bounded}_{C_R}(A).
\]

改进后的代码、Lean 定理和小样本真实 Tamarin 实验一致使用该边界。
本实验只验证机制，不估计自然语义漂移比例，也不替代真实双人标注。

## 实现变化

生产入口现在只有一条：

```text
RequirementContract
  -> structural NativeFragment frontend
  -> source-bound real-Tamarin attestation
  -> canonical source-witnessed observation IR
  -> obligation evaluators
  -> evidence-bound production certificate
  -> fail-closed decision
```

稳定入口为 `sylph_tr.adequacy.public.certify_native_candidate`；旧
`adequacy.api` 只做兼容转发，`gate.py`、`source_certificate.py`、
`verified_bridge.py` 和 `native_observation.py` 不再参与新生产决策。

统一 verdict 为 `PASS`、`FAIL`、`UNKNOWN` 和 `PROVENANCE_ERROR`。只有所有
required component 为 `PASS` 才接受，全部 component verdict 仍保留，顶层
reporting precedence 不会吞掉同时出现的失败。

规范观察 IR 绑定：

- 候选源文件和 include closure；
- 规则、lemma、restriction 的源码 span、摘录与 witness hash；
- 注册等式 profile 的 id 和 hash；
- Tamarin 版本、二进制 hash、parse/wellformed transcript；
- structural observation 和 canonical observation hash；
- 明示 TCB 与不主张范围。

每个源代码相关 obligation 均输出 `source_witnesses`。缺失 witness 会转成
`PROVENANCE_ERROR`，即使 evaluator 的布尔检查本来返回通过。

## 真实 Tamarin 差分小样本

固定回顾性开发样本共 10 个：6 个 GPT-5.6 Sol 原生候选、2 个负对照和
2 个已知覆盖边界案例。未删除任何一行。

| 指标 | 结果 |
|---|---:|
| 样本数 | 10 |
| 结构观察器 supported | 7 |
| Tamarin parse/wellformed accepted | 8 |
| 结构观察器过度接受 | 1 |
| Tamarin 接受但结构观察器 UNKNOWN | 2 |
| 规范 `Supported_F` | 6 |
| 规范 false-supported | 0 |

关键结果不是“Python parser 已被证明正确”。相反，负对照
`wellformed_error.spthy` 暴露了 1 个结构层过度接受。改进后的生产层因为要求
真实 Tamarin attestation，没有接受该样本。两个复杂 Tamarin 样本仍返回
`UNKNOWN`，形成可见的覆盖损失，而不是猜测性放行。

6 个 GPT-5.6 Sol 候选在本次运行中均通过真实 Tamarin parse/wellformedness，
并进入规范 `Supported_F`；这只说明前端支持，不构成需求充分性结论，因为真实
候选盲人工 contract 尚未完成。

## 受控漂移复核

从冻结 mutation suite 中事先选择 payload binding 和 multiple acceptance
path 两族，共 8 个 2×2 cells，并用新生产入口重算证书。

| Family | Cell | 内部 Tamarin gate | 新生产证书 |
|---|---|---:|---:|
| payload binding | control | PASS | PASS |
| payload binding | model-only | FAIL | FAIL |
| payload binding | property-only | FAIL | FAIL |
| payload binding | joint | PASS | FAIL |
| multiple acceptance path | control | PASS | PASS |
| multiple acceptance path | model-only | FAIL | FAIL |
| multiple acceptance path | property-only | PASS | FAIL |
| multiple acceptance path | joint | PASS | FAIL |

因此在这两个受控族中：joint internal survival 为 2/2，新证书 joint rejection
为 2/2，control retention 为 2/2。所有 8 个新证书的源代码相关 obligation
均带合法 witness。该结果证明端到端机制按设计运行，但样本太小且 mutator 与
evaluator 仍来自同一研究团队，不能作为自然 recall 或总体效果估计。

## 候选独立信息流

新的 annotation packet 绑定协议族模板，只允许需求、协议标识/族、split、
模板和标注说明进入。submission 分别记录：

- 是否访问候选；
- 是否访问 generator context；
- 是否访问另一标注；
- 是否直接协同；
- `T+`、`T-`、`B`、`X` 的 covered/not-applicable disposition 和理由。

合成方法测试确认：正常 packet、oracle evidence replay 和三方身份约束通过；
注入 candidate 字段的 packet 被拒绝；重复 annotator identity 被拒绝。该测试
不冒充人工标注，human agreement 和 gold adequacy 均保持空值。

Lean 中新增无公理反例
`candidate_blind_not_error_independent`：两个候选盲 oracle 可以完全一致且共同
错误。因此 agreement 只报告可复现性，不被解释为正确性。

## 限定 E 与三类主张

机器可读 `E_native_coarse_v1` 仅包含：fragment parse status、action 名称/arity
接口、lemma 名称/quantifier 接口和 verifier verdict multiset；明确排除需求、
契约、term-level argument、完整公式和 provenance。

报告分别保存：

1. 对所有 `G=g o E` gate 的 observation-relative Lean 定理；
2. 对具名 frozen internal baselines 的实测 bypass；
3. 独立证书在 evaluator refinement 前提下的 bounded soundness。

三者不再共享含糊的“internal gate 被绕过”表述。

## 机器检查与回归

- Lean full build：PASS；
- Lean axiom audit：90/90；
- 54 axiom-free、31 `propext`、4 `propext+Quot.sound`、1 timed specialization；
- 定向 Python 回归：65 passed、1 skipped、29 subtests passed；
- 小样本真实 Tamarin：10/10 行全部保留；
- 小样本报告 SHA-256：
  `771cb123eef5cb735440fc18022a9c95b9458058cccc3e6fd3370499852b2c1f`。

## 仍然不能声称

- Python parser 保持任意 `.spthy` 的完整 Tamarin 语义；
- contract 完整解释任意自然语言需求；
- candidate blindness 建立 error independence；
- 两个受控 mutation family 代表自然错误分布；
- Tamarin 或本证书推出实现安全或计算安全；
- 当前小样本给出自然 drift prevalence。

下一项真正的论文证据仍是两名真实标注者完成候选盲 development contract，
然后对冻结自然候选测量 `Tamarin verified but contract inadequate`。
