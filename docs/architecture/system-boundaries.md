# Sylph-TR 工程边界与整体脉络

本文档是当前仓库的结构事实来源。它描述代码所有权、允许的依赖方向、Paper A/B/C 的连接方式，以及冻结实验产物的处理原则。机器可读版本见 [`boundaries.json`](boundaries.json)。

## 一句话结构

Sylph-TR 的在线主链由 Paper B 生成候选、真实 Tamarin 验证、Paper A 独立认证组成。Paper C 是后续的模型到实现 refinement，不属于 Paper B。

```text
External requirement R ----> Paper B generation/repair ----> candidate.spthy
        |                                                        |
        +--> candidate-blind contract C_R                        v
        |                                              Tamarin verification
        |                                                        |
        +---------------------------> Paper A certification <----+
                                              |
                                              v
                                      final accept/reject
                                              |
                                              v
                                  Paper C refinement (separate)
```

## 安全关键接受路径

正式原生候选只能通过 `sylph_tr.adequacy.public.certify_native_candidate` 进入 Paper A 接受路径。`sylph_tr.adequacy.api` 仅是兼容转发。稳定入口分别绑定外部需求、契约、候选源码、规范观察 IR，并要求 source-bound Tamarin attestation。

```text
requirement_text + contract + source + attestation
                         |
                         v
              requirement/hash preflight
                         |
                         v
          structural NativeFragment observation
                         |
                         v
          canonical IR + source witnesses + TCB
                         |
                         v
                bounded obligations
                         |
                         v
        PASS / FAIL / UNKNOWN / PROVENANCE_ERROR
```

只有 `PASS` 可以接受。缺失 attestation、不支持语法、不完整证据和候选独立性未验证均不能被转换为通过。开发实验可以显式设置 `require_candidate_blind=False`，但该结果不得作为候选盲确认性结论。

## 包边界

| 区域 | 负责 | 不负责 | 稳定入口 |
|---|---|---|---|
| `generation/` | IR、候选生成、受限修复 | 需求 oracle、adequacy verdict | 原有生成接口 |
| `verification/` | Tamarin 调用、版本、transcript | 需求充分性 | verifier API |
| `adequacy/public/` | 稳定 API、证书 schema、fail-closed 认证 | 生成、自然语言完备性 | `certify_native_candidate` |
| `adequacy/core/` | 唯一规范 IR、状态代数、生产流水线、TCB | 研究 mutation、旧 DSL | 无外部入口 |
| `adequacy/api.py` | 旧 API 的兼容转发 | 新的认证逻辑 | 不建议新代码使用 |
| `adequacy/legacy.py` | 旧 DSL 和早期 source certificate | 正式 NativeFragment 接受 | 兼容入口 |
| `adequacy/research.py` | mutation、2x2、实验统计 | 在线生产决策 | 研究入口 |
| `refinement/` | Paper C 模型到实现 refinement | Paper A oracle 建立、Paper B 在线生成 | refinement API |
| `formal/` | Lean 定义和机器检查 | Python/Tamarin 全语义替代 | proof manifest |
| `artifacts/research/` | 冻结证据和运行结果 | 可执行源代码 | hash manifest |

`sylph_tr.adequacy` 包根暂时保留历史导入，以免破坏已有实验和测试。新生产模块不得从包根导入，也不得依赖 `adequacy.research`。这一规则由 `tests/test_architecture_boundaries.py` 自动检查。

## Paper A 内部模块路由

```text
contracts.py + annotation.py
             |
             v
native_syntax.py --> native_ir.py --> binding_graph.py/state_graph.py
             |                           |
             +--> native_frontend.py ----+
                          |
tamarin_attestation.py ---+
                          v
          core/canonical_ir.py + Tamarin attestation
                          |
                          v
                 native_obligations.py
                          |
                          v
                  core/pipeline.py
                          |
                          v
                    public/api.py
```

旧路径 `certificate.py -> source_certificate.py -> verified_bridge.py -> firewall.py` 以及 `gate.py` 仍用于历史实验和对照基线，但不参与新的唯一生产决策。`native_observation.py` 是冻结六案例的旧观察器；`native_frontend.py` 只提供结构观察，只有 `core/canonical_ir.py` 将其与真实 Tamarin attestation 和源码 witness 合取后才形成 `Supported_F`。

统一状态由 `core/status.py` 定义。`PASS` 是唯一接受值；`FAIL`、`UNKNOWN` 和 `PROVENANCE_ERROR` 是不可互换但全部拒绝的结果。报告优先级只用于选择一个顶层显示值，所有 component verdict 必须原样保留。

## Paper A 与 Paper B 的连接契约

Paper B 负责在线生成与修复；每轮 audit 将最终原生模型和真实验证报告交给
Paper A。最终接受必须同时满足 Paper B 约束门、Tamarin 成功和 Paper A
`decision=pass`。`detect_only` 直接拒绝；只有显式 `feedback` 实验条件可把有界、
不透明的诊断码送回 Paper B，私有 oracle 内容不得进入提示。

Paper C 只能消费 Paper A 输出中的稳定字段：

- `candidate_source_sha256`；
- `contract_sha256`；
- `certification_sha256`；
- `decision` 与 component status；
- Tamarin executable/version/transcript binding。

Paper B 不应直接导入 Paper A parser、mutation operator 或私有 oracle。Paper C
refinement 后的候选必须作为新 artifact 重新运行 Paper A，而不能继承父候选的
PASS。

## 代码、实验与证据的区别

- `src/`：可复用运行时代码；
- `tools/research/`：可重跑实验的驱动程序；
- `benchmarks/semantic-drift/`：协议与 mutation 设计输入；
- `formal/`：Lean 证明源码和 proof manifest；
- `artifacts/research/`：运行输出与冻结证据；
- `docs/research/`：论文叙述、方法和结果解释。

冻结 artifact 不因目录整理而移动或改写。后续新实验使用版本化目录，临时输出进入 `artifacts/research/scratch/`，确认性数据只有在 preregistration、oracle 和模型端点全部冻结后才能创建。

## 迁移策略

1. 已完成：建立 `api`、`legacy`、`research` 三个显式门面。
2. 已完成：生产包禁止从含混的 `sylph_tr.adequacy` 根导入。
3. 已完成：verifier 自动产生 source-bound parse/wellformed attestation 与 transcript。
4. 已完成：Paper B 工作流在 audit 阶段接入 `certify_native_candidate`，只读投影独立重算。
5. 已完成：detect-only 与 feedback 分流，最终接受要求 Paper A PASS。
6. 待完成：Paper C 只通过稳定 certificate schema 接入并增加实现级再认证实验。
7. 长期：兼容调用清零后，才考虑删除包根历史 re-export；冻结产物始终不做原地迁移。

## 当前可信边界

系统证明和测试支持的是声明片段内、契约相对、有证据绑定的接受健全性。Tamarin parser/prover、注册等式 profile 和人类需求解释仍属于透明 TCB。系统不声称覆盖任意 `.spthy`、任意自定义等式或完整自然语言需求；超出范围时返回 `UNKNOWN`。
