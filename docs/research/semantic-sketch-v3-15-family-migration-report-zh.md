# Sylph-TR 语义决策草图库 v3.1：15 族迁移报告

## 结论

现有 15 个带 Ed25519 证书的 v2 `certified_pair` 已全部迁移为 v3.1 语义决策草图。迁移后的目录严格区分模板证据和新实例证明：v2 证书及 alpha-equivalent 模板 refinement 可以支持检索和确定性 elaboration，但不会让新生成实例自动继承 Tamarin 证明结论。

## 当前规模

| 项目 | 数量 |
|---|---:|
| 签名认证协议族 | 15 |
| v3.1 协议草图 | 15 |
| 显式语义决策 | 46 |
| 每族最少语义决策 | 3 |
| 有机器攻击/修复证据的诊断 | 23 |
| 确定性局部 repair patch | 23 |
| leave-one-family-out 盲测任务 | 15 |
| 协议族五折划分 | 5 |

15 个协议族是：Needham-Schroeder-Lowe、ISO 9798-2-4、ISO 9798-3-4、ISO 9798-4-4、signed one-pass authentication、IKEv2、WireGuard/Noise IK、TLS 1.3 certificate handshake、WPA2 four-way handshake、WPA3-SAE、Bluetooth Secure Connections passkey、5G-AKA、OpenID4VCI holder binding、OAuth DPoP 和 MLS group rekey。

## 可组合

旧版只有一个 `semantic_choice`。v3.1 使用完整 `semantic_choices` 映射，每个协议同时声明至少三个不同安全维度，例如身份绑定、transcript 绑定、freshness、key confirmation、状态生命周期或密钥泄漏策略。

LLM 面向的 schema 只允许输出协议 ID、实例 ID 和 `semantic_choices`。消息结构、认证绑定、transcript、生命周期、妥协策略、Property AST、规则和 Tamarin 源码均由主机持有并补全，因此模型不再需要逐字重复固定骨架，也无权伪造这些证据。

正常生成必须让每个决策满足安全约束。隔离 benchmark 只允许恰好一个、且已有 reviewed mutant 证据绑定的错误决策。多故障配置、未知值、漏填决策、未经证明的 mutation 和原始 Tamarin 代码都在 elaboration 前失败关闭。

“可组合”在这里表示多个类型化语义决策组成一个受约束决策向量；它不声称所有笛卡尔积组合都对应经过证明的协议。当前只有全安全配置和显式列出的 23 个单故障配置具有 reviewed Tamarin 变体映射。

## 可诊断

每个证据支撑的错误配置绑定：

- `constraint_id`；
- 语义决策 ID；
- fault class；
- conservative related typed path；
- 目标 Tamarin 引理；
- reviewed mutant 与 repair 目录；
- 确定性 repair patch 哈希；
- expected property vector。

repair patch 从 mutant 通过 exact offset-bound splice 重放，并再次与 reviewed repair 做规则语义比较。该证据只能证明补丁构造可重放和相关范围可审计，不声称切片给出唯一根因。

其中 8 个族已有至少两个独立机器攻击对；另外 7 个族目前只有一个攻击对。后者的其余语义决策仍由 online checker 失败关闭，但不能计入机器攻击定位成功率。

## 可盲测

`blind-splits.json` 提供 15 个 leave-one-family-out 任务和五个协议族折。盲测请求满足：

1. 目标协议族不出现在 RAG 检索单元中；
2. 目标决策空间不显示 `secure_value`、`fault_value` 或 `constraint_id`；
3. mutant、repair、攻击轨迹、patch 和 diagnostic profile 不进入模型上下文；
4. host-only oracle 只在模型输出冻结后评分；
5. Requirement AST、Threat Model 和 Property AST 哈希绑定到请求和实例证据。

## 信任与 refinement 边界

目录加载时重新验证全部 v2 Ed25519 证书，并核对 Requirement AST、Threat Model、Property AST、正确模型和 IR 的哈希。每次 semantic elaboration 进一步证明输出模型与所选 reviewed correct/mutant/repair 模型在仅忽略 theory identifier 后完全相同。

该 refinement 仅支持如下结论：

> v3 semantic decision 选择了一个精确的 reviewed symbolic variant，并且没有在 elaboration 中改变其 Tamarin 源语义。

它不支持标准完整合规、自然语言到模型的完整 refinement、计算安全或实现安全结论。

## Fresh Tamarin 状态

模板迁移审计不向新实例授予证明权威。一次 fresh Tamarin 探针中，5G-AKA 正确模型的 Rule Seal、parser 和 well-formedness 均通过；executability 在 180 秒内 verified，但三个长安全引理超时。对应 mutant 的目标认证/freshness 引理成功产生 falsified 结果。超时保留为 `timeout`，没有解释成成功。

正式模型能力实验必须为每个生成实例使用 canonical security endpoint，并单独满足：

```text
semantic_fidelity_passed
∧ executability_proved
∧ security_goal_proved
```

## 可复现命令

```powershell
python tools/generation/materialize_semantic_v3_repair_patches.py
python tools/generation/build_semantic_sketch_v3_catalog.py
python tools/generation/build_semantic_v3_blind_splits.py
python tools/generation/audit_semantic_sketches_v3.py
python tools/generation/sign_semantic_v3_migration.py
python -m pytest tests/test_semantic_protocol_sketch_v3.py tests/test_repair_patch.py tests/test_certified_protocol_sketch_v2.py -q
```

权威模板迁移结果位于 `knowledge_base/semantic_sketches-v3/AUDIT.json`。LLM 能力实验尚未执行，不能从模板审计推导生成成功率。
