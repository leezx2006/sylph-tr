# Sylph-TR 语义决策型协议草图库 v3：三试点实施报告

日期：2026-08-30

## 结论

v3 已完成 TLS 1.3 风格证书握手、Needham–Schroeder–Lowe 和 MLS remove-and-rekey 三个试点的有限语义决策闭环。三个试点均具备：安全正例、正常生成时在线拒绝的负例、仅在隔离 benchmark 模式下允许进入 Tamarin 的单故障 mutant、真实反例、保守相关范围、typed 局部修复、从 mutant 重放的修复构造证据，以及全部未修改性质的回归证明。

本轮没有把 v3 描述为“任意协议语义生成器”。它是三个有限、显式、类型化语义空间上的确定性 elaborator。该边界是有意保留的，避免把模板选择伪装成一般 refinement。

## 实现结构

唯一数据目录为 `knowledge_base/semantic_sketches-v3/catalog.json`。它声明三类内容：

1. 协议骨架层：消息、字段生产者、状态生命周期和安全合同；
2. 语义决策层：认证绑定、transcript、key confirmation、妥协策略和一个试点决策孔；
3. 已验证操作符层：只能提出安全值，不能绕过宿主验证器。

统一的 LLM 到验证器链为：

```text
public RAG view
→ closed structured-output schema
→ Semantic Decision AST
→ host online validation
→ deterministic reviewed-variant elaborator
→ provenance-bearing imported typed IR
→ local derivability
→ full-context Rule Seal
→ Tamarin wellformedness
→ per-lemma proof / counterexample
→ conservative attack relevance range
→ typed local repair replay
→ full property regression and semantic preservation
```

LLM 无权输出 Tamarin、规则、引理、源码路径或补丁文本。`proof_authority` 在新实例完成真实 Rule Seal 和 Tamarin 之前固定为 `none_until_real_rule_seal_and_tamarin_reverification`。

## 三个语义决策孔

| Pilot | 安全决策 | 单故障决策 | 修复操作符 | 安全性质 |
|---|---|---|---|---|
| TLS13 certificate handshake | certificate key 来自 trusted registry | certificate key 来自 network input | `bind_trusted_certificate_key` | executability、server authentication、handshake key secrecy |
| NSL | 第二报文包含 responder identity | 删除 responder identity | `bind_identity` | executability、nonce secrecy、injective agreement |
| MLS rekey | 新 epoch secret 排除 removed member | 仍向 removed member 发送更新 | `exclude_removed_member_update` | executability、authenticated commit、removed-member exclusion |

攻击分析只声称“反例规则序列与 typed mutation path 的保守相关范围”，不声称找到了唯一根因。因果证据来自反事实修复：同一目标在 mutant 上 falsified、在局部 repair 后 verified，并且所有未修改性质也恢复为 verified。

## 真实 Tamarin 结果

工具链为 Tamarin Prover 1.12.0 与 Maude 3.2.1。验证矩阵包含 3 个协议 × correct/mutant/repair，共 9 个 exact model：

| 指标 | 结果 |
|---|---:|
| exact model cases | 9/9 命中预期 |
| Rule Seal | 48/48 条规则通过 |
| lemma runs | 27 |
| verified | 22 |
| 预期 falsified | 5 |
| unexpected / timeout / unknown | 0 |
| 三试点闭环 | 3/3 |

逐试点结果：

- MLS：correct 三引理 verified；mutant 的 `removed_member_exclusion` falsified；repair 三引理 verified。
- NSL：correct 三引理 verified；mutant 的 `nonce_secrecy` 与 `injective_agree` falsified；repair 三引理 verified。
- TLS：correct 三引理 verified；mutant 的 `server_authentication` 与 `handshake_key_secrecy` falsified；repair 三引理 verified。

每个 falsified 结果均包含 Tamarin 提取的 counterexample formula、rule sequence、steps 和 proof excerpt。报告不把文本提取结果夸大为完整的 Tamarin 内部时间戳执行图。

## 修复与 refinement 处理

TLS 和 MLS 使用已有 hash-bound `replace_exact` 补丁，从 mutant 重放得到 repair。NSL 新增局部精确修复，只插入第二报文的 responder identity；修复输入不是 correct model。

旧 imported IR 的规则文本是 Tamarin 规范化输出，不能直接应用源码补丁。v3 因而执行两步绑定：

1. 在 mutant 源码上重放补丁得到 repair model；
2. 逐规则去除非语义注释并比较规则语义，确认其与 hash-bound reviewed repair IR 一致。

这避免了“Seal 检查修复模型，却把 mutant 规则哈希写进证据”的错误。当前仍未声称一般的 Python elaborator → Tamarin 轨迹 refinement 定理；这里只证明三个 admitted profiles 的精确构造与证据绑定。

## RAG 与 benchmark 隔离

public generation RAG 不包含 mutant model、repair model、attack report、patch 或 typed mutation path。调用方必须传入 `excluded_family_ids`；同族 benchmark 请求会 fail closed。检索到的安全操作符只有 proposal 权限，不能更改验证结果。

## 5.6-sol 端到端烟雾测试

第一次调用在 HTTPS 回退后暴露 structured-output 兼容错误：schema 使用了不受支持的 `uniqueItems`。该关键字已移除，唯一性改由宿主验证器检查。

修正后，真实 `gpt-5.6-sol` 返回了 TLS 试点的完整 Semantic Decision AST：消息字段、认证绑定、transcript、mutual Finished、线性状态、妥协策略、安全合同以及 trusted-registry 选择均正确。随后修复了 RAG 操作符与验证器之间的契约矛盾，离线重放同一原始模型输出，没有再次调用模型。该 exact instance 的新 Rule Seal、良构检查以及三个 Tamarin 引理全部通过。

这是一个 n=1 的链路烟雾测试，只能证明接口与 canonical chain 能工作，不能用来估计模型成功率。

## 回归结果

- v3 专项测试：12 passed，9 subtests passed；
- 相关 v2/v3、library、repair 测试集合：48 passed，9 subtests passed；
- v2 证书审计：15 个有效证书、15 个 LLM catalog entries、0 violations；
- v2 签名模型、证书和 catalog 未被 v3 修改。

## 正式消融状态

五组消融配置已经冻结在 `configs/semantic-sketch-v3-ablation.json`，但本轮没有生成虚假的五组成功率。正式实验仍需冻结 blind tasks、重复采样、预算和随机顺序，并保证同族 RAG、mutant、repair 和攻击报告不可见。单个 5.6-sol 烟雾样本不满足统计实验要求。

## 可以声称与不能声称

可以声称：

- 三个有限语义决策试点已形成真实 Online + deterministic elaboration + Rule Seal + Tamarin + counterexample + typed repair 闭环；
- 三个 correct/mutant/repair 组均命中预期证明结果；
- 修复同时消除原攻击并保持全部未修改安全性质；
- public RAG 与 benchmark oracle 材料在接口上隔离；
- 一个真实 5.6-sol 输出已通过完整 exact-instance 验证链。

不能声称：

- 已实现任意自然语言协议到 Tamarin 的一般语义 refinement；
- 已证明完整 TLS、MLS 标准或实现安全；
- 三个 pilot 或一个 LLM smoke 已证明模型能力显著提升；
- 保守攻击切片是唯一根因；
- 符号模型证明等价于计算安全或实现安全证明。

## 复现命令

```powershell
py -3.12 -m pytest tests\test_semantic_protocol_sketch_v3.py -q
py -3.12 tools\generation\verify_semantic_sketch_v3_pilots.py --timeout 180
py -3.12 tools\generation\build_semantic_sketch_v3_assurance.py
py -3.12 tools\generation\audit_verified_sketches_v2.py --output artifacts\semantic-sketch-v3-pilots\v2-regression-audit.json
```

LLM structured-output 工具为 `tools/generation/generate_semantic_decision_with_llm.py`；使用 `--decision-file` 可以重放已保存的原始输出而不产生第二次模型调用，使用 `--verify` 对该 exact instance 执行新的 Rule Seal 和 Tamarin 证明。
