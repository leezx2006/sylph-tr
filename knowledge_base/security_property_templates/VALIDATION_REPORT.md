# 安全性质模板验证报告

验证日期以 `validation_results.jsonl` 中各条记录为准。本报告覆盖 10 个模板，
其中 10 个通过严格正反例配对验证。

## 通过标准

一个模板只有同时满足以下条件，才标记为 `verified_pair` 并进入默认检索：

1. 正例语法与 wellformedness 检查通过，目标 lemma 结果为 `verified`；
2. 反例语法与 wellformedness 检查通过，目标 lemma 结果为 `falsified`；
3. 正反例使用同一性质公式，只改变协议行为；
4. 每次重建都保留验证证据，未验证模板默认为 `pending`。

验证工具：`tamarin-prover 1.12.0, (C) David Basin, Cas Cremers, Jannik Dreier, Simon Meier, Ralf Sasse, Benedikt Schmidt, 2010-2023`。

| 模板 | 名称 | 族 | 正例期望 | 反例期望 | 状态 |
|---|---|---:|---|---|---|
| `D_REACHABILITY_EVENT` | 事件可达性 | D | verified | falsified | verified_pair |
| `A_SECRECY_EVENT` | 事件触发机密性 | A | verified | falsified | verified_pair |
| `A_WEAK_AGREEMENT` | 弱一致认证 | A | verified | falsified | verified_pair |
| `A_NONINJECTIVE_AGREEMENT` | 非注入一致 | A | verified | falsified | verified_pair |
| `A_INJECTIVE_AGREEMENT` | 注入一致 | A | verified | falsified | verified_pair |
| `A_KEY_AGREEMENT` | 会话密钥一致 | A | verified | falsified | verified_pair |
| `B_REPLAY_RESISTANCE` | 重放抵抗与唯一接受 | B | verified | falsified | verified_pair |
| `B_SESSION_KEY_CONSISTENCY` | 会话标识到密钥的一致绑定 | B | verified | falsified | verified_pair |
| `C_FORWARD_SECRECY` | 前向保密 | C | verified | falsified | verified_pair |
| `C_KCI_RESILIENT_AUTHENTICATION` | 抗密钥泄露冒充认证 | C | verified | falsified | verified_pair |

## 可行性结论

当前 20/20 fixture 均满足预期，说明这些公式骨架能够区分最小安全／不安全行为，
且可被真实 Tamarin 解析和求解。这验证的是“模板公式及其参数契约可用”，不代表模板实例化到
任意目标协议后必然正确。生成流程仍必须增加 antecedent 可达性 witness，并对最终 theory
重新运行 Tamarin。
