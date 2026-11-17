# RFC 9449 DPoP：收到的 proof 公钥归入交互输入 v2

本版从[分析者修订 v1](../rfc_v21_dpop_analyst_candidate_v1/README.md)派生，绑定其四份文件的内容哈希，原始模型响应和 v1 候选均不覆盖。脚本 `tools/evaluation/prepare_rfc_v22_dpop_network_key_candidate.py` 把 `fact_key_client_public` 从 `initial_trust.facts` 移到 `interaction.facts`，将其获得方式规范为 `network`，并把初始信任栏目摘要收窄为客户端私钥、留下服务器信任来源问题。v1 撤回的信任依据继续保持 `not_stated`，其余事实、对象、关系、陈述与原文不变。

[RFC 9449 §4.3](https://www.rfc-editor.org/rfc/rfc9449.html#section-4.3) 要求用 proof `jwk` 中的公钥验签；[§7.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-7.1) 另外要求把该公钥与**已验证访问令牌**的绑定键匹配，并在全部检查成功后才允许资源访问。收到的 JWK 可作验签输入，但不能因自签有效就成为初始身份信任根。当前结构 1.1 已允许网络获得的密钥放在交互模块，本版使用了该能力。

宿主仍给出 `consistent=true`、`status=needs_review`，有 24 条未映射陈述和 6 条其他未知诊断。该结果只排除已知结构冲突；不能证明来源解释、令牌信任或安全性质。本版 `model_calls=0`、`second_layer_calls=0`、`prover_calls=0`、`correct_layer1_label_issued=false`、`runtime_admission_granted=false`。下一步须独立审核 §4.3 完整检查、§7.1 可信令牌边界与 §11.1 的条件防重放陈述，并判断当前任务是否足够可建模。
