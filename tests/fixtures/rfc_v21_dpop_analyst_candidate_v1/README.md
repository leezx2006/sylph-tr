# RFC 9449 DPoP：冻结真实响应的分析者修订候选 v1

本目录由 `tools/evaluation/prepare_rfc_v21_dpop_analyst_candidate.py` 从[第二次真实提取的原始响应](../../../artifacts/layer1-handoff-20260924/rfc-v21-observed-dpop-prompt1/report.json)确定性生成。原始响应以 `extraction.schema` 失败并保留在原目录，模型调用数为 1；本候选**没有再次调用模型或证明器，也没有用户确认**。原始失败不能计为自动修复成功。

修订前，`state_facts[0].contents` 使用未声明的文字 `jti values`；另有消息字段把数据对象当成消息、一个安全目标把状态对象当成数据、`statement_13` 把数据对象 ID 当成事实 ID。23 条 `mapped` 陈述的 `fact_ids` 本来就是空数组。修订增加了 `message_dpop_request` 和 `data_jti` 两个带原文位置的对象，修正三处引用，并将包含 `statement_13` 在内的 **24 条无事实映射的陈述**明确标为 `unmapped`。proof `jwk` 随消息提供不能本身作为独立信任依据，故将对应 `trust_basis` 改为 `not_stated`；其在 `initial_trust` 栏内的表示仍需审核。

修订后宿主给出 `consistent=true`、`status=needs_review`：这只表示上述结构冲突已消除。仍有 24 条未映射陈述和 6 条其他未知诊断。尤其 [RFC 9449 §11.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-11.1) 的 `jti` 跟踪是服务器**可采用**的条件性防重放做法，不能因为候选里有状态事实就当作所有部署强制启用；同一 `nonce` 可重复使用，不等于同一 proof 可重复接受。§4.3 的 proof `jwk` 验签也不等于 §7.1 的访问令牌键绑定与授权检查已经完成。上述模态、来源字段和任务范围必须逐项独立审核。

本候选提案 SHA-256 为 `dc1dbeeb2aaa41cd22867f7c4043d16fd1be423a46af4ff3311586b0f155ae7c`；草稿哈希为 `2489fc523cfdcbdbbb4b6233ee81ff18118b9a1973c2121c0210b28609afdb9d`。`report.json` 同时绑定原始运行、模型响应和请求。`correct_layer1_label_issued=false`，`runtime_admission_granted=false`；不能拿它做正常第二层生成或 LoRA 正样本。

下一步先裁定 24 条未映射陈述中哪些属于当前任务必需，尤其 §4.3 完整检查、§7.1 令牌绑定和 §11.1 条件陈述；再检查共享对象和每个字段是否忠实，补齐任务范围审核。只有审核与任务充分性均通过，才构造正式交接并进入第二层质量对照。

后续另存的[v2 网络公钥归类候选](../rfc_v22_dpop_network_key_candidate_v1/README.md)把 proof 公钥移到交互输入；本 v1 文件保留原样作为修订谱系。
