# 开发样本语义复核笔记

记录类型：助手对已保存计划和代码的开发审读；不是人工审核凭证，不修改 `pending_human_review`，不认定协议安全或完整可执行。范围为下列 5 个代表性样本。其他结构组仍需逐组复核，逐例自动检查不能替代该工作。

| 样本 | 实际观察和依据 | 剩余问题 |
| --- | --- | --- |
| signed-challenge-0000 | 基线的 Alice 私钥注册和公钥发布分属 `!Ltk`、`!Pk`；BobAccept 的前提包含线性 PendingChallenge，比较原收到的 transcript 与本地重建 transcript，并验证 Alice 注册公钥。完整可执行性引理依次要求 BobChallenge、AliceResponse、BobAccept。 | Tamarin 解析、运行轨迹与一致性证明未执行；重复注册与跨会话行为不能由一次静态检查推出。 |
| signed-challenge-0002 | 两个挑战在分开的 BobChallenge0 / BobChallenge1 中产生；第二步消耗旧状态并保留第一个挑战。BobAccept 只消耗最终状态。签名在消息元组中位于第一项，与计划的字段顺序一致；反序和嵌套 transcript 在签名方与验证方保持相同形状。接受后另有 BobFinish 消耗 AcceptedState；完整可执行性引理包含全部 5 步及顺序。 | 需实际求解完整轨迹，检查跨步新鲜量绑定与潜在不可达；不能仅凭这些事件出现就算可执行。 |
| signed-challenge-0006 | 签名内容是反序的嵌套 transcript：内层 challenge/context，外层含两身份。Bob 使用同顺序重建并通过 Eq 条件绑定收到内容。 | 代码中的目标标识仍叫 InjectiveAgreement，但该输入计划要求 noninjective_agreement，实际公式只有更早的 Running，无唯一 Commit 子句。必须根据计划 kind 和公式评判，不能只看名字。 |
| signed-challenge-0012 | 两挑战同一步产生；通过签名和比较后创建 AcceptedState，BobFinish 将其线性消耗。HostDerivedExecutability 要求到达 BobFinish，而不止提交事件。 | 接受后清理属于该变体预先声明的行为，不能用它去修补别的输入计划。所有跨会话和安全性质仍待实际工具。 |
| signed-challenge-0023 | 签名 transcript 只含 Alice 身份与挑战，未擅自补 Bob 身份；事件及目标仍保持输入声明的完整一致性字段。 | 这是高风险语义差异，不能因常见协议建议就改目标或签名内容，也不能无工具证据称其存在身份混淆攻击。当前角色身份是固定公开常量，不能把其他参数化模型的反例套入。 |

文件位置均为 `dataset/cases/<id>/request.json`、`target.spthy`、`source-target.json` 和 `lean.json`；样本计划、答案摘要保存在 `label_checks.jsonl`，整个数据目录由 `artifact_manifest.json` 绑定。

本轮仅有签名、线性状态、两角色和单个一致性目标。字段顺序、嵌套、挑战数量、状态阶段和一致性强度的组合不是新的独立协议来源。所有变体保持同一分区。代码中的 Eq 限制是声明的比较／验签操作的标准编码，不是为通过安全证明追加的会话、调度或攻击者限制。

后续审核至少逐组核对：密钥归属及注册次数；所有消息字段顺序和接收绑定；签名实际覆盖的值；状态拥有者、创建与消耗；成功接受门槛；事件参数及目标量词；主动攻击者与无泄漏假设；所有接受与终止步骤的完整可执行性。若发现输入计划本身不安全，应忠实保留并取得实际反例；不得修改模型制造通过。
