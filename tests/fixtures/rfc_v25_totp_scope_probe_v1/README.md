# RFC 6238 TOTP v5：任务范围探针 v1

[`build_rfc_v25_totp_scope_probe.py`](../../../tools/evaluation/build_rfc_v25_totp_scope_probe.py)将冻结的旧版 12 项 TOTP 验收义务对应到当前 v5 第一层陈述，并绑定 [v2 部分来源审核](../rfc_v25_totp_partial_source_review_v2/README.md)。每个对应关系保存旧义务和新陈述的摘要；它是**分析者提出的对照**，不是跨版本语义等价证明。旧清单没有单列的“同一时间步 OTP 相同”陈述也被加入本次任务范围候选。

`report.json` 的机械充分性结果为 `incomplete`，有 7 个阻断目标：R2 来源陈述及未选择的逻辑组、有效密钥的归属／知晓者／用途字段、同一步长 OTP 陈述、延迟策略 SHOULD 陈述。另列 5 个待落实的建模问题：R2 分支或保留两者的抽象、每 prover 的有效密钥、验证方时间计算与宽整数、成功验收后的 OTP 状态、传输延迟参数。

这些阻断目标是**待独立审核的任务范围提案**；它们不能证明其他目标不重要。来源审核仍有 156 项未通过；本报告未签发 `task_scope_review`、正确第一层标签或生成准入，也没有调用模型、第二层或证明器。RFC 的 SHOULD／RECOMMEND 和选定部署参数须在后续建模方案中分开记录。
