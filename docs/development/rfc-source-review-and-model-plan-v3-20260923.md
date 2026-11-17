# TOTP / DPoP 建模方案 v3：来源完整性与查询预算

[v4 来源核对结论与可执行模型交接](rfc-source-review-and-executable-model-v4-20260923.md)已明确本轮两个固定任务、v7 输入缺失的来源上下文、T1/T2 与 D0–D4 的规则和单点破坏验收。本页作为 v7 增补记录保留。

[v2 建模方案](rfc-source-review-and-model-plan-v2-20260923.md)中的 T1/T2、D0–D4 配置和验收性质继续有效。本版只补两项对完整工程验收有影响的变化，仍是分析者方案，不签发独立保真或安全结论。

1. **DPoP §7.1 的输入范围。** [RFC 9449 §7.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-7.1)的 `Authorization: DPoP` 提交方式现进入[v7 六模块候选](rfc-source-bound-candidates-v7-20260923.md)。[矩阵 v3](../../artifacts/layer1-handoff-20260923/rfc-model-gate-matrix-v3.json)把它作为客户端提交义务，独立于 §4.3 的 13 项 proof 接收检查与 §4.2 的 `jti` 生成义务。`SubmitResourceRequest(req,token,proof,scheme)` 应产生绑定同一请求的 `DPoPAuthorizationScheme(req,token)` 证据；`Grant` 仍需全部适用接收检查、可信令牌、密钥绑定及授权条件。HTTP 凭据解析和格式检验尚未实现，候选保持 `unsupported`。
   [§7.2 的混合 Bearer/DPoP 兼容情况](https://www.rfc-editor.org/rfc/rfc9449.html#section-7.2)不在 D1 的固定范围内；矩阵里的拒绝条件表示服务器**不能授予**不满足本路径方案的请求，不是声称客户端绝不会发出该请求。
2. **六模块检索预算。** v7 增加事实后，查询投影 1.4 的 B/C 在 24,000 字符预算中再次遗漏 `dpop_check_12b`。查询投影 1.5 将每份查询内重复的对象细节集中列一次，事实以稳定对象 ID 引用；先放六模块来源事实，再放摘要、关联事实和 C 的派生问题。[离线预览 v6](../../artifacts/layer1-handoff-20260923/rfc-rag-abc-preview-v6.json)显示两份案例的 A/B/C 均为零遗漏。生成输入仍是完整六模块，查询省略不改变来源交接。历史 1.3/1.4 查询和旧预览仍可重建。

后续顺序保持：来源逐字段解释审核；实现 TOTP 数值时间/账本和 DPoP HTTP/JWS/令牌/同请求证据合同；以诚实轨迹和单门槛失效反例验证；再在合法任务范围内运行实际模型 A/B/C 质量与成本比较。当前 v7 的状态为待审且任务不充分，预览没有模型调用，不能进入“正确第一层输入”生成组。
