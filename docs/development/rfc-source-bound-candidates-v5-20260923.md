# RFC 来源约束候选 v5（2026-09-23）

本版把 [来源核对与建模方案](../../../output/rfc-source-modeling-20260922/来源核对与建模方案.md) 中已经查到的若干要求落入第一层结构化候选。构建器是 `tools/evaluation/prepare_rfc_source_candidates_v5.py`，产物为 `artifacts/layer1-handoff-20260923/real-source-review-v5/` 下的两套 request、proposal、draft、audit。运行构建器不会调用模型或证明器，已有文件如与重建结果不同会拒绝覆盖。v2 和模型原始失败记录不改动；v3、v4 是本次构建过程的中间候选，不作为审核对象。v3 错把 HTTP 头检查绑定到 JWT；v4 又把部分原文未规定的字段误分类为表示能力不足。v5 修正这两点。

## 纳入来源的内容

| 案例 | 本版结构化事实 | 对应来源 | 尚未可执行的关键点 |
|---|---|---|---|
| TOTP | `time_step_computation` 保存 `T=floor((UnixTime-T0)/X)`，`same_time_step` 保存两方同一 `X`，`per_prover_key_unique` 保存每个 prover 唯一秘密 | RFC 6238 §3、§4.2 | 数值时钟、跨 prover 唯一初始化、验证窗口与原子成功账本 |
| DPoP | §4.3 的 12 个编号要求拆为 13 个 `local_check`；第 10、12a、12b 项的启用条件在事实谓词中保留。前两项引用 `HTTPRequest`，不再错误引用 `JWT` | RFC 9449 §4.3 | 条件启用、全部适用检查的合取、同一请求证据绑定、JWS/JWT 编码、可信令牌绑定 |
| DPoP 资源访问 | 保存“全部检查通过方可授予资源访问”的 §7.1 来源陈述 | RFC 9449 §7.1 | 完整令牌有效性/授权证据及接收公钥验签的单独操作合同 |

每一条新事实都携带候选输入中的准确字符位置，审核记录也保存其在完整 RFC 本地副本中的父文档位置。`mapped` 只表示来源陈述映射到了第一层文字事实，**不表示编译器已执行检查**。条件、合取或作用域不能表达的陈述仍标为 `unsupported`；v5 的 `source_checks[*].machine_enforced` 全是 `false`。新事实中的作用域与双主体时间计算归为表示能力不足；§4.3 未给定的逐检查失败处理归为来源未规定。任务充分性清单也列出新增的来源和能力缺口。现有可选 jti 跟踪、nonce 可复用以及条件性“无额外重放风险”仍按 v2 保留，没有改成强制去重。

## 可审核性与准入

候选均处于 `needs_outline_confirmation`，`accepted=false`、`semantic_fidelity_passed=false`；审核文件明确 `human_confirmation=false`、`normal_generation_eligible=false`、`reviewed_correct_label_issued=false`。TOTP 与 DPoP 都没有完整的可执行模型。它们可用于核对来源覆盖和研究表达缺口，不能计入正确第一层输入组、RAG 生成收益或协议安全证明。

下一步应逐字段独立核查事实的主体、对象、规范强度和适用范围；然后按来源核对文档中的两份固定配置补齐时间、凭据注册、接收公钥验签与重放账本合同。每项能力必须同时验证诚实请求可达与应拒绝的反例。既有协议继续遵守 `model_existing` 的冻结模型准入，不能将这两份草稿直接送入自动生成。

第二层运行时现会在模型调用前拦截交接中标为 `unsupported` 的整条陈述，并返回来源定位。此前仅拦截字段级 `unsupported`，会漏掉如 TOTP 时间公式或 DPoP 检查合取这类整体陈述。此检查不替代独立审核，也不自动判断陈述与某个更窄任务的相关性。

本次回归：`python -m pytest tests/unit/test_rfc_source_candidates_v5.py tests/unit/test_rfc_review_revision.py -q`，7 项通过。没有模型或证明器调用。
