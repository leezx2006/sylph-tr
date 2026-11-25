# 当前接口与页面操作

本页核对范围为 2026-10-20 当前工作树的 HTTP 路由、公开响应和前端实现。源码摘要、精确命令、原始日志和截图见本轮 `artifacts/frontend-backend-alignment-*`；历史通过数量不代表当前结果。

浏览器默认请求同源 `/api/sylph`，下表路径是代理后的后端路径。本机页面无需前端登录；代理仅限回环地址，写请求使用 JSON 和同源 Origin；后端令牌只由服务端代理注入。代理取消或超时只停止等待，不会自动发送模型请求、重试或取消后台任务。

| 操作 | 方法与路径 | 当前请求约束 | 响应与页面处理 |
| --- | --- | --- | --- |
| 检查能力 | GET `/api/health` | 无请求体；503 降级响应也须读取 | `checks`、`capabilities.readiness`、`status_matrix` 各自有含义。支持、依赖就绪和已有验收证据互不替代。未知字段不授予成功。 |
| 提取需求 | POST `/api/requirement-clarifications` | `intent=extract_protocol_requirements`；原文、协议标识、显式任务模式、提供方、模型、推理选项、`confirm_model_calls=true`；控制台发送 `Prefer: respond-async` | 202 收据含 `clarification_id`，继续 GET 同路径加 ID。仅显式授权提取会调用模型。 |
| 修改／导入 | POST `/api/requirement-clarifications` | 按操作设置 `intent=patch_structured_review` 或 `import_structured_review`；父 ID、`draft_sha256` 与补丁或未信任 wire proposal；补丁保留原文／用户补充依据 | 保存产生新草案；失败保留父版本、失败审计和本地输入。导入不提供确认、审核或验收资格。 |
| 人工确认 | POST `/api/requirement-clarifications/{id}/resolve` | 当前草案摘要、`confirmed=true` 与当前审核种类所需选择／回答 | 确认绑定当前需求版本，不自动生成或证明。改字段、原文、模式或版本后须重新检查和确认。 |
| 需求自动修复 | POST `/api/requirement-clarifications` | 当前 `start_requirement_auto_repair`／`resume_requirement_auto_repair` 合同；独立授权、目标字段、幂等请求标识及轮数／调用数／总时间预算 | 异步结果仍是待人工审核草案。GET 恢复只读进度；继续执行需要显式授权，详见现有自动修复文档。 |
| 读取／取消需求任务 | GET `/api/requirement-clarifications/{id}`；POST 同路径 `/cancel` | ID 为 24 位小写十六进制；取消体必须 `{}` | 读取不调用模型。取消使用现有收据与后台执行器状态。 |
| 生成并验证 | POST `/api/generation-workflows` | 主入口显式 `workflow_kind=semantic_action`。非空原文最多 40,000 字符；按模式提交已确认的 `clarification_id`、环境、签名目标或固定模型。`retrieval_scope` 仅 `public_and_atomic`／`atomic_only`；证明超时为 10–86400 秒 | 202 收据，含 `workflow_id`、`workflow_kind` 和规范读取路径。主机任务、冻结目标、审核信任库不能由前端自报。固定模型不能启用搜索、RAG 或修复。 |
| 读取运行状态 | GET `/api/generation-workflows/{id}` | 24 位任务 ID；只读 | 显示公开投影，保留执行状态和 `unified_verdict` 两条独立结论。`queued/running/submitting/pausing/cancelling` 继续查询；`paused` 停止查询，允许手动刷新。 |
| 取消／重试 | POST `/api/generation-workflows/{id}/cancel`、`/retry` | 体必须 `{}`；仅用户显式操作 | 取消通常返回 202 `cancelling`，前端继续 GET 至终态。重试会创建任务，可能调用模型，不能由刷新／恢复触发；兼容生成入口仍要求其调用确认。 |
| 独立保真审核 | POST `/api/generation-workflows/{id}/semantic-fidelity` | semantic_action 须同时有 `review` 与 `evidence` 对象；review 精确绑定当前冻结合同与证明报告，签名由后端核验。入口以 `fidelity_review_available` 为准，包括符合条件的已发现攻击任务 | 成功后按后端状态和判定显示；JSON 或 HTTP 失败保留原状态和输入。当前主链审核核对已保存的认证证据，不重新运行证明。旧 online 兼容入口接受其原有签名对象，并会重新执行验证，两种合同不能混用。 |
| 暂停／继续后台证明 | POST `/api/generation-workflows/{id}/pause`、`/resume` | 后端要求现有冻结上下文和可认证队列；resume 不得提高预算。不能用于 v3 旧任务 | 当前 semantic_action 公开响应未给出足够的队列准入信息，页面只准确展示暂停状态，不凭推测开放按钮。继续操作须走现有明确授权的后台工具。 |
| 历史恢复 | GET `/api/history?limit=50`，再 GET 具体记录 | limit 1–100；后端还支持 cursor、type、state | 浏览器缓存仅作为定位信息；读取服务器当前判定。不同任务回复按最新选择隔离；读取期间新编辑的原文保留。不会恢复模型授权或缓存验收资格。按 ID 导入仅在 404 时尝试其他资源类型，鉴权／服务错误直接显示。 |
| 下载已验收模型 | GET `/api/generation-workflows/{id}/model` | 后端重新核验当前严格接受与实际工件 | 200 为原始字节、`X-Content-SHA256`、附件头、`Cache-Control:no-store`。前端校验传输摘要再下载；409 `needs_revalidation` 保留错误、撤销显示的旧判定并 GET 更新。传输校验不授予安全性。 |
| 验证已有候选 | POST `/api/checks`／`/api/candidate-runs`；GET `/api/runs/{id}`；POST `/cancel` | candidate 含文件名与 base64；候选评测另需 case_id；接受 `.spthy`／受限 `.zip`，5 MiB 上限；运行 ID 为 16 位；取消体 `{}` | 与生成任务一样继续读取取消状态；读取失败只报告无法更新，不编造后台失败。 |

普通错误响应包含 `error`、可选 `message`、`blockers`；前端保留 HTTP 状态与错误码。401/403、400、409、429、503 不能当作“任务不存在”。代理还有 499 客户端取消、504 截止时间与请求大小限制；这些都不是协议证明结果。

`unified_verdict` 必须符合当前严格判定版本和一致的字段结构。只有后端有效 `status=accepted`、`accepted=true`、`proof_status=verified` 且三项端点齐备才可显示严格验收通过。legacy `accepted`、修复记录的 `accepted`、执行结束、模型调用完成、内核检查通过和缓存记录均不能代替它。忠实建模发现攻击与安全协议验收分别展示。

修复页读取动作修复、整体修复、跨阶段反馈与分层统计。候选推进、模板适用、改动合规、完整构建、重验证完成和该次任务验收分别展示；缺字段显示待确认。原始记录留在审计区。

检索页消费后端 `retrieval_delivery`：已发送、已尝试、未发送、绑定不一致及未知状态分别显示。知识标记须与同一检索包的 verified 投递凭据匹配；有当前投影时不回退到 legacy 成功标记。请求携带不代表模型采用，也不提供证明权威。

运行、结果和需求页面保留主要操作；公开观察回放、hash、内部 ID、原始证据可展开查看。错误以文字和可聚焦提示呈现。结果标签支持方向键和 Home/End；长 JSON 可复制／下载，复制受限时有明确提示。

本机历史缓存被禁止或无法写入时显示提示，后台读取和当前输入继续可用；缓存失败不能改变连接就绪、任务状态或严格判定。

复核入口：`pnpm run typecheck`、`pnpm run lint`（零警告）、`pnpm test`（含真实生产构建与渲染）。新增行为测试为 `tests/backend-contract.test.mjs`，已加入 `test:workflow`。离线浏览器脚本 `tests/browser-alignment.mjs` 与既有 `tests/browser-experience.mjs` 使用明确标注的当前后端 fixture 和已有 Chrome/Playwright；设置 `SYLPH_UI_FIXTURE`、`SYLPH_UI_EVIDENCE`、`SYLPH_PLAYWRIGHT_PATH`、`SYLPH_CHROME_PATH` 后运行。它们不安装浏览器、不执行真实模型或证明，也不产生真实成功证书。
