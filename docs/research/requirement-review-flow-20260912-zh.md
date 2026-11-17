# 六类需求草案 → 用户确认 → canonical 生成入口

日期：2026-09-12。范围：现有自然语言设计入口的前后端衔接；不改变协议编译、Tamarin 性质和严格验收。

## 现在的流程

1. 输入原始描述，明确这是设计新协议的入口。
2. 勾选允许调用当前提供方，点击“提取六类需求草案”。当前 App / DeepSeek 适配器接收封闭 JSON 对象，不是自由字符串包装。
3. 页面展示参与方、密码技术、初始信任、消息交互、状态与威胁、功能与安全目标。每类有可编辑内容、原文引文和澄清问题。
4. 未提取到或仍有待澄清的信息，必须由用户补充，或明确“保留未知”。没有默认选中的未知豁免。
5. 用户确认后，现有主机 clarification store 保存不可覆盖的确认记录。原文保留，六类确认内容作为显式补充绑定到新的生成输入。前端仍显示原始描述，可展开查看真正发送的完整输入。
6. 点击“使用已固定需求生成并验证”，调用已有 `/api/generation-workflows`，继续现有需求解析、生成、检查和验证链。没有新增执行器或成功判定路径。

重新提取会取消当前表单已应用的确认；更改原文或协议 ID 后不能继续使用旧确认。支持按记录 ID 恢复草案/确认结果并核对原文。异步旧响应在组件失效后不能应用到新输入。

已注册任务、导入环境及固定模型仍走原有合同入口。本轮没有强制迁移所有历史 API 客户端：默认 Web 自然语言入口要求确认；后端对携带 clarification_id 的请求严格核对主机记录。已有协议的任意自然语言自动建模不是本轮新增能力，仍保留固定模型路径，不偷偷切换到设计搜索。

## 信任与语义边界

- 提取结果是模型提出的解释。引文必须实际出现在原文中，但引用存在不等于解释正确。
- 用户编辑保存为用户补充，不能冒充模型从原文提取的事实。
- “保留未知”不代表允许模型自行补造；后续检查仍可能拒绝不完整输入。
- 本轮固定的是用户确认的输入版本，不是自动生成了一份可信、完整、机器可检查的协议合同。六类草案不会被伪装成已有 document_contract；其值保持 `null`，后续仍由现有阶段解析 Requirement Environment。
- `accepted=false`、`semantic_fidelity_passed=false` 保持不变。用户确认不能注册任务，不能签发保真证据，也不能覆盖 benchmark 合同。
- 解析前的提取只接收公开原文、任务模式与六类分类说明，不检索库，不读取隐藏性质、参考模型或 blind-oracle.json。
- 缺失正常完成标志、被截断的模型响应、额外字段、伪造引文和不完整确认均被拒绝。原文首尾空白需用户显式清理，避免后续入口 trim 造成身份错位。

## 修改文件

- `generation/requirement_outline.py`：草案格式、出处检查、六类确认及原文补充；不是新 DSL。
- `benchmark/runtime_clarification.py`：复用现有模型提供器和经过认证的 clarification 存储；保留原有无模型合同澄清分支。
- `benchmark/server.py`：将新增语义模块纳入源码身份清单；确认请求使用既有生成输入大小上限。
- `app/lib/requirementClarification.ts`：确认数据、旧原文/新生成输入绑定、默认自然语言入口确认门控。
- `app/components/ProtocolRequirementReview.tsx`：六类编辑区、原文出处、未知选择、确认和恢复。
- `app/BenchmarkConsole.tsx`：接入现有主表单；保留原有签名目标模式与独立保真审核。
- 新增后端、前端专项测试各一份。没有修改旧实验、证明、缓存、证书或库。

## 验证证据

独立产物目录：`artifacts/requirement-review-flow-20260912/`。

| 检查 | 结果与范围 |
|---|---|
| 提取实现前测试 | 7 项失败：现有入口不支持提取意图；保留 `red.xml` |
| 前端实现前测试 | 3 项失败：缺少六类页面与绑定辅助逻辑；本轮工具记录可追溯 |
| 最终后端专项/回归 | 97 passed + 45 subtests passed；JUnit 共 142 case，0 failure/error |
| 前端相关测试 | 35 passed；包括实际组件渲染、旧合同兼容和代理鉴权 |
| TypeScript | `tsc --noEmit --incremental false` 退出码 0 |
| 提供器边界 | App CLI 和 DeepSeek 的真实适配器请求构造均覆盖；外部进程/网络响应使用固定替身 |
| 前端代理联调 | 实际 TS API、确认辅助逻辑和鉴权代理连接隔离 HTTP 后端；提取→确认→主链提交，未确认及源内容失配请求被拒绝 |
| 持久性 | 确认幂等、不同答案不得覆盖、重启读取与源内容绑定均覆盖 |
| 真实模型调用/真实证明 | 均为 0；本轮不声称生成成功率提升或新增密码学保证 |

保留的中间失败：代理测试首次漏传签名模式所需 `executable_operator_mode`，属于测试载荷缺项，生产页面原本已有该字段；另修复了测试子进程日志在 Windows 下使用 GBK 解码 UTF-8 的问题。

扩大回归第一次将临时目录嵌套在长项目路径下，出现 18 failed / 79 passed。核对首个失败文件路径达到 260 字符且父目录存在，与 Windows 长路径限制一致；同一套源码/测试改用 pytest 默认短临时目录后 97 项全部通过。保留失败的 `final-backend.xml` 与嵌套目录，不将其描述成通过。最终结果以 `final-backend-short-path.xml` 为准。长路径运行风险未在本轮进行全项目修复。

固定响应请求样例保存为 `provider-deepseek-fixture.json`、`provider-app-fixture.json`；包含原始草案、确认结果与生成阶段真实消息载荷。`frontend-proxy-result.txt` 标明替身边界。

## 复现

在项目根目录执行（默认临时目录，不复用会被 pytest 清理的已有 basetemp）：

```powershell
python -m pytest tests/test_requirement_outline.py tests/test_requirement_clarification.py tests/test_requirement_clarification_runtime.py tests/test_protocol_requirement_brief.py tests/test_retrieval_search_server.py tests/test_trusted_task_continuity.py tests/test_workflow_projection.py -q --tb=short
```

在 `apps/benchmark-web` 执行：

```powershell
node --experimental-strip-types --test tests/requirement-outline.test.mjs tests/requirement-clarification.test.mjs tests/studio-layout.test.mjs tests/workflow-workspace.test.mjs tests/local-proxy-auth.test.mjs tests/strict-verdict.test.mjs tests/frozen-document-model.test.mjs
.\node_modules\.bin\tsc.cmd --noEmit --incremental false
```

测试不调用真实付费模型或 Tamarin。代理联调仅启动隔离的临时 HTTP 实例，用后即关闭；测试用会话口令与签名存储不会进入日常信任根。

## 版本与当前运行状态

Git HEAD：`40542017b67da64916caa342f77213570c0f45e4`。工作区已有大量修改，未清理、重置或提交。`source-manifest.json` 保存本轮 8 个相关代码/测试文件的 SHA-256 与工作区状态；HEAD 单独不能复现当前源代码。

本轮只更新源代码，没有启动或切换日常服务。检查时本机 3000、8788 均未发现监听，不能声称新页面已经在线生效。已完成的是默认设计入口的工程接入和隔离验证；真实模型提取准确率、真实生成能力提升以及完整浏览器点击/生产构建验收尚未实测。

使用技能：测试先行用于提取/确认接口和拒绝边界；系统性诊断用于区分测试载荷、编码和长路径失败；完成前验证用于区分源码接通、替身联调与真实模型/证明证据。
