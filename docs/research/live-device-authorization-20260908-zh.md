# 单任务真实生成：设备遥测上传授权

## 结果

已完成一次真实的“生产后端 HTTP 入口 → ChatGPT 登录调用器 → 语义动作计划 → 诊断与 LLM 修复 → 编译 → Rule Seal → Tamarin 性质证明”。不是固定响应测试，也不是从参考计划复制输出。

最终结果：

| 检查 | 结果 |
| --- | --- |
| 原始 LLM 候选完整编译 | 失败：缺少显式 terminate |
| LLM 修复后的编译 | 通过 |
| 四条规则 Rule Seal | 全部通过 |
| 完整良构检查 | 通过 |
| HostDerivedExecutability | verified，退出码 0 |
| OneUseUploadAgreement | verified，退出码 0 |
| 自然语言保真审核 | 未完成 |
| 严格接受 | **false** |

共 2 次真实候选生成器调用：1 次生成、1 次修复。初次失败后人工修复了系统的诊断分派缺口，再通过现有 retry 接口恢复原候选；因此不是系统修改前已经完全自主跑通，也不是首轮成功。

这是一项探索性示例，不能据此计算总体成功率或声称优化显著提高 LLM 能力。

## 任务为什么有实际意义

设备需要向网关申请一次性遥测上传授权。网关产生新挑战并保存线性 PendingUpload 状态；设备的签名绑定：

`设备身份、网关身份、资源、操作、挑战`

网关对本地待处理挑战验证设备签名，在接受时消费状态。证明目标要求：每次网关接受存在先前对应的设备授权，并且同一完整授权元组不能对应两个不同的网关接受时间点。

这个模型讨论的是一个固定部署的授权握手：单个 Device、单个 Gateway、固定公开资源及 upload 操作，支持无限符号会话和主动网络攻击者。它**不**覆盖遥测内容保密、多设备注册、可变资源授权策略、密钥撤销/泄漏、TLS、固件实现或完整业务上传过程。签名密钥未妥协、注册至多一次是建模假设。

自然语言与 RequirementEnvironment 由研究者在调用前编写。模型接收公开声明和算子约束，自行生成所有步骤及动作；自然语言到结构化需求并非本轮由 LLM 自主完成。未向模型提供完整正确动作计划、Tamarin 参考模型或审核密钥。

## 实际过程与失败保留

1. 预检确认现有 CLI 使用 ChatGPT 登录。沿用现有非交互调用方式，不使用付费 API。官方调用方式参考：[Non-interactive mode](https://learn.chatgpt.com/docs/non-interactive-mode)。
2. 发现语义动作主链未向既有 CodexCliProvider 传递隔离配置；添加主机配置开关并通过红/绿测试。此次开启隔离配置，子进程 CWD 在仓库外，剥离 API 凭据、关闭工具/规则发现，不将这些配置等同于已经证明的 OS 级绝对隔离。
3. 显式空主机公共 catalog 原先也进入需要协议文档策略的路径。改为：主机明确配置空 catalog 时只检索代码持有的原子契约；不是跳过 benchmark 策略，未配置的 None 仍失败关闭，RAG 开关不变。
4. 独立 HTTP 脚本第一次提交漏发既有 `X-Sylph-TR-Client` 头，返回 403，未调用模型。按现有接口补齐该头，保留 Bearer 鉴权；没有修改服务鉴权标准。
5. 第一轮真实生成得到三个步骤：GatewayIssueChallenge、DeviceAuthorizeUpload、GatewayAcceptUpload。密钥、消息、transcript、验签、状态消费及认证事件均已写出；遗漏主机语法要求的 terminate，报 `lifecycle.no_terminal_transition`，此时没有运行 Tamarin。
6. 现有全局修复只处理依赖环，没有接住这个生命周期错误。新增专门的终止标记修复分支，仍使用原有完整计划响应 schema、依赖上下文、调用预算和最终检查。主机限制补丁只能在现有步骤末尾添加 terminate；删改、重排原行为会被拒绝，已有 Commit 不可删除。
7. 通过生产 `/retry` 入口恢复先前动作 checkpoint，不重新生成第一轮候选。剩余预算从 3 减去已用 1，设为 2。第二次真实输出仅在 GatewayAcceptUpload 最后增加一个 terminate；独立审计已比较所有其余 JSON 结构完全不变。
8. 编译后的模型进入真实 Tamarin：4 次 Rule Seal、1 次完整良构、2 次目标证明，共 7 次调用，全部退出码为 0。两条目标引理均 verified。缓存复用、保留旧证明、旧输出重新解析计数均为 0。

最初为任务选择的 `signed-authentication-v1` 受限配置只允许非注入认证，预检拒绝了本任务的注入目标。**没有降低目标或修改配置检查器**；正式模型调用使用既有通用语义动作链支持的 injective_agreement。它不能因此获得 v1 受限配置认证。

## 真实 LLM 与成本证据

请求模型：`gpt-5.6-sol`，reasoning=`low`；底层执行模型身份没有额外的可核验回执，不能把请求字段当成独立身份认证。

| 调用 | 用途 | 调用器耗时 | CLI 报告 input_tokens | CLI 报告 output_tokens |
| --- | --- | ---: | ---: | ---: |
| 1 | 完整生成 | 133.339 秒 | 20,664 | 485 |
| 2 | 原候选终止标记修复 | 127.504 秒 | 25,773 | 326 |

输入合计 46,437，输出字段合计 811。第一轮另报告 reasoning_output_tokens=163；这里不推断它是否应额外计入 output_tokens。数值来自两个 `turn.completed` 原始事件，不是提示字符数估计。两份 prompt.json 分别为 84,684 与 105,455 字节，包括 schema/包裹内容和 17 个算子契约。

两次 CLI 均有 WebSocket 重连超时，之后回退 HTTPS 才返回有效响应。**2 是主机候选调用数，不代表底层只尝试了 2 次网络请求或采样**。这正是本轮仍不具备严格等预算配对实验条件的原因之一。每次外层时限保持 180 秒；每条规则/性质的 Tamarin 时限保持 60 秒。没有提高预算、换模型或追加付费调用。

原始事件中未出现工具执行条目；候选输出与保存的生成/修复计划完全一致。实际提示、检索快照、输出及模型哈希均已核对。

## 安全结论与严格验收边界

Tamarin 检查的是固定模型和给定威胁假设，不自动保证自然语言或实现保真。当前状态虽然是 awaiting_fidelity，但阻碍不止人工审核：

- 该探索任务没有预先注册受信冻结验收合同，`frozen_contract_status=needs_review`。
- 缺少独立保真审核。
- 通用路径仍明确保留 `typed_signature_key_identity.concrete_refinement_unproved` 和 `key_initialization.concrete_refinement_unproved` 两个认证阻碍。

没有创建审核者、签发证书或把上述阻碍改成 passed。能声称的是：**一个真实 LLM 生成并修复的具体模型，已由真实 Tamarin 证明可执行及一次性授权对应性质。** 不能称为端到端形式化保证或可直接上线部署的安全协议实现。

## 修改与回归

生产修改只在 `src/sylph_tr/benchmark/server.py`：隔离配置传递、显式空 catalog 的原子检索选择、缺少终止标记的受限修复分派。新增 `run_live_device_authorization.py` 为单任务运行/恢复脚本，沿用 BenchmarkApiRuntime/HTTP/canonical workflow，未新建 DSL 或另一套认证标准。

对应测试：`test_live_generation_isolation.py`、`test_live_device_authorization.py`、`test_missing_terminal_dispatch.py`。最终选定回归 **113 通过、0 失败、0 跳过**，见 `artifacts/live-device-auth-20260908-regression/report.json`。它不是全项目测试；之前报告的其他历史失败没有在这里被宣称解决。

## 文件与复现

项目根：`C:\Users\Leezx\Documents\ChatGPT\论文B\sylph-tr-paper-b`。

交付目录 `artifacts/live-device-auth-20260908-delivery`：

- `DeviceUploadAuthorization.spthy`：最终实际证明模型的逐字节副本。
- `generated-plan.json`：真实 LLM 修复后的动作计划。
- `requirement.json`：人工结构化需求与目标。
- `audit.json`：响应/计划一致性、唯一补丁、提示与检索哈希、工具输出哈希及验收边界检查。
- `audit.py`：上述只读审计的可复现逻辑；只在新交付目录创建 audit.json。

模型 SHA-256：`b3a3ee9be0ad588b436ef6eeb572afb34b6cd65b159a0d22cc007907093898d0`。

原始失败：`artifacts/live-device-auth-20260907-run02`。恢复与真实证明报告：`artifacts/live-device-auth-20260908-repair01`；其 `tool-evidence` 保存命令、stdout/stderr、哈希和退出码。第二个任务的模型调用记录位于原运行的 runtime 下，因为生产重试复用了同一持久存储；没有覆盖第一次失败报告或原始响应。

```powershell
# 以下会真实消耗 ChatGPT 账户额度；不是付费 API，也不是无需授权的单元测试。
# 只在用户再次要求运行时执行。输出目录必须不存在。
python -B -u tools/evaluation/run_live_device_authorization.py --output artifacts/live-device-auth-new --codex-cli C:/Users/Leezx/AppData/Local/OpenAI/Codex/bin/8e5b6932251c2c1c/codex.exe --execute --confirm-model-calls

# 只有确实失败且原三次预算未用完时，才恢复原候选。
python -B -u tools/evaluation/run_live_device_authorization.py --output artifacts/live-device-auth-new-retry --retry-from artifacts/live-device-auth-new --codex-cli C:/Users/Leezx/AppData/Local/OpenAI/Codex/bin/8e5b6932251c2c1c/codex.exe --execute --confirm-model-calls
```

Git HEAD 仍为 `40542017b67da64916caa342f77213570c0f45e4`，工作区已有修改均保留，没有自动提交或清理。每次实际运行保存了前后源码清单；第一次失败与第二次恢复之间明确发生了修复分派代码变更，不能仅凭同一 HEAD 宣称二者运行的是同一版本。

本轮使用有鉴权的独立临时后端端口，完成后已关闭任务自建服务。没有启动日常 3000/8788，也没有测试网页代理/UI。此记录证明后端真实生成验证链，而非整个 Web 用户流程。
