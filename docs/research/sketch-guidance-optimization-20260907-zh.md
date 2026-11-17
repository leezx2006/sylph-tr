# 协议草图与语义动作生成接口优化验收

日期：2026-09-07。项目根目录：`C:\Users\Leezx\Documents\ChatGPT\论文B\sylph-tr-paper-b`。

## 结论

本轮已实际修改生成接口，完成局部工程验收与独立 Tamarin 正反例验证；没有测得 LLM 生成成功率提升，也没有新增协议族、认证证书或端到端语义定理。

- 原子检索契约进入生成、局部修复、跨层再生成与循环修复的消息；RAG 关闭仍不发送该指导。配对入口复用同一公开投影。
- 静态 schema 按操作类型和角色收窄引用；公钥不再列为普通签名密钥，Bob 不再被提供 Alice 私钥。完整编译检查未撤销。
- 依赖上下文来自公开需求、当前候选和既有 elaborator 的实际检查观察，区分内容、能力/信任、状态、验证关系；接收不等于认证。
- 回归为 **425 通过、24 失败**。24 项在保存的修改前六模块 overlay 中全部复现，不能称为整个项目测试全绿。最后补充验收 **44 通过、0 失败、0 跳过**。
- 真实工具调用 **16 次**：8 次 Rule Seal、2 次完整良构、6 次目标引理证明。5 项 verified、1 项预期 falsified；不是 5/6 的生成成功率。
- 两个模型均未严格接受：正例待保真审核，负例证明拒绝。既有严格验收规则未降低。
- 现有 Codex CLI 文件存在，但适配器不能确认硬 token 上限、内部采样次数、执行模型身份及公开材料隔离。本轮公平配对实验门控不通过，真实 LLM 调用为 **0**。**生成能力改善尚未实测。**
- 最后检查本机 3000/8788 均未监听。本轮未启动/重启服务，不能声称网页已加载新代码。

## 1. 先检索与理论审查

修改前记录在 `artifacts/sketch-guidance-20260907/PRE-AUDIT-zh.md`。检索不可能保证穷尽互联网；以下为实际使用的一手资料及可借鉴范围：

| 来源 | 本轮采用 | 不据此声称 |
| --- | --- | --- |
| [Tamarin 密码消息](https://tamarin-prover.com/manual/master/book/004_cryptographic-messages.html) | 区分普通签名、消息恢复、二元配对及密钥使用条件 | 所有密码等式理论已支持 |
| [Tamarin 性质](https://tamarin-prover.com/manual/master/book/007_property-specification.html)、[建模问题](https://tamarin-prover.com/manual/master/book/010_modeling-issues.html) | 区分可执行性、认证、妥协例外与空洞成立 | verified 自动证明自然语言保真 |
| [Tamgram](https://arxiv.org/html/2408.13138v1) | 明确执行状态对应不同于静态内容依赖 | 借用 Tamgram 定理证明本项目编译器 |
| [AutoSM 作者代码](https://github.com/zerrymore/AutoSM) | 分阶段建模、编译和修复 | 未复现的成功率或方法优越性 |
| [Aider repository map](https://aider.chat/docs/repomap.html) | 有限上下文提供相关接口与依赖 | 依赖图必然提高本任务生成率 |
| [XGrammar 官方说明](https://github.com/mlc-ai/xgrammar/blob/main/docs/start/constrained_decoding.md) | schema 与提示一致 | 已实现 token 级语义约束采样 |

检查了库命名空间、全部 24 个 v2 family 元数据、10 个性质模板的公式/意图/适用条件、18 个当前原子契约，以及 v3 公开说明和加载/准入代码。15 个 `certified_pair` 是历史标签，不是本轮重新认证。受禁止读取隐藏评测材料的约束，没有打开私有 catalog、oracle、攻击参考答案或冻结实验。

理论处置：

1. 保留类型、所有权、普通签名不能恢复消息、状态与验证证据区分等高质量约束。
2. 活跃 `receive` 指导明确：已声明 send 是主机调度准入策略；Tamarin 网络输入仍由攻击者控制，接收不产生认证或 Verified 证据。修正发送给模型的含义，不修改历史契约及签名哈希。
3. 旧模板的全局 Commit/data 唯一性不能改称“唯一 Running”；本地 actor/peer/session 键唯一性不等于双端密钥一致；任意时刻 Reveal 例外不能描述为严格的妥协前时间条件。这些旧模板没有进入本轮原子指导。保留原文件作审计，不把历史证据重写成正确证明。
4. 标准核心抽象、模板重放、未知上游等价性及许可证缺口继续明确保留，不自动升级为完整标准认证。

这是一轮覆盖公开结构和活跃接口的审查，不是对整个库所有协议的重新证明。没有承诺“全库理论无错误”。

## 2. 修改范围与实际送达

生产修改仅涉及：

- `src/sylph_tr/generation/semantic_action_rag.py`：公开、去重、有界的 `atomic_prompt_guidance`；移除隐藏目标类型对检索查询/排序的影响。
- `src/sylph_tr/generation/semantic_action_plan.py`：必要静态域过滤、角色相关 schema；可选只读观察器记录实际调度下的局部检查状态，不改变输出 IR。
- `src/sylph_tr/generation/semantic_action_context.py`：新增既有语义对象的只读投影，不是新 DSL、库或验证器。
- `src/sylph_tr/benchmark/server.py`：四个动作请求构造点接入公开指导与依赖上下文；局部修复使用已确定角色的 patch schema。
- `src/sylph_tr/benchmark/paired_generation_entry.py`：B 组同一指导投影，A 组仍为空；共享编译器和最终门控。
- `src/sylph_tr/benchmark/codex_cli_provider.py`：实际 prompt 哈希与独立 retrieval 快照/哈希同时保存。

原子条目只有与当前代码持有的 operator ID、schema、源哈希和契约完全匹配才可进入投影；额外任意字段不传入提示。源哈希绑定原始契约，`delivered_sha256` 绑定实际投影，不能互相替代。检索完整快照的 canonical 哈希与其内嵌 `retrieval_sha256` 的口径也不同，台账分别核对。

实际请求边界测试使用 runtime → provider 编码 → HTTP transport 替身；Codex 使用 runtime → CodexCliProvider → CLI stdin 的进程替身。测试断言不是只检查中间辅助对象，但**没有向真实模型发送这些请求**。外部证明替身只用于接口衔接；真实证明在独立目录另做。

保存的公开测试请求中，RAG 开启首次用户消息 33,998 字符、局部修复 44,649 字符，发送 17 个原子条目，无条目截断；关闭时分别为 5,945 和 16,596 字符。它们是具体 fixture 的用户消息长度，不含全部系统消息/schema 开销，不是 token 数，不表示更短一定更好。原子数组限制 32,000 字符，依赖上下文整体默认限制 20,000 字符；条目去重、省略 ID 和上下文省略区间可审计。

重试实际执行验证发现：当前完整合法 action checkpoint 会被重新校验并复用，**不会额外调用模型**。已确认 RAG 开关与需求保留、无旧审核结论自动升级。测试最初期待额外两次请求而失败，核对 checkpoint 分支后按合法复用契约修正测试；这不是生产缺陷修复，也不计为额外模型调用。

Codex schema 传输遇到 `if/then/allOf` 会使用既有 JSON-string envelope，完整主机 schema 仍出现在 prompt 并由主机检查。不能声称采样器已在 token 层排除所有非法值。

## 3. 静态选择、前缀知识与完整检查

| 层次 | 当前处理 | 剩余条件 |
| --- | --- | --- |
| 静态 | sign/verify 密钥用途与所有权、输出类型、fresh 创建角色、状态访问角色、事件发射角色、受信公钥来源 | 不是所有端口组合的完备可满足性判定 |
| 既定前缀 | 由真实 elaborator 观察可用值、已验证证据、可用状态；未检查操作不标记通过 | 不能预知一次性生成计划的未来前缀 |
| 完整候选 | 继续检查 scope、来源/可推导性、消息绑定、状态生命周期、事件前提和安全目标 | 类型兼容不保证密码语义正确或可证明 |

没有根据输出文本顺序删除“当前还没产生”的引用。完整 schema 只提前过滤静态必要条件；调度检查依旧由主机执行。测试包含 6 种公开 transcript 字段顺序组合，以及主机可合法重排的步骤顺序；均通过 schema 与真实编译。这个有限回归中未观察到合法输入误拒绝，不构成对全部合法输入的证明。

独立负例继续拒绝：公钥签名、缺失接收来源、已消费状态复用、transcript 不匹配、提前 Commit、删除必要 Commit。验证公钥仍可选择；状态恢复和多事件/消息组合未被固定答案代替。

## 4. 依赖上下文与修复边界

上下文绑定候选 ID、输入 plan 哈希、公开需求版本/哈希及可用时的 typed IR 哈希。包含：

- 数据：构造输入、输出、声明消息字段、候选生产者/消费者及内容依赖。
- 能力/信任：密钥类型、所有者、用途与信任来源，独立于消息内容依赖。
- 状态：owner、access_roles、线性/持久、字段及声明中的 SessionId；不臆造 session。
- 验证：检查的消息及相关内容、产出的验证证据、事件 guard 前提。

观察器使用编译器实际调度后的操作，并按步骤、操作内容哈希和 occurrence 映射回模型位置，避免调度重排导致索引错绑。只读观察模式与原编译 IR 相等有回归证据。失败位置后的静态候选边标记 `candidate_claim_unverified`，不冒充已执行前缀；畸形输入、无法识别来源和重复步骤 ID 不授予检查权威。

相关范围按失败步骤及共享值的生产者/消费者优先展示，附失败诊断和既有 patch 不可变/允许修改规则。修复仍替换指定步骤，并重新进入完整编译和 canonical 验收。不能把字段依赖称为完整执行图、把静态切片称为攻击根因、把哈希称为真实性或保真证明。

交付的 `handoff-final/dependency-context-example.json` 故意使用 8,000 字符限制，演示保留完整行、显式省略区间和 full-view 哈希；它不是完整图。`provider-request-fixture-*.json` 中保存实际默认预算的完整生成/修复请求。大型候选可能仍省略有用信息，因此修复提示不得把省略误解成“不存在依赖”。本轮未创建新增量编排器，也未证明攻击图与 Tamarin 的完整 refinement。

## 5. 测试前后证据

全部位于新目录 `artifacts/sketch-guidance-20260907`：

| 缺陷/检查 | 修改前证据 | 修改后证据 |
| --- | --- | --- |
| 全局 key/output 枚举过宽 | `baseline-static-guidance/report.json`，2 失败 | `delivery-final/report.json` |
| 原子指导未进入实际消息 | `deliveryRed-captured.json`，实际 transport 断言缺少 atomic_guidance | HTTP RAG 开/关与修复载荷断言通过 |
| 缺少候选前缀/依赖接口 | `contextRed-captured.json`，接口/观察参数缺失 | 四类关系、调度、未知与体积测试通过 |
| 完整 schema 未关联角色 | `red-role-schema/report.json`，1 失败/7 通过 | 独立 jsonschema 校验通过 |
| 畸形候选诊断不稳健 | `red-adversarial/report.json`，3 失败/19 通过 | 畸形/重复身份拒绝测试通过 |
| Codex 台账未绑定检索快照 | `red-codex-delivery/report.json`，1 失败 | stdin prompt 与 retrieval 双哈希校验通过 |
| 隐藏目标类型影响检索 | `red-hidden-query/report.json`，1 失败 | 改变隐藏目标不改变公开检索测试通过 |

最终较宽回归 `final-regression/report.json`：425 通过、24 失败，测试期间源码未变。24 个失败 node ID 与 `baseline-adapter`（22 失败/30 通过）和 `baseline-crypto-acceptance`（2 失败）完全一致。对照只 overlay 修改前保存的六个模块，其余依赖来自当前未改变部分；不是可独立发行的干净基线。

24 项失败中，18 项工作流首先被“没有主机策略和受审公开 RAG catalog”阻止；另有旧重试/benchmark 注册、旧保真提交、checkpoint 迁移预期，以及两项扩展密码语义的成功端点预期不符。它们仍需分别判断是生产配置缺陷、恢复缺陷或测试契约过时；**本轮没有批量放宽断言来消除这些失败**。

最后 `delivery-final/report.json` 的 44 项覆盖新增测试、跨层修复与受信任务连续性，全部通过。它与较宽回归有重叠，不能相加为独立样本数。部分早期 red 目录为 fixture 安装/导入问题，不计为生产缺陷修复证据。

## 6. 真实工具结果和 LLM 边界

使用现有 WSL 工具链：Tamarin 1.12.0、Maude 3.2.1。未重新部署；精确 launcher/runtime 身份及工具输出记录在各 `toolchain-before.json`、`toolchain-after.json` 和 `tool-evidence` 中。Tamarin 自报源码构建带 uncommitted changes，因此不能仅凭版本号声称来自洁净上游发布二进制。

| 公开例子 | 执行见证 | PeerAgreement | 触发事件可达 | 严格接受 |
| --- | --- | --- | --- | --- |
| normal | verified | verified | verified | 否，待独立保真审核 |
| unbound-challenge | verified | falsified（预期攻击） | verified | 否，安全目标失败 |

每例 4 个 Rule Seal、1 个完整良构检查、3 次目标证明，退出码均为 0。目标性质结果按对应引理唯一名称检查，不把单引理运行输出中其他未选引理的 analysis incomplete 算为证明。6 次均为新证明；缓存命中、保留旧证明、旧输出重新解析计数均为 0。最终证据收集器重新编译，模型、性质 AST 和投影哈希均与本轮真实证明产物相等；这项核对不额外计为新证明。

`handoff-final/llm-readiness.json` 为真实 CLI 文件存在性/哈希与实际适配器能力门控结果，没有执行模型。`formal_readiness` 的四个阻碍为硬 token 上限、执行模型身份、内部采样预算和公开材料隔离未获确认。不能仅因 binary 存在而声称公平配对条件具备，也没有改变门控迁就实验。

因此没有真实首轮编译率、LLM 修复成功率或真实 token 成本；这些字段是未测，而不是 0% 或 100%。不开展付费/全量实验，不用固定响应测量生成能力，不生成独立测试审核信任根。

## 7. 可复现命令与文件身份

以下 PowerShell 命令在项目根执行。所有输出目录必须不存在；重复运行请使用新目录，不覆盖证据。

```powershell
# 只把独立 schema 检查依赖安装到本轮新目录，未修改全局环境。
python -m pip install --target artifacts/sketch-guidance-20260907/test-deps jsonschema==4.25.1
$env:PYTHONPATH = Join-Path (Get-Location) 'artifacts/sketch-guidance-20260907/test-deps'
python -B tools/evaluation/run_sketch_guidance_checks.py --output artifacts/sketch-guidance-recheck-01 tests/test_sketch_guidance.py tests/test_sketch_guidance_delivery.py tests/test_sketch_guidance_schema.py tests/test_semantic_repair_dispatch.py tests/test_trusted_task_continuity.py

python -B tools/evaluation/verify_bounded_signature_profile.py --requirement examples/bounded-signature-v1/normal/requirement.json --plan examples/bounded-signature-v1/normal/plan.json --output artifacts/sketch-guidance-tamarin-recheck-01 --timeout 60
python -B tools/evaluation/verify_bounded_signature_profile.py --requirement examples/bounded-signature-v1/unbound-challenge/requirement.json --plan examples/bounded-signature-v1/unbound-challenge/plan.json --output artifacts/sketch-guidance-tamarin-negative-recheck-01 --expect-security falsified --timeout 60

python -B tools/evaluation/collect_sketch_guidance_evidence.py --evidence artifacts/sketch-guidance-20260907 --output artifacts/sketch-guidance-handoff-recheck-01 --codex-cli C:/Users/Leezx/AppData/Local/OpenAI/Codex/bin/8e5b6932251c2c1c/codex.exe
```

不要在已存在的 test-deps 上反复安装；已存在时直接使用。较宽回归完整命令、原始输出与各测试结果见 `final-regression/report.json` / `pytest-output.txt`。collector 只读取指定新证据、公开样例和源码，禁止 oracle 读取；只写新输出，不运行 LLM，也不重新签发认证。

HEAD 为 `40542017b67da64916caa342f77213570c0f45e4`，开始前已有 42 个 tracked 修改及大量 untracked 文件。本轮保留它们，没有自动提交、清理或归档。`handoff-final/summary.json` 包含当前源码、测试/运行器、基线六模块和报告 SHA-256、Git 状态；`manifest.json` 绑定交付 JSON。脏工作区不能仅凭 HEAD 独立复现。

## 8. 逐项停止条件审计

| 要求 | 结论与证据 |
| --- | --- |
| 先检索、再审查、保留高质量信息 | PRE-AUDIT 与上述来源；活跃 receive 含义修正，旧证据保留；不声称全库重新认证 |
| 检索内容送到 provider | HTTP/CLI transport 边界测试、请求/检索双哈希；关闭组不发送原子指导 |
| benchmark 隔离和重试 | 既有主机策略不改，隔离/连续性回归；隐藏目标不参与公开检索；合法 checkpoint 不重复采样 |
| 提前排除非法选择 | 静态类型/角色 schema、独立 jsonschema 和所有权负例；动态条件仍交给编译器 |
| 可信紧凑依赖上下文 | 四类关系、实际前缀观察、身份与省略区间；无新 DSL/根因证明 |
| 修复使用上下文 | 实际局部修复请求包含生产者/消费者、公开关系、状态/密钥前提、原诊断和局部修改限制；完整编译复检 |
| 独立正反例与真实 Tamarin | 16 次调用和 6 次新证明，完整原始工具证据；均不越过保真审核 |
| 公平真实 LLM 小测 | 条件不满足，按用户允许的停止分支跳过；能力提升未测，非无限等待 |
| 报告、示例、证据、复现入口 | 本文件、handoff-final、独立检查/收集运行器 |
| 服务已加载新代码 | 否；本轮未启动服务，3000/8788 无监听，后续使用前需启动 |

本轮可以声称：模型的输入指导、静态选项与修复信息接口比修改前更完整，并有独立工程证据。不能声称：LLM 通用生成能力已经显著提高、所有合法协议都不会被误拒绝、全部历史失败已修好、完整标准保真或 Python→Tamarin/攻击图 refinement 已证明。达到本轮工程验收后停止，不自动扩大实验预算或研究范围。
