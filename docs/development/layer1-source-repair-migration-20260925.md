# 第一层 2.3 原文约束局部修正：迁移与验收

本次只改第一层 `structured_v2_3` 提取入口。旧格式和历史草稿、审核、交接记录沿用原有读取与哈希合同；RAG、第二层生成和 Tamarin 验证策略没有改动。新流程把模型首次输出、每轮自动补丁、分析者修订、人工语义审核作为四类不同证据，绝不以补丁后的草稿倒写首次成功。

## 接口与记录

入口仍是 `prepare_requirement_clarification`。每次请求先保存完整提供方响应，再检查 JSON、提取 schema、对象存在性与类型、跨模块一致性、来源位置和语句覆盖。结构检查通过只会产生 `needs_outline_confirmation` 草稿；`semantic_fidelity_passed=false`，不会签发正确第一层输入标签。来源引用位置吻合不证明原文含义被正确表达。

`structured_v2_3` 的主机调用预算为首次提取加最多两次局部修正，即最多 3 次模型调用；提供方的重试也消耗同一预算。每个调用的证据继续保存在 `runtime/model-calls/`。新增 `runtime/host-trust-v1/clarifications/<id>/extraction-0.json`、`extraction-1.json`、`extraction-2.json`，由现有主机密钥认证并以独占创建方式防覆盖。第 0 轮保存完整原始响应、候选与首次诊断；第 1、2 轮分别保存原始补丁响应、解析后的补丁、父候选、执行收据、重新检查结果和失败原因。即使草稿未形成，也可以读取这些记录。

修正上下文版本 `sylph-tr.layer1-repair-context/1.0` 绑定原文、请求、提取 schema、原始响应、父候选、上一轮记录、诊断和允许范围的哈希。补丁版本 `sylph-tr.layer1-repair-patch/1.0` 必须引用上下文哈希；收据版本 `sylph-tr.layer1-repair-receipt/1.0` 再绑定补丁与新候选哈希。原文、schema、诊断、原始响应或父候选变化，旧补丁被拒绝。既有 `source_sha256`、`draft_sha256`、`answers_sha256`、`review_sha256`、交接 `content_sha256` 的计算与读取合同保持不变；新增记录不会通过重算草稿哈希抹掉错误。

自动补丁只能触及诊断授权的字段或事实。`replace_cell` 的新引用必须已声明且类型正确。缺少消息对象时，`add_object` 只允许在原文所指的消息事实下新增 `message`，并要求同一补丁列出并改写该字段；名称的词必须出现在同一所引原文片段中，别名也须逐字出现。**当前修订：引用不存在、类型错误或字段格式错误只授权修正字段，不授权 `remove_fact`。** 删除状态或密钥事实必须另有绑定当前候选及原文的、经确认的来源审核结论。获准删除时仍须列出全部受影响关系并原子检查，原文陈述保留且标为 `unresolved`。因此，冻结 TOTP 与 DPoP 原始输出不能再仅凭结构诊断通过自动删事实取得有效草稿；以下既有回放和实测数字是修订前的历史记录，不能代表当前自动通过率。`move_fact` 只允许移动到支持该事实类型的模块，且须列出所有指向它的陈述、关系和事实 ID，由主机核对完整集合。补丁越界、引用类型错误、来源不符、哈希过期或两轮耗尽，都保存失败结果，不产生草稿。大范围 schema/覆盖错误会标记 `layer1.repair.unscoped`，不会伪装成局部可修复。

合法 JSON 若在 `structure`、`sections` 或其容器位置填入错误类型，主机现在先把提供方原始响应保存为独立、不可变的 `extraction-raw` 记录，再执行检查。非局部 schema 错误返回字段路径与预期类型，不继续遍历无效容器，也不授权局部补丁；`extraction-0` 保存原始响应、候选和诊断。若检查器发生意外异常，`extraction-0` 仍以 `checker.failed` 记录失败，不能生成草稿。历史运行没有 `extraction-raw` 时继续按原有读取方式处理；新记录读取时还会核对这两份不可变记录的原文和响应哈希。

DeepSeek 当前接入使用 Chat Completions。该接口的官方文档列出 `response_format={"type":"json_object"}`；其严格 schema 能力面向 beta 工具调用，Responses API 则另有 `json_schema` 输出格式。第一层固定记录 Chat Completions 实际使用的 `json_object`，提取与补丁 schema 作为提示材料，宿主仍独立执行所有本地检查。若其他配置曾请求严格 schema 而提供方拒绝后降级，本入口会记录并拒绝静默降级。相关文档：[JSON Output](https://api-docs.deepseek.com/guides/json_mode/)、[Chat Completions API](https://api-docs.deepseek.com/api/create-chat-completion/)、[Tool Calls](https://api-docs.deepseek.com/guides/tool_calls/)。

## 可复现验收

冻结的 2026-09-24 原始响应及请求仍在 `artifacts/layer1-handoff-20260924/`；离线回放脚本核对这些响应与回归夹具的哈希，再生成诊断和首轮修正上下文。离线回放不调用模型。回归测试中用于证明主机可接受安全补丁的补丁是**分析者构造的测试数据**，不计作模型自动成功。两份离线回放分别位于 `artifacts/layer1-source-repair-20260925/offline-totp-v2/` 和 `offline-dpop-v2/`。

| 冻结原始响应 | JSON 合法 | 首次结构通过 | 原始未映射陈述 | 回放调用 | 自动修正结论 |
| --- | --- | --- | ---: | ---: | --- |
| TOTP | 是 | 否：缺消息 ID、状态 ID | 12 | 0 | 未调用模型；分析者补丁仅作单元回归 |
| DPoP | 是 | 否：缺消息 ID、nonce 数据误作密钥 | 1 | 0 | 未调用模型；分析者补丁仅作单元回归 |

使用相同冻结原文的实际调用均设置单次运行最多 3 次模型调用。保留了失败轮次，不挑选成功样本覆盖失败样本。TOTP 的最新实测 `live-totp-v4/`：首次 schema 通过但有 2 个结构冲突、7 条未映射陈述；一次自动补丁后结构冲突为 0，生成未确认草稿，共 2 次调用、24.61 秒，补丁越界 0。该草稿仍有 7 条未映射陈述，另有 1 条存储机制待审，来源语义审核未通过。DPoP 的最新实测 `live-dpop-v5/`：首次 schema 未通过，结构检查发现 44 个冲突，其中大量陈述被模型标为“已映射”却没有事实；未映射陈述自报 0，不能当作覆盖成功。两轮自动补丁仍未通过，共 3 次调用、32.48 秒。此前 `live-dpop-v4/` 还出现过响应末尾多一个括号的 JSON 错误，完整原始响应和失败原因都保留。新加的非局部诊断分类会对 `live-dpop-v5` 这类大量“已映射却无事实”的候选快速失败；此改进已有本地回归，但**没有把历史真实运行追溯改写为成功**。本轮研发保留的各次实测合计 19 次提供方调用，详见 `artifacts/layer1-source-repair-20260925/acceptance-summary.json` 的逐次分账。

运行方式（先在进程环境中配置 `DEEPSEEK_API_KEY`，不要写入命令文件或报告）：

```powershell
python tools/evaluation/replay_layer1_v23_source_repair.py --case totp --output-dir <new-output-dir>
python tools/evaluation/replay_layer1_v23_source_repair.py --case dpop --output-dir <new-output-dir>
python tools/evaluation/run_rfc_v21_observed_extraction.py --case rfc6238_fragment --outline-format structured_v2_3 --output-dir <new-output-dir> --execute
python tools/evaluation/run_rfc_v21_observed_extraction.py --case rfc9449_fragment --outline-format structured_v2_3 --output-dir <new-output-dir> --execute
```

验收结论必须逐项表述：合法 JSON 只是格式条件；schema、对象引用和跨模块检查给出结构一致性；引用位置和哈希给出来源可追溯性；独立审核才可能判定语义保真；本流程没有执行安全验证。原始记录可读取且不可覆盖，未确认草稿不能作为第二层正确输入。
