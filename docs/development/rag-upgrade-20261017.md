# RAG 编码、公开参考与部署合同（2026-10-17）

后续密码学准入修复与新发布合同见 [RAG 修复记录](rag-remediation-20261017.md)。
本文保留前一阶段的实验条件；其中数量、发布指针和结果不自动代表当前部署。

本轮修改覆盖编码表示、相关度与适用条件、完整上下文单元、生成入口和可复现部署。
检索建议、上游分析标签、来源授权和局部静态检查均不授予协议证明或严格接受权威。

## 编码与来源

冻结输入仍为 31,425 个代码块、2,658 个模型和 10 个性质模板。旧编码器实际采用
`min(model_max_length=512,max_length=128)`。实际 tokenizer 扫描发现代码块中
24,295 个编码输入超过 128 token；模型记录有 2,467 个，性质模板有 9 个。

新库采用完整父文档与短编码窗口。每个窗口由原文字符位置标识，按真实 tokenizer
限制切分，包含重叠并优先在完整行边界结束；重新编码检查每个窗口实际长度，保留最后
一个条件和结论。源文本范围是已分发的文本投影，不声称恢复了原始库本来没有保存的上游内容。

全部来源需要 279,706 个窗口；完全相同的窗口文本有 164,109 种。相同文本只编码一次，
父文档与窗口的多对多关联仍分别记录来源、权限和位置，查询在过滤后按父文档聚合。
实际构建以新库 manifest 的 `vector_count`、`window_count` 和校验回执为准。

编码合同包含 ONNX 权重 SHA、tokenizer/config/special-token 文件 SHA、实际最大长度、
pooling、归一化、投影版本、切分版本、窗口重叠、查询窗口聚合和父文档聚合策略。
查询采用相同合同。库和运行时合同不一致时阻断加载。当前构建只在同一合同内部复用
完全相同的窗口，不跨版本复用旧向量。源绑定验证会逐父文档比较固定输入，再逐窗口重建
位置、文本摘要、顺序及共享向量身份；它不独立证明每个浮点向量的计算过程。

```powershell
.\.venv-vector\Scripts\python.exe tools/rag/audit_encoding_coverage.py --model-cache knowledge_base/vector_store/model_cache --output .local/rag-audit.json
.\.venv-vector\Scripts\python.exe tools/rag/build_windowed_vector_store.py --model-cache knowledge_base/vector_store/model_cache --output .local/rag-release-next/vector --threads 4 --workers 3
.\.venv-vector\Scripts\python.exe tools/rag/validate_vector_store.py --root .local/rag-release-next/vector
```

始终选择新目录，保留冻结清单及历史索引。模型缓存文件不作就地修改。

## 排序和上下文

原始查询继续驱动模型、神经和义务通道；模型级稀疏通道在中文原句无命中时，只用现有中英词表补充查询，记录词表身份，不依赖性质模板。最多两个性质假设只补充其他稀疏召回。每个引擎对
同一候选只贡献一次，不把同一引擎的多个查询变体算成独立投票。性质模板具有独立的
稀疏/概念路由提示，输出说明其选择角色，不改写已公开的融合分数。

图扩展使用至多三个不同来源的种子，共享原有节点与路径预算。每条路径保留实际种子。
图分数整体缩放，保持路径顺序，并限制最强图贡献不超过最强直接召回分数；该规则是
工程上限，不是概率校准或最优权重声明。最终预算、去重、每模型和每来源限制继续在
图扩展之后执行。24 条开发题的最终上下文对照中，加入图扩展使 Recall@5 从 0.2083 降为
0.1667，耗时也更高。因此新发布配置默认关闭图扩展，控制台提供显式开关，命令行用
`--graph` 开启诊断；API 显式 `graph_enabled=true` 同样保留。没有据此提高图权重，
也不把这组开发数据用于盲测泛化声明。

代码上下文通过同来源、同摘要的完整单元和目录中的事实/action 依赖组装。包记录根块、
所含定义、相关引理接口、遗漏单元、未解符号、目标参数重绑定提示和成本。超预算移除
完整单元，根单元放不下则拒绝该候选。目录依赖检查不能称为完整 Tamarin 编译，包可能
仍为 `bounded_reference`，完整源码窗口本来存在的截断也不会被伪装成完整协议。

已核实旧块还会因缩进规则未被分开而混入下一条规则，且上游源码在当前分发包中并不齐全。
新的保守表面检查接受缩进声明，区分单元、混合块及片段；包保留完整条件、事件参数和结论的
机制摘要、缺失生产者及预算遗漏原因。公开目录只选择边界和分隔符可检查的有界单元，
记录父块内的精确字符范围；编码窗口的位置则明确相对于编码投影，不能冒充原源码行号。

## 公开知识与生成

全库 `/api/rag/retrieve` 仍是诊断入口。canonical 使用独立的宿主公开目录及任务来源策略，
先隔离来源、家族和衍生关系，再检查公开条件，最后排序。

新知识合同 `public-knowledge/2.0` 区分 `mechanism` 与 `explanation_only`。
已明确的密钥泄露及时间、普通/可恢复签名理论等冲突会排除；无法根据公开声明建立的条件
保留 pending。条件未知的 v2 mechanism 不进入生成候选。解释参考可保留，但不会获得
机制采用资格，也不会替目标建立密钥、身份、会话或状态绑定。

`build_public_rag_snapshot.py` 从已有治理库的 generation 来源授权投影有界完整短片段，
写出全部候选及排除原因。当前产生 57 条参考；它们标记为解释用途，未声称人工审核、
语义兼容审核或本机证明。来源授权本身不能使片段成为可执行机制。

```powershell
.\.venv\Scripts\python.exe tools/rag/build_public_rag_snapshot.py --output .local/rag-release-next/public
.\.venv\Scripts\python.exe tools/rag/build_public_rag_snapshot.py --output .local/rag-release-next/public --validate
```

初始、重试、修复和关闭检索使用同一宿主范围。已有实际 wire-request 回执继续绑定阶段、
候选、检索包和实际上下文摘要。`prepared` 不等于 `sent_to_provider`，传输完成也不证明
模型采纳了建议。健康检查额外显示 canonical 公开目录状态，不能以全库探针代替入模证据。

## 成组部署与回退

```powershell
.\.venv-vector\Scripts\python.exe tools/rag/manage_rag_release.py create --release .local/rag-release-next/release.json --vector-store .local/rag-release-next/vector --public-snapshot .local/rag-release-next/public --model-cache knowledge_base/vector_store/model_cache
.\.venv-vector\Scripts\python.exe tools/rag/manage_rag_release.py verify --release .local/rag-release-next/release.json
.\.venv-vector\Scripts\python.exe tools/rag/check_rag_runtime.py --release .local/rag-release-next/release.json --output .local/rag-release-next/readiness.json
.\.venv-vector\Scripts\python.exe tools/rag/manage_rag_release.py activate --release .local/rag-release-next/release.json
# 显式重启本地服务后加载新版本。
.\.venv-vector\Scripts\python.exe tools/rag/manage_rag_release.py rollback --release .local/rag-release-next/release.json
```

激活只原子更新 `.env` 中的 `SYLPH_TR_RAG_RELEASE` 指针，保留其他设置；回退恢复上一次
指针，若原来没有指针则恢复独立路径模式。清单绑定神经库、公开目录及关联的稀疏、模型、
治理和图产物。启动按 SHA 校验整组资源；查询检查已加载版本的文件状态，发现变化阻断并
要求重新加载。校验缓存容量为四个版本，神经查询缓存容量为八个查询，源上下文缓存为
三十二个来源，均绑定版本且有界。

公开策略同时登记参考的原始模型父节点与 `derived_from`，排除父模型会一并排除派生片段。
直接来源身份、来源摘要和父块范围都要回查既有治理与 SQLite，重算公开策略摘要不能
掩盖片段内容或来源被修改。

启动脚本新增 `-RuntimeProfile auto|core|vector`。auto 优先选择工作区已有的向量环境，
显式 `-Python` 优先级最高，不安装依赖。健康深检索探针按同一 corpus hash 缓存最多
60 秒；完整性校验没有被探针缓存替代。

## 评测及证据限制

`evaluate_rag_upgrade.py` 对最终返回上下文运行现有 24 条开发题，包含预算和去重后的
实际选择，可比较无图和有图。`--before-sources` 可在独立进程加载本轮保存的两个旧组件，
配合同一数据做组件对照。这是开发证据，不是对所有项目改动的完整源码复现。

`prepare_rag_holdout.py` 发现按协议家族、来源、近重复关系联合分组后，只剩两个连通组，
最大组包含 2,666/2,668 份文档。因此它输出阻断及分组映射，不强行切割来制造独立盲测。
真实泛化评测另需独立编写和标注的任务及冻结的隔离清单。

`run_generation_pilot.py` 默认只准备两个工程任务、三种当前支持的 canonical 条件：关闭
文本检索、原子提示和公开 BM25 参考。全库 Hybrid/Graph 不被冒充为 canonical 支持条件。
准备阶段检查实际请求消息与检索包绑定，不调用模型或证明器。

本轮经用户授权最多六次模型调用后，进行了两次 CLI 调用尝试：第一次连接超时，第二次
被停止。CLI 内部发生重连，实际采样尝试数无法独立确认，无成功候选。已新增执行前预算
能力检查；不能证明采样次数受限的提供方被阻断，不能仅靠外层循环次数声称满足预算。
失败与中断保留在六个计划条件的分母中，证据不作成功结果使用。

本机证明器预检仍报告硬地址空间限制未证明，真实证明调用为零。自然语言保真、非空执行
和安全目标证明保持未验证。测试替身、结构检查、向量覆盖和检索指标均不替代这些端点。

本轮具体构建、测试和实验结果见本机 `.local/rag-upgrade-20261017/`；可移植交付应重新
构建自己的清单和回执。文档中的计划规模不能代替实际 manifest。

## 本机本轮实测

证据目录：`.local/rag-upgrade-20261017/`；总报告为 `implementation-report.json`，模型尝试的审计摘要为 `generation-pilot-executed/summary-audited.json`。
硬件为 Intel Core i7-14700K（20 核 / 28 逻辑处理器），CPU 编码，FastEmbed 0.8.0。旧、新检索按同一份 24 题开发集及相同检索预算分别运行；它们不是独立盲测。

| 输入 | 父文档 | 旧编码超过 128 token | 新窗口 |
|---|---:|---:|---:|
| 代码块 | 31,425 | 24,295（77.31%） | 248,542 |
| 模型记录 | 2,658 | 2,467（92.81%） | 31,138 |
| 性质模板 | 10 | 9（90.00%） | 26 |

新库共 279,706 个窗口、164,109 个共享向量；逐源/逐窗口校验通过，有效长度上限 128，静默截断窗口为 0。构建耗时 2554.15 秒。FAISS 252,071,469 字节，SQLite 206,274,560 字节。

旧前缀编码遗漏 token：代码块 20,599,989、模型记录 2,978,579、性质模板 1,147。审计包含遗漏位置与文本摘要；结构单元计数按父块出现次数计算，可含重叠，不是唯一规则数量。

| 24 题最终上下文模式 | 旧 Recall@5 | 新 Recall@5 | 旧 MRR@5 | 新 MRR@5 | 旧／新中位秒 |
|---|---:|---:|---:|---:|---:|
| 仅稀疏 | 0.1875 | 0.1875 | 0.1285 | 0.1285 | 0.301／0.730 |
| Hybrid，无图 | 0.2083 | 0.2083 | 0.1597 | 0.1597 | 0.611／1.202 |
| Hybrid，显式启用图 | 0.2083 | 0.1667 | 0.1597 | 0.1458 | 2.962／3.655 |

每种模式均保留 24 题分母；实际检索失败数与既有禁止来源标注的命中数均为 0。新默认方案使用无图 Hybrid。相同模式下新方案耗时更高；默认开关带来的时间变化不能归因于向量编码本身。RRF 通道权重沿用既有值，本轮消除重复贡献，未完成独立盲测权重校准。
原有 10 条中文开发题：性质 Recall@1、MRR 及代码上下文覆盖均为 1.0；这些结果不衡量未知协议生成正确率。
窗口覆盖没有证明跨窗口参数绑定已被编码器捕获。当前 Recall@5 仍偏低，不能宣布检索质量问题已解决。

默认无图方案的 24 题共返回 43 个代码包：19 个目录依赖参考、24 个有界参考，记录了
6 次混合/破损单元及 182 次未解源单元依赖。对相关 13 份来源重新扫描完整的已分发父块后，
这些缺失依赖没有一项能从相同来源身份及相同摘要的父块中恢复（见 `dependency-recovery-audit.json`）。
因此没有用别名、近重复模型或不匹配来源补齐它们；这些包不具备机制采用资格。

部署指针已选择 `.local/rag-upgrade-20261017/release-final.json`（`bf549a82f18780378d8342a1ea7bec3ed16fb9d78cd6843d6fba5a58b9294381`），绑定新向量库和 `public-snapshot-v5`。57 条解释参考及 57 个父来源节点通过回查。实际执行了激活、回退、再次激活；回退后的 `.env` 与操作前逐字节相同。

新进程构造 2.592 秒；第一次全量 RAG 校验/探针 65.960 秒；缓存探针 0.012 秒。实际编码器查询、全库检索及公开目录均可用，默认图扩展实际观察为关闭。冷启动仍较慢；热路径数字不能替代冷启动成本。健康探针不授予实际入模或证明资格。

已加载的服务需要重启后读取新配置；可使用现有控制台启停脚本（先确认没有需要保留的运行中任务）：

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File tools/environment/stop_local_console.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File tools/environment/start_local_console.ps1 -RuntimeProfile vector
# 回退数据配置：
.\.venv\Scripts\python.exe tools/rag/manage_rag_release.py rollback --release .local/rag-upgrade-20261017/release-final.json
```

本轮实际测试结果：

- 正式 vector 组：14 模块、61 项通过，另 3 项 subtests 通过。
- 工程、部署、图预算、启动与 HTTP 回归：139 项通过。
- 适用条件、词法排序、来源隔离与提供方边界组：163 项通过。
- 修正过期目标 ID 夹具后，生成／重试／修复边界组合：52 项通过；原有安全目标保持原值。
- 父来源传播与隔离：64 项通过。
- 前端 TypeScript、变更文件 ESLint 通过；工作流测试 19 项通过。
- 分组清单覆盖检查、冻结分发资源校验通过。以上测试组有重叠，不累加成唯一测试总数。

真实生成实验：用户授权最多 6 次模型调用。启动了 2 次 CLI 进程尝试，1 次连接超时，1 次中断，另 4 个计划条件未执行；无成功候选。CLI 内部重连导致真实采样调用数、实际执行模型及费用均无法确认，不能把 2 次外层进程数当成模型调用上限合规证据。原报告的 `human_authorized_max_outer_calls` 是错误的预算解释，审计摘要已明确纠正；原始记录保留。现在执行前必须确认采样次数可被限制，执行日志也会先记入进行中状态，防止中断后误重跑。
最终 v5 公开目录的 6 个请求仅完成准备与绑定检查，没有真实模型交付结果；全库 Hybrid/Graph 仍不属于 canonical 支持的生成条件。

两个任务准备的上下文均为：关闭检索时 0 个原子提示／0 条公开参考，原子条件为
8／0，公开稀疏条件为 8／3。消息绑定检查均通过，无文档预算遗漏；这些数字只描述准备
的请求，不能记作已经发送给模型的知识。逐项摘要见 `generation-pilot-final-prepared-v3/context-summary.json`。
本机证明器因硬地址空间限制未获支持而未执行真实证明。真实候选的解析/编译、非空执行、语义保真、安全目标验证全部未验证。原始源码缺失与盲测连通组阻断也仍存在。
