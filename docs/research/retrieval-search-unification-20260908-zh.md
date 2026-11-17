# 检索与候选搜索统一：工程验收报告

日期：2026-09-08。范围：当前 canonical `semantic_action` 主链及其直接调用点。

## 结论

已完成这一主链的工程统一和离线接口验证：公开检索结果、实际发送给模型的指导、候选搜索的建议优先级、失败候选依赖和修复检索现在通过同一个主机生成的上下文关联。

这不是把“查找知识”和“搜索协议候选”合成一种算法：前者为后者提供有边界、可追踪的建议。检索和搜索都不能授予证明或严格接受资格。

最终专项回归：**224 passed，0 failed，1 skipped**。没有真实 LLM 调用，没有新 Tamarin 证明、证明缓存复用或旧证明输出重解析。生成能力改善尚未实测。

## 1. 实际修改

新增共享入口 `prepare_retrieval_search_context` / `search_with_retrieval_context`，复用现有需求环境、公开语料过滤、原子算子、签名目标和知识状态搜索。没有新建 DSL、协议库或成功判定路径。

| 部分 | 本轮作用 | 仍然不能做什么 |
|---|---|---|
| 公开检索与排名 | 主机隔离后，在允许子集上统计 BM25、词项重叠并做 weighted RRF；记录查询、内容、排名及入选 ID | 不使用全库统计或隐藏答案；相关性不等于语义正确 |
| 提示投影 | 同一上下文产生公开算子契约、依赖上下文和允许的跨族知识；记录实际交付哈希及省略项 | 不发送内部完整 search-root 哈希，不增加证明权威 |
| 签名算子搜索 | 只在原有动作余量、角色切换成本相同后使用算子建议排序 | 不跳过编译器，不放大预算、不删除候选、不固定完整协议 |
| Goal 知识搜索 | 只在原有消息数、字段数成本相同后使用建议排序 | 不改状态调度搜索；不保证每个任务都产生不同结果 |
| 修复及反例重搜 | 用当前失败计划的主机分析更新检索、提示和搜索记录 | 静态相关依赖不是已证明根因；timeout 不是攻击 |
| 重试与证明恢复 | 冻结 benchmark 策略不丢失；证明恢复保留历史审计 | 历史记录不能重新变为当前执行句柄、证明缓存或信任根 |

生产修改为 8 个文件（其中 2 个新增）：

- `benchmark/server.py`：当前主链接线、审计持久化、候选句柄及恢复。
- `generation/semantic_action_rag.py`：新排名入口，旧检索包保持原契约。
- `generation/retrieval_search.py`：新增共享上下文及搜索回执。
- `generation/signature_operator_search.py`、`signature_goal_search.py`、`knowledge_transfer_search.py`：可选建议优先级。
- `rag/ranking.py`：新增公共排名原语。
- `rag/hybrid.py`：仅复用三处 RRF 贡献计算，不把旧全库检索接入主链。

完整路径、精确字节哈希、修改前与修改后快照见 [source-manifest.json](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/artifacts/retrieval-search-unification-20260908/source-manifest.json)。另外新增 5 个测试文件。

## 2. 已连接的调用点

已覆盖公开需求生成、动作生成、签名 Goal/算子候选搜索、合法检查点重试、局部动作修复、全局计划修复、跨层需求修复、动作重新生成，以及绑定反例触发的下一候选搜索。

跨层需求修复原来复用最初的 `requirement_prompt`，依赖仍指向 initial 阶段，而调用台账可能指向 action 阶段。现在用失败计划重新建立 repair 上下文并覆盖旧指导，台账同步更新。

Direct signature Goal 仍保留已有的“RAG 必须关闭”入口限制；没有改变消融政策。该合法关闭路径的接口元数据现在和台账一致。纯 Goal 抽取没有收到协议设计指导，不将未发送的检索内容记作该次抽取上下文。

本轮 provider 边界验证截获的是实际生产消息构造后的请求体，但 URL transport 返回固定测试响应。并未接通外部 DeepSeek，也未执行 app 内模型。不同 provider 的真实服务可用性不是本轮结论。

## 3. 绑定、隔离和大小限制

- 上下文关联候选 ID、计划哈希、公开需求哈希、输入原文哈希、阶段与有效主机隔离策略；搜索回执另绑定实际搜索输入、约束、预算和输出。
- 两个候选可能检索出完全相同的文档，不能据此共用候选依赖。当前调用使用保留强引用的进程内句柄；相同字节的历史副本不是当前句柄。新执行会清空上一次的活跃句柄。
- 哈希用于一致性检查，不用于把任意调用者升级为可信签发者。这是主机进程内接口，不是对恶意 Python 调用者的密码学沙箱。
- 检索公开子集先过滤，再计算统计与排名。benchmark 重试使用冻结任务策略，不依赖后来改写的全局 manifest 或客户端自报排除项。
- RAG 关闭时：知识文档、算子指导、检索引导的搜索优先级均为空；主机已有的接口约束与公开依赖分析仍可存在，不伪装成删除了 Online 检查。
- 公开依赖分析不使用隐藏安全目标和完整安全 profile。先校验并提取公开需求，再在明确标记的 `public_interface_only_not_full_candidate_acceptance` 视图上分析。完整候选验收仍使用原始目标和 profile；没有删除实际安全目标。
- 新增指导片段限制为 60,000 字符，超出时省略整份公开文档并记录 ID。算子和依赖还有自身界限。**这是新增片段的字符界限，不是整份 LLM 请求或 token 上限。**
- 新共享检索查询不拼接原始证明文本、攻击文本、隐藏目标名或自由格式诊断。旧修复请求仍按原设计单独携带诊断/反例反馈；因此本轮不声称整个请求已满足隐藏反馈的完整信息流非干扰证明。

实际合成夹具中，RAG 关闭时生成/修复 user 消息分别为 6,428 / 17,108 字符；打开时为 34,481 / 45,161 字符（包含 17 条算子指导）。这是请求体测量，不是真实 token 使用或成本，也说明“接入指导”并不自动等于更紧凑。

## 4. 修改前失败与修改后验证

以下是独立测试命令，不合计为独立协议任务数量：

| 确认问题 | 修改前证据 | 最终覆盖 |
|---|---|---|
| 缺少共享上下文入口 | `context-red-5cd11e63`：6 fail | 上下文/关闭 RAG/输入绑定 |
| 缺少排名与建议搜索 API | `ranking-red-confirmed.xml`：13 fail；`search-red.xml`：18 fail | 公共子集排名、旧默认语义与同成本建议 |
| provider 生成、修复与搜索分离 | `server-red-boundary-ace312b7`：3 fail | 实际请求体、调用台账和搜索回执 |
| 反例重搜绕路及重算摘要后的排名矛盾 | `feedback-red-a5473d8a`：4 fail | 绑定反例触发、同预算、跨对象一致性 |
| 私有目标影响提示哈希、候选别名、过大文档 | `boundaries-red-3e9cee4b`：3 fail | 公共视图、独立句柄、确定性省略 |
| 额外排除族的策略身份不同步 | `extra-policy-red-5e3cabec`：1 fail | 有效策略身份一致 |
| 证明恢复丢失新增审计字段 | `resume-red-9156bc73`：1 fail | 保留历史数据但不重建执行句柄 |
| 跨层修复沿用 initial 指导 | `cross-red-1d2140ab`：2 fail | RAG 开/关均绑定当前失败计划 |
| 合法 Direct 关闭路径元数据台账不一致 | `ledger-red-valid-3b0a9350`：1 fail | 实际提示和台账对应 |

最终证据为 [accepted-source-1688380e.json](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/artifacts/retrieval-search-unification-20260908/accepted-source-1688380e.json) 及同名前缀的 log/XML：224 passed，1 skipped，进程内限制守卫的 `blocked_attempts=[]`。

跳过的是 `tests/test_sketch_guidance_schema.py` 模块：当前 Python 未安装独立 `jsonschema` 检查库。本轮没有安装依赖，也没有把跳过项写成通过。其余相关类型、编译、检索和搜索测试已运行。

额外行为基线：不提供优先级时，4 份 Goal/环境样例的完整搜索结果哈希在修改前后相同；旧 atomic-only 固定请求检索包哈希同样未变。它们是回归样例，不是对所有输入的等价证明。

测试设施曾出现 Windows 路径过长、不存在的测试 prover 路径、真实仓库 ReleaseIdentity 加载过大索引和首次误用 Direct+RAG=True 等失败。这些已经分别改为短独立临时目录、禁止执行的现存路径、隔离 repository_root、合法关闭配置；**这些设施或预期入口拒绝不是生产缺陷复现证据**。更早错误猜测旧排序的夹具也未计入上述确认表。

新测试使用真实需求展开、动作编译与候选搜索；证明结果、绑定反例及模型响应是明确的夹具。跨步骤缺失状态、错误签名密钥等诊断来自实际编译器。证明暂停恢复仅做确定性交错/编排模拟，不是新一轮真实 Tamarin 恢复实验。

## 5. 可检查的样例与复现

已保存 [生成与修复实际请求体（RAG 开，固定传输替身）](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/artifacts/retrieval-search-unification-20260908/examples/requests-rag-true-fixture-only.json)、对应 RAG 关闭文件，以及 [公开依赖上下文样例](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/artifacts/retrieval-search-unification-20260908/examples/dependency-context-fixture-only.json)。都是本轮公开合成测试数据，不含认证凭据或完整正确参考模型。

在项目根目录运行：

```powershell
python -B artifacts/retrieval-search-unification-20260908/verify.py reproduce tests/test_retrieval_search_context.py tests/test_retrieval_search_server.py tests/test_retrieval_search_cross_layer.py tests/test_unified_retrieval_ranking.py tests/test_search_retrieval_guidance.py tests/test_semantic_action_rag.py tests/test_benchmark_rag_isolation.py tests/test_paired_generation_entry.py tests/test_signature_goal_search.py tests/test_signature_operator_search.py tests/test_knowledge_transfer_search.py tests/test_knowledge_state_search.py tests/test_sketch_guidance.py tests/test_sketch_guidance_schema.py tests/test_verifier_conditioned_rag.py
```

runner 自动创建新的短临时目录和唯一日志，不使用用户模型/缓存；禁止 subprocess、非回环网络和读取指定隐藏答案文件。此进程内限制是测试防护，不是完整文件系统访问的形式化认证。

当前 Git HEAD 为 `40542017b67da64916caa342f77213570c0f45e4`，工作树包含此前用户修改。本轮没有提交、重置、清理、归档或修改冻结实验/旧证书。`changes-this-turn.patch` 相对于本轮开始时的工作树快照生成，不能把整个 HEAD diff 归于本轮。

源码清单只封存本轮 8 个生产文件和 5 个测试文件，并非完整依赖闭包或独立可分发的全仓库 release。需要当前工作树依赖才能复跑；不能仅凭这个 HEAD 宣称完全复现。

## 6. 未合并部分与停止边界

1. 旧全库 Hybrid/向量/GraphRAG 没有接入隐藏 benchmark。旧 `bm25_only` 可能在融合前仍使用向量查询扩展；本轮只抽取公共 RRF 算术，没有谎称清除该旧行为。
2. 旧 VC-RAG 的 Property AST 查询和后置排除不能等价替代本轮主机公开子集隔离，未直接接入。
3. 通用低层动作 beam repair、状态生命周期搜索等仍是各自语义域的工具，未强行改为同一候选空间。配对实验入口的冻结指导契约保持原样，未重新运行实验。
4. 相关性排名、同成本建议和静态依赖仍是启发式；没有新 Lean 定理或完整 Python→Tamarin refinement，没有证明其提高成功率、找全全部协议或具备根因定位能力。
5. 自然语言保真、完整性质证明、独立审核和严格接受沿用既有规则。测试夹具的 `verified` 字段不能替代这些证据。
6. 本轮没有启动、停止或重启现有服务。只读检查时 3000/8788 没有监听；**源码已更新，服务未切换，不能说 Web 在线已生效**。

本轮到工程验收为止。后续若评价生成收益，应另行在同模型、同预算下开展真实配对测试，保留失败和待保真审核状态，不从本报告的单元测试数量推断生成能力。
