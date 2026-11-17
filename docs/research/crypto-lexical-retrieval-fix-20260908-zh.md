# 密码术语与中文词法检索修复（2026-09-08）

## 范围与结论

本轮只修改当前 canonical retrieval/search 使用的内存词法分析、排名证据版本与直接验证边界。不修改协议语义、生成 DSL、性质、信任根、严格验收、模型、证明缓存或冻结实验。不扩库、不安装依赖、不调用 LLM/Tamarin、不启动或切换服务。

已确认的根因是旧正则要求至少三个字符的英文词，并把连续中文整体取作一个 token。实际旧结果 `tokens("DH pk sk A B") == []`。这造成真实检索信号消失，而不只是 UI 显示问题。

## 修改

| 文件 | 本轮职责 |
|---|---|
| `src/sylph_tr/rag/crypto_lexical.py`（新） | 共用的确定性文本投影、短术语、中文术语与双字片段、标识符分析 |
| `src/sylph_tr/rag/ranking.py` | 默认 BM25/RRF 接入新分析器；旧 overlap 明确保留原算法；记录分析器及投影身份 |
| `src/sylph_tr/generation/semantic_action_rag.py` | 仅对新 BM25 排名使用 ranking/2.0；不重写旧检索 packet 格式 |
| `src/sylph_tr/generation/retrieval_search.py` | 当前上下文检查集合模式、版本和分析器身份，拒绝缺失/错配的新排名身份 |
| `tests/test_crypto_lexical_analyzer.py`（新） | 分词、投影、复合标识符、版本防降级等回归 |
| `tests/test_crypto_lexical_retrieval_quality.py`（新） | 16 个手写公开短文档、18 条固定 gold 查询及密码操作混淆负对照 |
| `tools/testing/run_test_group.py` | 注册上述两个新模块以及直接相关的 `test_unified_retrieval_ranking`，不批量处理历史测试积欠 |

核心行为：

- `DH pk sk A B` 的主词项为 `dh / pk / sk`；`A / B` 留在大小写敏感、低权重的标识符通道。`pk_A` 与 `pk_a` 的后缀也保留区别。这只是检索特征，不是密钥所有权证明。
- `验证签名并绑定身份` 的主词项包含 `验证 / 签名 / 绑定 / 身份`，另保留句内双字片段作为较弱召回信号，不再要求整句字面相同。
- 复合英文名保留完整形式并拆分 underscore、hyphen、CamelCase；不把 sign 与 verify、pk 与 sk、MAC 与 hash 合并为同义词。
- 查询和文档经过同一分析器。结构化数据仅选择明确的公开语义字符串字段，不序列化全部 JSON 键名来检索。保留实际 v4 契约的 signer/owner/message_type/values 等字段；忽略 source_hash、schema_version、proof_report、控制元数据和未知容器。
- BM25 常数仍为 k1=1.2、b=0.75，统计范围仍仅限已过滤的公开候选子集。RRF 保留 overlap=1、BM25=2，新增双字片段=0.25、标识符=0.1，offset=60。权重预先固定，未根据测量结果调参。
- 四类通道均可审计；非正分数不贡献 RRF。零分候选仍按原约定稳定排列，不能把这种排列的偶然命中算作词法命中。

## 历史兼容与信任边界

默认 BM25 使用 `public-subset-ranking/2.0`、`semantic-action-ranking/2.0` 和 `crypto-lexical-analyzer/1.0`，记录配置哈希、分析后的查询及文档哈希。原始内容哈希仍绑定完整输入；即使元数据不参与排名，它的变化仍改变原始身份。

`mode="overlap"`、原兼容 wrapper、旧 packet 中的整数 score 仍使用旧正则和旧含义。现有固定历史 packet 哈希测试继续保留。不能把旧整数 score 当作新 RRF 分数；新分数在 ranking 记录中。

未修改历史文件或证书来迁就新源码。旧 BM25 的 1.0 记录不能作为当前 2.0 分析结果复用；应从受信公开输入重新排名，而不是改版本标签。明确选择旧 overlap 的兼容行为仍保留，不因此获得任何认证资格。

内容和配置摘要不是签名，也不证明来源可信。原有主机 provenance/benchmark 排除在排名前执行；文本字段白名单只是相关性控制，不代替隔离策略或验收。

## 失败复现与回归证据

证据目录：`artifacts/crypto-lexical-retrieval-20260908/`。每次测试使用独立临时目录，日志和 JUnit 输出不覆盖前次运行。runner 禁止隐藏答案文件打开、外部连接和子进程启动；这是本次进程级保护，不是整个文件系统未被其他进程访问的证明。

- 首次修复前：`red-c1d8be8f`，25 failed / 40 passed，包含短词丢失、中文失配、缺少分析器等失败。
- 首次修改后：`first-green-f8e0b91c`，65 passed。
- 第一轮跨入口回归：`regression-b1803f0d`，174 passed。
- 独立审查发现复合标识符大小写遗漏：`compound-red-214a55ed`，1 failed / 19 passed；随后修复。
- 独立审查发现四个真实契约字段被投影遗漏：`projection-red-104876f8`，1 failed；随后修复。
- 最终回归：`final-5921c96c`，176 passed，耗时 106.39 秒，退出码 0，保护规则记录的禁止访问尝试为 0。对应 JSON/log/XML 已保存；此轮覆盖最后两项边界修复。

专项回归覆盖 RAG 开/关、生成、重试、局部与跨层修复、候选上下文绑定、benchmark 排除、旧 packet 哈希不变、前端以外的实际 provider 请求构造及原子指导发送。接口测试使用固定响应与证明替身；不是付费模型调用，也不证明生成能力或密码学安全。

## 固定公开词法测量

18 条 gold 查询由独立实现者在主实现前写定，质量夹具源码与 before 副本逐字节一致。全部文档为公开手写短文本，ID 无语义；不含协议正确计划、参考模型、隐藏性质或真实 catalog。比较原 ranking.py 实际源码快照与最终新源码；非只引用脏工作区的 HEAD。

| 指标 | 修复前 | 最终修复后 |
|---|---:|---:|
| 首位命中且 gold 分数 > 0 | 9/18 | 18/18 |
| 前五命中且 gold 分数 > 0 | 9/18 | 18/18 |
| gold 正分数条件下的 MRR | 0.5000 | 1.0000 |
| 所有候选均为零分的查询 | 9/18 | 0/18 |
| 未剔除偶然零分排列的原始 Recall@1 | 10/18 | 18/18 |
| 原始 Recall@5 | 14/18 | 18/18 |
| 原始 MRR | 0.6705 | 1.0000 |

最终逐查询排名、源码哈希和分析器身份见 `final-lexical-metrics.json`。较早的 `lexical-metrics.json` 保留为中间记录，不覆盖。

这些数字仅说明本次针对的词法缺陷在固定小夹具上得到修复。不能据此声称通用检索准确率 100%、真实协议任务成功率提升，或跨语言语义理解已经实现。

## 未覆盖与不变部分

- 中文词典有限；词典外文本只有双字回退，不能理解否定、逻辑蕴含、所有权、攻击因果或执行前提。繁体、罕见汉字和新领域缩写不保证覆盖。
- 短词只使用受控列表，FS/OT/RO 等仍不在名单内。单字母通道也不能自动判断一个字母究竟是变量还是自然语言词。
- 没有跨语言近义词扩展；例如只写 `pk` 的查询不保证召回只写 `public key` 且无其他共同信号的文档。质量夹具包含中英共现文本，不等于解决跨语言语义检索。
- 自然语言安全意图、完整动作可执行性和性质真实性仍交给原来的类型、语义、证明与受信审核链。本轮没有证明新的端到端 refinement。
- 没有重建旧向量索引、修改旧独立检索器或静默替换冻结实验的分词方式。
- 新排名身份改变当前候选选择顺序；历史对比不得忽略版本差异。本轮不重新评分旧实验。
- 已注册本轮测试；测试清单检查仍因 104 个历史未分组模块退出 1，该积欠未在此任务中整体修复。专项通过不表示整个项目 CI 全绿。
- 未重启、停止或切换 3000/8788 或其他常驻服务；本轮验证的是新进程加载的新源码，不能保证现有常驻进程已加载。

## 复现与版本

在项目根目录执行（仅离线专项）：

```powershell
python -B artifacts/crypto-lexical-retrieval-20260908/verify.py replay tests/test_crypto_lexical_analyzer.py tests/test_crypto_lexical_retrieval_quality.py tests/test_unified_retrieval_ranking.py tests/test_retrieval_search_context.py tests/test_retrieval_search_server.py tests/test_retrieval_search_cross_layer.py tests/test_search_retrieval_guidance.py tests/test_semantic_action_rag.py tests/test_benchmark_rag_isolation.py tests/test_paired_generation_entry.py tests/test_sketch_guidance_delivery.py
```

测量命令为 `python -B artifacts/crypto-lexical-retrieval-20260908/measure.py final-lexical-metrics`；为防覆盖，已有结果时会明确拒绝。需重测时在新的独立证据目录准备脚本与 before 副本，并使用空的新输出名；不修改本轮结果或 gold。

Git HEAD 为 `40542017b67da64916caa342f77213570c0f45e4`，开始时工作区已非干净，未提交或重置。`final-source-manifest.json` 保存明确列出的相关源码哈希、before 快照哈希、完成时 Git 状态和测试清单检查输出；`source-manifest.json` 保留为报告补入最终结果之前的中间清单。不做全目录内容哈希扫描。这是本轮变更的审计清单，不是整个依赖环境的完整封存。
