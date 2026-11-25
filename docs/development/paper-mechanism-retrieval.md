# 论文机制检索与完整单元上下文

Linux GPU 部署包通过 `deploy/linux4090/prepare_paper_rag.py` 装载同一论文集合与
机制索引。默认文件 BM25；`deploy.sh rag --context-unit mechanism --mode bm25_only`
可选择机制模式。神经/混合模式在目标平台重新构建原文窗口，配置与编码器路径使用
包内相对路径。切换前停止服务，实际检索检查通过后才发布新指针。来源、任务隔离和
上下文准入沿用本模块规则。完整命令见 [部署说明](../../deploy/linux4090/README.txt)。

论文通道新增宿主配置 `context_unit: mechanism`，默认仍为 `file`。两种模式均保留
`bm25_only`、`neural_only`、`hybrid`。图扩展关闭，RRF k=60、等权 1、每路 40 个
候选是未调优基线，不是最优参数。实现与结果的冻结证据见
[本轮产物](../../artifacts/module-improvement-rag-mechanism-20261019-192557/)。

## 表示与范围

`paper_mechanism_units.py` 复用现有 `structural_units`、表面检查和规则接口提取。
每个规则作为一个锚点，保留其同一父来源内的声明、限制、状态生产者，以及相关
引理事件接口的生产规则。所有可能生产者都会记录；最多展开 64 个依赖单元。
临近连续注释的每一行保留为低权威来源数据，包括反例的错误原因。只根据可观察调用和事实接口生成摘要，不认证
签名、注册、挑战响应或认证机制正确。

记录包含父文件及版本来源、原文字节摘要、Unicode 字符与行位置、结构单元、
规则前提/事件/结论、可能生产边、参数原文、未解析项、检查级别和待定条件。
源规则之间同名变量不视为同一角色、密钥或会话。所有实际目标参数绑定保持待定，
不会把源规则名称推断为可信宿主参数。

必要状态生产者缺失、线性/持久模式冲突、残缺单元、超出展开边界、未闭合限制
事件接口以及预处理/跨文件依赖会显式阻断完整打包。没有规则的 SAPIC/其他语言
来源报告不支持或无锚点。自定义等式的语义和一般密码适用性未被验证。

`bounded_symbol_closure` 仅表示上述受限符号依赖检查没有未解析项。它不表示
实际参数可统一、局部可推导、完整机制语义、编译、非空执行或协议安全。
这些检查在记录中分别标为未执行或未验证。全部论文内容继续为
`explanation_only`，采用资格没有提升。

## 索引与神经通道

`paper_mechanisms.py` 使用独立不可变目录，SQLite 绑定父文件、结构单元、机制与
FTS 投影。构建逐父文件事务提交至 `.building`；仅输入和完整提取合同一致允许
恢复。失败保留原因、不保留完成 manifest；最终重新对照原文/FTS/ID 后才重命名
为发布目录。加载时重新核验合同、摘要、行映射和来源，不接受重算摘要后的正文
或位置替换。父文件完整原文与许可证仍由原论文集合保存。

`knowledge_base/paper_artifacts/<批次>/*.building/` 是生产器拥有的本地恢复检查点，
不属于源码清单或已发布索引。Git 忽略未跟踪的检查点，发布清单拒绝强制跟踪或
清单中伪装的同类路径；已发布目录仍走原摘要、大小和来源检查。此边界不删除
失败数据，也不把构建失败认定为验证成功。

读回核验逐行比较全部记录和 FTS 投影，避免同时保留整库的第二份解析副本。
单个实例的查询/组装与关闭串行，关闭等待在途操作后释放来源映射和窗口缓存。
这会限制同一实例的并行吞吐；没有容量实测时不声明生产性能。重型离线编码、
索引核验和提供器传输验证应按可用内存串行安排。

神经检索复用已发布论文索引中完全相同的原文窗口和完整编码合同，不重新编码
摘要，也不修改旧向量。机制合同另行版本化，绑定提取实现、来源、依赖单元和
聚合方法。查询沿用原编码器及长查询聚合；机制得分取与必要单元重叠窗口的最佳
余弦值。窗口可能包含临近非机制文本，最佳窗口偏差及条件稀释仍待评测。
窗口映射缓存只绑定一个不可变机制/神经发布组，不缓存任务、政策或查询分数。

默认 BM25 使用完整单元文本和来源身份。`mechanism_bm25_projection: summary`
是显式诊断消融，使用结构观察摘要和来源身份。多个窗口、锚点或别名对应同一
父来源和必要单元闭包时，每通道只计一次票，并保留等价锚点 ID。

## 组装与正式生成

诊断上下文按完整机制选择；共享单元只发送一次，每个机制保留其所需、实际包含
和共享引用的单元 ID。预算不足时移除整个机制并记录原因，不截断规则或依赖。
成本包括正文和来源/共享引用标记，采用现有词法估算；它不是生成模型精确 token，
误差上界未知。JSON 元数据成本与正文成本应分开解释。
完整单元 ID、父摘要和原文摘要保留在结构化记录中；正文只重复精确字符区间，
避免长摘要标记占据多数正文预算。canonical 的 `unit_spans` 与 `required_unit_ids`
逐项对齐，并绑定行内父来源摘要；来源身份和位置没有通过压缩标记丢弃。

canonical 继续执行来源和任务隔离、现有适用条件检查、排序和上下文组装。
机制在宿主来源图中派生自原父文件，父来源排除会传播；已有宿主父来源摘要的
别名也不能绕过反例/排除。缺失依赖的机制不进入 canonical。候选打包最多
24,000 正文字符/6,000 估算 token，每父文件一个机制；之后仍受原公开目录重排、
数量和 60,000 序列化字符预算约束。每父文件一个机制避免正式上下文重复携带
相同来源依赖，跨机制共享引用优化目前用于诊断上下文。

初始、重试、修复分别绑定当前需求、候选、阶段、来源、机制和检索包摘要；最终
准备的机制 ID 另行记录。该轨迹摘要随原调用证据发送。关闭、压制、atomic_only、
冻结 benchmark 或任何家族排除不注入论文机制。准备、真实传输、模型采用与
安全收益分别记录；本地固定响应 HTTP 只验证传输，不能证明生成收益。

## 构建、审查和回退

以下命令均从仓库根目录运行，输出必须选择新目录：

```powershell
.\.venv\Scripts\python.exe -X utf8 tools/rag/manage_paper_mechanisms.py plan --output knowledge_base/paper_artifacts/NEW-MECHANISMS/index
.\.venv\Scripts\python.exe -X utf8 tools/rag/manage_paper_mechanisms.py build --output knowledge_base/paper_artifacts/NEW-MECHANISMS/index
# 仅同一未完成目录、相同输入和合同允许 --resume；旧失败版本不得改合同复用。
.\.venv\Scripts\python.exe -X utf8 tools/rag/manage_paper_mechanisms.py build --output knowledge_base/paper_artifacts/NEW-MECHANISMS/index --resume
.\.venv-vector\Scripts\python.exe -X utf8 tools/rag/manage_paper_mechanisms.py stage --index knowledge_base/paper_artifacts/NEW-MECHANISMS/index --base-config PATH-TO-REVIEWED-PAPER-CONFIG.json --output artifacts/NEW-REVIEW/staged
.\.venv-vector\Scripts\python.exe -X utf8 tools/rag/manage_paper_mechanisms.py query --config artifacts/NEW-REVIEW/staged/mechanism-hybrid.json --query "signature verification state Commit"
```

纯稀疏查询使用核心环境；神经/混合使用已有向量环境和缓存，不自动下载。`stage`
形成文件/机制模式配置、显式摘要消融、实际查询探针和完整依赖摘要清单，不激活
实际服务。显式神经或机制请求缺少资源、合同不匹配或索引损坏时失败。

审查及获得授权后，服务所有者可以为新进程设置 `SYLPH_TR_PAPER_RAG_CONFIG`。
回退使用匹配的 `file-bm25_only.json`，或移除覆盖变量恢复原 `runtime.json`，重新
校验并由服务所有者安排重启。运行中的指针变化会被拒绝。原神经和新机制索引
保留，不修改当前全库 C 发布，不宣称旧 C 合同问题已解决。

离线对照入口为 `tools/rag/evaluate_paper_mechanisms.py`。先冻结案例与预算，再按
同一原始查询比较文件、机制和结构摘要消融。来源名称命中与结构锚点覆盖分别
报告；没有独立机制标注时，语义相关性和引用蕴含保持未验证。代理构造的困难
样本只属于开发/对抗数据。不得将这些结果用于独立盲测或真实生成收益结论。
每个检索条件在独立子进程中串行执行，初始化状态及每个查询的开始/结果分别
落盘；原生退出后的在途查询记为中断，未开始的查询保留为未执行，分母不删除。
父进程默认为每个条件施加 300 秒墙钟上限，超时终止自己的工作进程并保留超时
分母；可显式设置 `--condition-timeout-seconds`，对照组必须使用同一上限。
