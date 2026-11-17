# 六模块解译语言关系接入实施书

日期：2026-09-30。执行对象：在 Sylph TR 仓库工作的 GPT-6.1 编码代理。任务范围：第一层英文协议原文的解译、检查、审核和交接接口。

本实施书要把条件、先后顺序、要求强度、否定、例外与范围从原文中明确记录，再检查六模块候选是否保留这些关系。第一阶段产物是可追溯的语言关系记录和诊断，不是语义正确证书。实施按小步提交，每一步都能独立回放并保持旧运行可读。

## 当前起点与目标

现有第一层已经有六模块对象表、来源目录、结构检查、来源一致性筛查、人工审核状态机、局部修正和交接哈希。可直接复用的入口包括：

| 现有职责 | 代码入口 | 接入方式 |
| --- | --- | --- |
| 英文原文分段和提取合同 | [layer1_extraction.py](../../src/sylph_tr/requirements/layer1_extraction.py)、[layer1_source_versions.py](../../src/sylph_tr/requirements/layer1_source_versions.py) | 保留原文及来源版本哈希，以现有句段 ID 为锚点。 |
| 六模块结构和对象类型 | [layer1_schema.py](../../src/sylph_tr/requirements/layer1_schema.py)、[object_registry.py](../../src/sylph_tr/requirements/object_registry.py) | 把语言关系指向已声明的对象和事实；不依名称相似度自动合并。 |
| 来源核对和人工审核 | [source_agreement.py](../../src/sylph_tr/requirements/source_agreement.py)、[source_review.py](../../src/sylph_tr/requirements/source_review.py) | 把语言关系差异作为待复核疑点；审核者确认后才可能授权语义修订。 |
| 现有陈述检查 | [statement_semantics.py](../../src/sylph_tr/requirements/statement_semantics.py) | 复用陈述与来源的映射；新增独立关系核对器，避免改变旧报告合同和哈希。 |
| 补丁影响范围 | [layer1_dependencies.py](../../src/sylph_tr/requirements/layer1_dependencies.py)、[layer1_source_repair.py](../../src/sylph_tr/requirements/layer1_source_repair.py) | 引用其对象及事实依赖；需要条件或顺序修订时一并检查关联事实。 |
| 保存草稿与正式交接 | [runtime_clarification.py](../../src/sylph_tr/runtime/api/runtime_clarification.py)、[layer1_bundle.py](../../src/sylph_tr/requirements/layer1_bundle.py) | 先在只读预览中呈现关系；正式启用时另存版本化侧记录，不向旧封闭 schema 塞入未知字段。 |

目前的条件、例外与顺序主要存在于 when、exceptions、repeat_condition、branch 等文本字段及少量已有关系中。现有陈述检查会提示需要审核，但不能仅凭词法命中判定条件已经忠实保留。[八协议语言分析](protocol-language-analysis-20260930.md)给出 22 类候选模板；它们尚未进入生产解译环路。[跨协议实验](layer1-cross-protocol-experiment-20260930.md)中的 32 次预定试次，首次完整机械检查通过 3 次，修正后通过 5 次，仅有 1 份待确认草稿。两份材料都不能充当独立语义金标准。

目标是让每一条重要原文要求至少拥有一项独立于六模块候选的来源记录，明确其关系类型、两个或多个作用对象、方向、作用范围和证据。系统能指出“某项条件没有映射”“先后方向相反”“许可被升级成义务”等可审核问题，并在无法确定时留下未知。只有来源解释审核与任务充分性审核完成后，才允许把相关关系用于正式交接。

## 采用哪些研究成果

| 研究资源 | 本项目直接采用的部分 | 使用边界 |
| --- | --- | --- |
| [PDTB-3 标注手册](https://catalog.ldc.upenn.edu/docs/LDC2019T05/PDTB3-Annotation-Manual.pdf) | Condition、Negative Condition、Temporal Precedence/Succession、Purpose、Exception、Conjunction/Disjunction 等关系分类，以及 Arg1/Arg2 方向与来源片段标注方式。 | 标签是候选关系类别，不自动证明原文含义；完整语料由 [LDC 按其协议分发](https://catalog.ldc.upenn.edu/LDC2019T05)，首期无需引入项目依赖。 |
| [TimeML 规范](https://timeml.github.io/timeMLdocs/TimeML_1.2.1a.html) | 事件 ID、时间表达、BEFORE、AFTER、SIMULTANEOUS、INCLUDES 等事件关系思想。 | 保留协议额外需要的“验证成功后”“直到失败恢复”等前提；TimeML 原标签不能替代安全语义。 |
| [条件句语义综述](https://mit.edu/fintel/fintel-2011-hsk-conditionals.pdf) | 分开处理 if、only if、unless 以及条件句和情态的组合。 | 具体协议句仍需依据上下文定向；不得只看连接词反转条件。 |
| [MoVerb](https://github.com/minnesotanlp/moverb)、[Tarsqi Toolkit](https://github.com/tarsqi/ttk) | 可作情态和时序抽取的离线对照实验。 | 前者语料偏一般会话，后者主要面向新闻；完成本项目英文协议盲测以前，不进入必需运行路径。 |

PDTB 和 TimeML 用于设计表示合同；不直接复用一般文本上的准确率。RFC 规范词的特殊语义应另外依据 [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174.html) 判定：大写关键词有定义的规范含义，普通小写单词仍需看上下文。

## 版本化输出合同

新增独立的“语言关系记录 1.0”，建议放在 docs/contracts/layer1-language-relations-1.0.schema.json。它以原文为输入形成，不能通过把六模块候选反向改写来生成。结构至少包含：

| 单元 | 必须保存的字段 |
| --- | --- |
| 来源陈述 | 稳定 statement_id、source_document_id、source_kind、源段 ID、精确起止偏移、原文字面、父列表/字段/脚注 ID、source_sha256 或 source_version_sha256。 |
| 事件 | event_id、动词原文、actor、动作对象、输入/输出、肯定或否定、完成/成功/失败标记；actor 未能由原文确定时为 unknown。 |
| 关系 | relation_id、type、左/右事件或子句 ID、方向、连接词与原文位置、条件树、适用范围、置信状态、待复核原因。 |
| 要求强度 | requirement_kind（obligation、prohibition、permission、recommendation、description、unknown）、关键词及大小写、所约束的事件 ID。 |
| 映射 | 对应的对象/事实/关系 ID、未映射原因、是否与已有候选相矛盾；不能把空映射解释成原文无要求。 |

首期关系集合限制在 conditional_trigger、necessary_condition、negative_condition、before、after、requires_success、exception、alternative、conjunction、purpose 和 scope_of。条件树支持 AND、OR、NOT、原文比较和事件引用。OR 默认按包容性处理，原文明确互斥时才记录互斥。source_kind 区分正式规范、补充原文、用户要求、建模选择和研究论文中的假设/结论；不能把目的说明或安全讨论自动转成已经发生的协议动作。

主机给新记录计算 canonical 内容哈希，并绑定原文或来源版本哈希、分段目录哈希、关系 schema 版本与提取器版本。候选核对报告另绑定 candidate_sha256、relation_record_sha256 和 checker_version。改变任何一项后，旧报告和旧审核失效；不得通过单纯重算哈希消除差异。已有 source_sha256、draft_sha256、answers_sha256、review_sha256、content_sha256 与 2.3 提取格式保持可读取。

示例：原文 “The server MAY accept the message only after successfully verifying the signature.” 应记录许可、服务器接受消息、签名验证成功，以及“接受需以验证成功为前提”；不得把“验证成功”推出“必须接受”，也不得把许可升级为义务。这是合同例子，不是对任何实际协议的认证结论。

## 分阶段编码任务

| 阶段 | GPT-6.1 要完成的改动 | 本阶段验收 |
| --- | --- | --- |
| 0. 冻结对照 | 固定现有 32 次运行的请求、首次响应、修正结果和指标；从已有八协议材料挑出按句段绑定的开发样本。新增未见协议族和文档风格作为最终盲测集，独立审阅者逐陈述标注关系和未知原因。 | 保存来源与代码哈希、样本清单、人工标注记录；开发样本与盲测源文件及协议族不重合，盲测答案不进入提示词。 |
| 1. 来源记录 | 新建 layer1_language_relations.py，接收现有原文/来源版本和 source_catalog。先生成含全部合格原文段的陈述台账与精确位置，再把 L01–L05、L08、L11–L13 的词法线索转为待核对关系提案。父列表和脚注必须可追溯。 | 同一句可有多个关系；未匹配段仍在台账中。换源、换分段、错位、重复 ID、越界偏移会被拒绝；离线运行不触发模型。 |
| 2. 语义定向 | 在语言关系记录中表示 if 与 only if 的方向、unless 的例外、AND/OR 组合、before/after 与成功前提，并加入量词范围和情态所作用的事件。无法消歧的 when、since、after、may、被动执行者保持 unknown/pending_review。 | 用合成最小对照测试方向、范围、否定和父列表继承；“before” 不等于“必须先成功”，“to prevent” 不等于安全保证。 |
| 3. 六模块核对 | 新建 layer1_language_alignment.py，按来源 statement_id/段 ID 比较关系记录与六模块事实，产生带原文位置、事实路径、当前解释、期望关系及待复核原因的诊断。引用类型、哈希和映射存在性由代码判定；语义差异由审核确定。 | 结构有效但条件遗漏时仍可保存草稿，同时展示疑点；模型疑点不能直接变成确定错误或修补权限。现有 statement_semantics/1.0 报告逐字节兼容。 |
| 4. 运行时接入 | 在 runtime_clarification.py 增加显式 off、shadow、assist 三种模式：off 保持旧行为；shadow 只保存版本化关系记录及核对报告；assist 在首次提取上下文中提供带来源位置的关系提案，并继续由主机验收。先在 GET 返回只读预览，随后接入持久运行记录。 | 相同冻结响应在 off/shadow 模式下形成同一旧候选与旧交接哈希；新副记录可独立验证与重放。任何新增模型调用单独记账并设置上限，不静默改变原两轮修复预算。 |
| 5. 审核与修订 | 让人工复核界面/接口接受 relation_id、具体依据和决定（确认错误、排除误报、仍不确定）。只有确认错误才按现有局部修正权限生成候选补丁；条件树或事件关系变动要对依赖图中的引用事实做原子影响检查，并重新完整检查。 | 模型自报“确认”无效；只修错 ID 不授权删整条操作；无原文依据不新增消息、状态、密钥或信任；旧候选与原始响应持续可读。 |
| 6. 交接与实验 | 正式启用 assist 后，主机按任务相关性和审核结果决定交接；新增与旧 bundle.content_sha256 绑定的语言关系交接清单，供后续消费方显式校验。运行离线冻结回放、同源有预算线上运行和未见协议盲测。 | 来源条件仍未决且影响当前任务时返回 information_needed/unsupported；不能输出“已审核正确输入”。正式报告分别列出结构、来源可追溯、逐陈述语义保真和安全验证。 |

建议新增的最小文件为 docs/contracts/layer1-language-relations-1.0.schema.json、src/sylph_tr/requirements/layer1_language_relations.py、src/sylph_tr/requirements/layer1_language_alignment.py、tools/evaluation/verify_layer1_language_relations.py，以及对应的 tests/unit/ 和 tests/integration/ 用例。只有阶段 4 起才修改运行入口；只有阶段 6 起才增加正式交接清单。复用现有原文目录和哈希函数，不建立第二套无关 ID 体系。

## 必须覆盖的回归例子

1. if C, MUST A；A only if C；unless C, MUST A：方向与要求强度均不同。
2. A before B；A after B；only after successful A may B；“检查可任意顺序”：时间顺序、成功前提、无顺序要求分别记录。
3. MAY/SHOULD/MUST/MUST NOT 与普通英语小写 may/can；否定的是执行、义务还是条件，分别定位作用域。
4. 父句“服务器必须做以下检查”加多项子项、子项的条件限定、跨句 these checks 和列表后续例外。
5. 同一角色的有证据别名、不同作用域的同名对象；TOTP 的每个 prover、DPoP 的上下文与时间窗口以及其他协议的范围表达。
6. 候选字段形式正确但丢掉原文限定，来源记录需生成待审核差异；模型误报不得触发自动修订。
7. 来源文档、分段目录、候选、审核记录或关系 schema 变更后，旧核对及旧补丁应失效；历史交接仍可读取。
8. 多文档输入中，补充原文、用户要求和建模选择必须保持不同来源类别；研究论文中的攻击假设不得默认为协议正文。

## 度量、停止条件和交付

每阶段交付代码差异、版本合同、真实和合成样本、回归结果及迁移说明。评价至少同时报告：句段台账覆盖率、人工标注关系的精确率/召回率（按类型与方向）、条件/否定/情态/范围保留率、未映射重要陈述、错误新增事实、误报导致的越界补丁、首次与修正后结构通过率、模型调用次数与耗时。结构通过、引用可追溯、语义审核通过、安全证明分别统计。

阶段 0 先冻结分母和标注规则。阶段 1–3 如果丢失原文片段、关系方向或来源哈希，就停止进入运行时接入；阶段 4–5 如果旧格式回归失败、越界补丁能提交或模型疑点可自行变成“确认错误”，就回退到 shadow；阶段 6 若盲测对重要条件仍有未经审核的遗漏，就不得宣称通用正确性。即使全部机械测试通过，也只能报告对应的机械能力。原八协议已参与方法设计，不能用它们冒充未见协议。

执行时按“一个阶段、一组针对性测试、一份复核记录”的粒度推进。开始每阶段前重新检查工作区未提交文件，只修改该阶段约定范围；先写能暴露目标错误的测试，再实现和回归。完成阶段后保存实际运行命令、退出状态、测试数、样本哈希与所改文件清单，不把历史测试记录当作本阶段验证。任何影响现有调用次数、bundle 合同或人工审核权限的变更，都须在该阶段说明其兼容处理与效果数据。

本实施书只安排接入工作；代码实现、独立来源标注和未见协议实验均未因写成计划而完成。
