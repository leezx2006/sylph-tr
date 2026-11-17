# 八协议英文原文的语言习惯与第一层解析设计

日期：2026-09-30。对象：先前跨协议实验中的TOTP、DPoP、SCRAM、EDHOC、OAuth Device Authorization、TLS1.3、KerberosV5和Sigfox论文建模案例。

这批来源适合支持“语言结构识别＋语义框架＋类型约束图”的第一层改进。共同问题是：协议的一项要求经常分散在父句、字段定义、条件、列表、公式及安全讨论中。只抽取“主体做什么”会丢掉适用条件；只检查候选内部引用一致，也不能发现原文被漏提的约束。

本次交付包含完整英文来源、全文结构与词法扫描、8份逐协议报告、94条绑定来源的重点观察，以及22类候选解析模板。这些是语料分析和下一步实现依据；当前生产解译流程没有因本任务改变，原实验结果也没有重新分类。

## 资料范围与分析方法

7份RFC从RFC Editor下载，全部与先前实验保存的完整来源哈希相同。Sigfox实验输入是AutoSM摘选改写的描述，本次追溯到其引用的ACSAC2017完整论文，保存12页PDF并核对可见页面。它是研究建模案例，不是已获取的Sigfox供应商完整规范。[来源清单](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/artifacts/protocol-language-analysis-20260930/SOURCE-INVENTORY.md)

分析分三层进行：

1. **完整来源索引。** 每个字符、行、编号章节和版式块都保留位置；目录、页眉页脚、正文、附录及引用有区别，公式/代码/图表没有被删除。7份RFC按原始UTF-8字节保存；PDF另有提取文本与页码映射。
2. **全文词法扫描。** 识别要求词、条件、否定、范围、时间、指代、交叉引用和动作词等20类提示。结果只是候选信号，不能把命中次数称为事实数量，也不能把未命中理解为语义不存在。
3. **来源语言分析。** 对各协议的章节功能与高风险结构作分析，94条重点观察绑定具体片段、上下文块、来源哈希和原文行。判断来自本次分析者阅读，不是逐句独立专家金标准。

本次索引共1,190,958个字符、516个编号章节标题和3,877个版式块。516指正文及附录检测到的编号标题，不包括目录重复条目和未编号标题。每一份逐协议报告都附完整编号章节索引，便于继续核对。

| 文档 | 字符数 | 编号章节 | 版式块 | 主要组织形式 |
| --- | ---: | ---: | ---: | --- |
| TOTP | 32,174 | 18 | 108 | 设计要求编号、数学定义、验证策略、Java与测试向量 |
| DPoP | 92,475 | 51 | 376 | JWT字段词典、检查清单、HTTP示例、条件性安全说明 |
| SCRAM | 59,049 | 25 | 245 | 命名中间值计算链、属性列表、ABNF、协商分支 |
| EDHOC | 219,133 | 113 | 851 | 方法矩阵、派生定义、嵌套处理列表、CBOR/COSE及应用配置 |
| Device Authorization | 46,718 | 27 | 140 | 端点参数、人机交互、HTTP/JSON示例、错误码轮询 |
| TLS1.3 | 337,736 | 133 | 1,155 | 深层章节树、表示语言、消息与派生图、例外及安全附录 |
| KerberosV5 | 340,314 | 132 | 970 | 环境与票据关系、验证伪算法、ASN.1、跨域和部署条件 |
| Sigfox所在论文 | 63,359 | 17 | 32 | 研究叙述、假设、Tamarin模型、图表及证实/证伪结果 |

RFC的字符数与字节数可能不同，EDHOC等来源含非ASCII字符。Sigfox的字符数是12页PDF派生文本的数量。其全文涉及多种协议，不能把全部词法统计算作Sigfox要求。

## 八份资料的共同语言结构

### 要求强度与行为语义需要分别识别

RFC中的MUST、SHOULD、MAY分别表达不同要求强度，MUST NOT还包含禁止极性。TOTP同一句可以同时含MAY存储方式和SHOULD保护要求；Device Authorization将超时后降频写成MUST，而将指数退避写成RECOMMENDED。它们必须拆成不同的语义框架。[RFC2119](https://www.rfc-editor.org/rfc/rfc2119.html)

大写要求词提供明确线索，但规范行为也可能采用陈述句。SCRAM的计算链、Kerberos的解密关系和TOTP的数学定义都不能因没有MUST而忽略。普通英语can、may也不能一律升级为强制义务；大小写约定和非关键词规范性文字需一并考虑。[RFC8174](https://www.rfc-editor.org/rfc/rfc8174.html#section-2)

### 条件的方向、组合和适用范围影响模型

三种形式不能混为一谈：

| 表达 | 应保留的关系 | 不应推出的内容 |
| --- | --- | --- |
| If C, MUST A | C成立时存在执行A的义务 | 所有情况下都必须A |
| A only if C | A发生必须满足C，即A → C | C成立就必须执行A |
| Unless C, MUST A | 没有适用的C例外时要求A | C由系统自动满足，或所有部署必须A |

SCRAM还出现双向条件，需要单独保存IFF。DPoP的ath和nonce适用条件、EDHOC第4消息的部署条件，以及Kerberos的替代防重放例外，都直接影响哪些事实应存在。范围缺失时应保留条件并标注不确定，而不是删掉条件让候选易于编译。

AND/OR也需要结构化。TOTP共享秘密或掌握派生知识是备选；Kerberos多服务器共享cache或由应用消除需求是部署条件下的析取义务。OR本身不一定说明选项互斥，不能自动用XOR替代。

### 列表、字段词典和脚注携带语义

DPoP的验证清单由一个父句统领，子项不重复主体和MUST；最后一项还有受条件约束的子列表。EDHOC则在某些处理清单中明确规定顺序。它们需要继承父句主体、要求强度和条件，又要分别保存“可任意顺序”与“必须按顺序”的规定。

Device Authorization的字段词典把可选性、默认值及错误处理写在字段或错误码段落中。TLS公式中的星号脚注决定Certificate和CertificateVerify是否纳入hash。若在切段时丢掉父句或脚注，模型可以生成语法正确、引用正确的事实，却忠实性不足。

### 指代、被动语态和别名依赖上下文

these checks、it、same、respectively经常把当前句连接到先前清单、对象或角色。被动式“错误被返回”“消息被解密”可以由前文确定主体；没有主动句不能直接判为职责未知。反过来，最近出现的角色也不能自动成为执行者。

角色别名必须由原文关联支持，例如Sigfox的server/Alice/A和device/Bob/B。EDHOC的I/R在特定语境下还能指私有认证密钥，Kerberos相同name在不同realm也不必是同一principal。统一名称应依靠有证据的同一性关系、对象类型和作用域，不能只靠相似字符串。

### 唯一性、时间与状态都有局部范围

这批来源反复使用each、per、same、within、at most等表达。TOTP的唯一秘密按prover量化；DPoP的jti唯一性与上下文和窗口绑定；Kerberos重复拒绝与principal、server和时间字段绑定；TLS最低防重放要求按服务器实例限定。

时间语句有不同职责。after successful validation引用成功事件，until表示故障状态的终止条件，all subsequent requests表示持续状态更新。它们不能都存成一个模糊的when字符串，更不能从“拒绝重复”自行补出原文未规定的具体数据库实现。

### 计算与线上字节需要独立表示

SCRAM的ClientKey、StoredKey、ClientProof不是名称可互换的“认证数据”。TLS的transcript有顺序、头部包含与记录头排除，CertificateVerify还加入padding、context和分隔字节。EDHOC的COSE输入区分protected、external_aad和payload，其字节表示也受CBOR规则约束。

因此，同一对象的语义身份与其线上编码需要分层。统一用户名后，不能自动把规范化结果替换到SCRAM规定使用收到字节的hash输入中；把某值识别为“密钥”也不足以确定KDF的salt/IKM位置。

### 安全保证、负面边界和研究假设要分开

DPoP不保证一般HTTP头和请求体完整性，也不等同客户端身份认证；Kerberos认证不等同服务授权；TLS不内生提供0-RTT防重放。这些负面边界不是无关说明，而是限制目标解释的内容。

有条件安全论证不能改成无条件保证。“采取措施C时具有性质P”不证明当前部署已经采取C；to prevent、allows、because等目的/解释词也不自动证明充分因果关系。

Sigfox论文还混合了协议示例、形式模型、附加泄漏规则、DoS假设和证明结果。source_purpose必须随陈述保留，避免将研究者追加的机制或发现错误地提取成原协议要求。

### 全文仍有外部依赖，附录不能一律丢弃

完整RFC可能将配置流程、密码原语、token返回格式或应用信任机制留给其他规范。应区分“当前输入漏了上下文”“本文引用外部定义”“原文未规定”“当前表示不能表达”，不能统称模型未知。

附录的作用也不同：TOTP给实现与向量；EDHOC附录D讨论认证信任校验；TLS附录A/B/E分别涉及状态机、结构和安全性质；Kerberos附录A汇总ASN.1。以“附录”为理由统一过滤，会删掉影响建模的重要内容。

## 逐协议结论与主要风险

| 协议 | 对解析最有价值的写法 | 重点避免的误读 | 详细分析 |
| --- | --- | --- | --- |
| TOTP | 编号要求、floor、默认值、成功后一次性接受 | 唯一性扩大到每次会话，推荐变强制，自动制造存储事实 | [TOTP](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/artifacts/protocol-language-analysis-20260930/reports/totp-language-analysis.md) |
| DPoP | 父句统领字段与检查，条件claim，限制性安全论证 | nonce归密钥，ath无条件必需，nonce可重用变proof可重用 | [DPoP](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/artifacts/protocol-language-analysis-20260930/reports/dpop-language-analysis.md) |
| SCRAM | 中间值链、消息片段、nonce比较和channel binding条件 | 把HMAC值当数字签名，丢逗号和前缀，误改hash输入字节 | [SCRAM](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/artifacts/protocol-language-analysis-20260930/reports/scram-language-analysis.md) |
| EDHOC | 方法矩阵、构造/处理清单、COSE参数、应用信任职责 | ID_CRED归密钥，遗漏AAD，默认可选掩盖条件下必选 | [EDHOC](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/artifacts/protocol-language-analysis-20260930/reports/edhoc-language-analysis.md) |
| Device | REQUIRED if、默认间隔、错误码循环、持续更新 | 合并两个code，批准条件遗漏，slow_down只延迟一次 | [Device](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/artifacts/protocol-language-analysis-20260930/reports/device-language-analysis.md) |
| TLS | transcript边界、图例、脚注、派生图、0-RTT局限 | 将全部消息同时加入轨迹，将每实例保证扩大成全局 | [TLS](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/artifacts/protocol-language-analysis-20260930/reports/tls-language-analysis.md) |
| Kerberos | ticket/authenticator产物链、unless、cache恢复与授权边界 | 用错解密key，拒绝其他principal相同时间戳，认证等同授权 | [Kerberos](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/artifacts/protocol-language-analysis-20260930/reports/kerberos-language-analysis.md) |
| Sigfox案例 | 别名、encrypt-then-sign、形式guard、模型扩展 | 混合原文与改写载荷，把DoS假设和PFS讨论加入基础协议 | [Sigfox](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/artifacts/protocol-language-analysis-20260930/reports/sigfox-language-analysis.md) |

Sigfox来源对比需要单独记录。实验改写有包含pkA与包含A的两种密文描述，原论文§3.1正文与图2使用A身份。论文还在文字中谈到adec，而图2没有独立的adec调用，属于需要对照阅读的表示差异，不能自动判哪一方有错。§5的Bob返回消息是额外假设。AutoSM也明确其语料经过摘选改写，本次保存了相应版本的README。[AutoSM来源说明](https://github.com/zerrymore/AutoSM/blob/c0fd24320cbadea32e97012436395921a67f0516/README.md)

## 全文词法扫描的数量与解释

以下每个数是含相应词法提示的候选散文块数量。块可能跨多个句子，部分长块包含混合内容；一块可同时命中多列。分母排除目录、页眉页脚、要求词解释、引用、注册和公式/示例候选块，但这些内容仍在完整索引中。

| 文档 | 候选散文块分母 | 大写要求词 | 条件提示 | 否定 | 数量/范围 | 交叉引用 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| TOTP | 68 | 16 | 10 | 5 | 17 | 3 |
| DPoP | 188 | 51 | 66 | 67 | 80 | 76 |
| SCRAM | 173 | 32 | 40 | 52 | 47 | 21 |
| EDHOC | 614 | 104 | 159 | 132 | 141 | 233 |
| Device | 88 | 34 | 30 | 25 | 23 | 27 |
| TLS | 873 | 274 | 257 | 270 | 293 | 167 |
| Kerberos | 791 | 203 | 303 | 260 | 261 | 120 |
| Sigfox所在论文 | 22 | 0 | 10 | 13 | 16 | 10 |

这些数字支持“条件、否定、范围和引用值得优先处理”的设计判断，不能用于给协议难度排序，也不能报告为模型准确率。Sigfox论文没有使用大写要求词的统计，恰好说明关键词筛选不能覆盖所有来源形式。正则没有解决指代、句法作用域或语义蕴含；相关数据是待解析索引。

## 22类候选解析模板

模板应输出带位置和不确定性的语义框架，不直接生成Tamarin操作，不直接盖语义审核通过章。各模板已保存槽位、适用线索、解释、禁用误读、来源观察编号及回退方式。[机器可读模板目录](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/artifacts/protocol-language-analysis-20260930/language-pattern-catalog.json)

| 模板 | 需要保留的核心内容 |
| --- | --- |
| L01 要求强度与否定 | MUST/SHOULD/MAY、禁止极性和适用条件 |
| L02 条件下的行为 | 条件AST、主体、动作与条件范围 |
| L03 必要/双向条件与unless | 单向/双向、例外适用性；不反转逻辑方向 |
| L04 顺序与先前事件 | 必须排序、可交换检查、成功事件前提 |
| L05 量词与范围 | 唯一性主体、元组、会话/实例/时间窗口 |
| L06 密码产生/使用 | 操作参数、key、output、producer/consumer |
| L07 对象定义与用途 | data/message/key/credential/identifier层次 |
| L08 备选与分支 | OR、else、默认路径、局部例外覆盖 |
| L09 可选/默认/支持/使用 | 默认guard、部署条件、support/use区别 |
| L10 数学与有序输入 | 算术、单位、拼接、包含/排除项与编码 |
| L11 列表与脚注继承 | 父句义务、子项guard、公式星号等 |
| L12 指代与清单回指 | 候选先行词、目标集合、上下文依据 |
| L13 状态和重试 | 更新持续范围、stop/until、故障恢复 |
| L14 别名与同一性 | 来源别名、类型、角色、realm/作用域 |
| L15 表格/图例/正式语法 | 格式结构、列名、图例及正文关联 |
| L16 保证与负面边界 | 保证前提、非保证、非目标、攻击范围 |
| L17 职责/环境/模型假设 | source_purpose、应用职责、模型扩展 |
| L18 外部依赖与范围 | 本地要求、引用定义、已知结果/未知机制 |
| L19 概览和不完整选段 | 被省略细节、外部上下文、例值范围 |
| L20 无规范词的陈述 | 定义与行为不能因没有MUST而过滤 |
| L21 语义值与线上表示 | 规范化阶段、字节形式、兼容方向 |
| L22 来源和表示差异 | 原文、模型、改写分别绑定并审核 |

这22类是本语料中归纳出的第一版类别，不是所有密码协议的固定文法。未匹配陈述必须留在台账中；同一句激活多个模板时组合处理，不能“命中一个就结束”。

## 如何接入六模块与依赖图

建议先增加独立的“原文语义框架”层，六模块仍作为业务交接视图：

```mermaid
flowchart TD
    S[冻结英文原文和版式结构] --> C[原文陈述台账及上下文]
    C --> F[模板和模型提出语义框架]
    F --> G[对象 类型 条件 产生使用约束图]
    G --> M[六模块候选]
    C --> A[来源与候选逐项比较]
    M --> A
    A --> D[确定错误 或待审核疑点]
    D --> P[受限原子补丁]
    P --> M
```

这是下一步设计图，本次没有把这些新增环节接入生产运行。来源台账不能只从六模块候选反向生成，否则模型遗漏一项条件时，台账也可能一起漏掉。

一个框架至少包含：来源位置及哈希、来源性质、主体、动作、输入/输出对象、要求强度、条件AST、例外AST、量词与范围、顺序、成功/失败效果、上下文依赖和不确定项。例如EDHOC第4消息应同时保存：

- 默认层：支持message_4是OPTIONAL。
- 部署层：无Responder到Initiator、使用导出key保护的应用消息时，必须支持且必须使用message_4。
- 验证层：处理失败有明确错误和中止动作，验证成功后的key confirmation有确定对象。

条件可用AND、OR、NOT、比较与事件引用表示。解析器确认不了范围时保存未知节点；未知不默认等于true。现有when/exceptions等文本字段可以在迁移初期继续保留，通过新增有版本的结构承载逻辑，避免旧记录失读。

图中至少需要以下带类型的边：

| 边 | 用途 |
| --- | --- |
| alias_of / same_entity_in_scope | 有来源支持的别名和同一性 |
| produces / uses | 跨操作值流，例如ticket解密产生session key |
| contains / binds | 消息组成、transcript及身份绑定 |
| guarded_by / except_when | 条件和例外作用于哪项行为/保证 |
| precedes / requires_success | 先后和验证成功前提 |
| updates / read_by | 状态更新、读取及持续范围 |
| supports / maps_to | 原文陈述与六模块事实的对应 |

这些边首先表示依赖、约束和控制关系。协议存在重试循环、状态更新和多个分支，不适合强制所有内容形成一张无环因果图。需要区分产生/使用、允许行为、必须行为与有条件保证，不能把“为了防止攻击”直接建成“保证攻击不发生”的因果边。

六模块的接口重点如下：

| 模块 | 来源框架提供的信息 |
| --- | --- |
| 参与者 | 角色/实体/软件实例、职责、别名、realm与会话范围 |
| 密码操作 | 精确输入结构、key用途、输出、编码、产生/使用关系 |
| 初始信任 | 已有知识、获取路径、备选配置、信任依据与外部责任 |
| 交互 | 消息内容、条件字段、检查集合、执行顺序、成功/失败分支 |
| 状态与威胁 | 行为要求与实现机制的区别、时间窗口、更新、循环和攻击前提 |
| 功能与安全目标 | 对象、前提、范围、例外、非保证及来源性质 |

## 下一步实现与验证顺序

先落地来源台账、列表/脚注上下文和版本化框架接口，保留未解析原文。随后优先处理L01/L02/L05/L11的要求强度、条件、范围与列表继承，以及L06的产生/使用关系。这些结构在多协议中反复出现，直接对应先前实验发现的遗漏风险。

语义框架生成仍可由模型辅助，但硬规则只检查确定的约束，例如guard节点是否存在、对象类型是否相容、公式输入顺序是否保留、patch是否越界。模型发现的语义疑点继续走审核状态，不以自报已确认代替来源审核。

验收时至少分别记录：未匹配原文比例、条件/强度/范围保留率、跨段指代正确性、错误补充事实、修正前后语义变化和每个协议族的结果。错误来源应包括模型遗漏、上下文切段不足、schema表达不足和来源冲突，而不是全部算模型缺陷。

这8份文档已经被用于分析，不再是未见测试集。后续泛化验证应留出新的协议族与文档风格，特别是研究论文、正式标准、正式语法和表格混合资料，并由独立来源审核建立评测参照；不能只随机划分同一RFC的句子。

## 交付、复现和结论边界

文件集中在[本次资料目录](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/artifacts/protocol-language-analysis-20260930/SOURCE-INVENTORY.md)：

- sources/：7份完整RFC、12页原论文、原实验Sigfox片段及派生文本。
- source-manifest.json、sigfox-pdf-page-map.json：原始来源与派生位置绑定。
- scan/：完整行、编号章节、版式块、词法命中、统计及方法说明。
- reports/：8份逐协议分析，包括完整章节索引和逐项来源定位。
- source-language-evidence.json：94条重点观察及其来源、上下文和哈希。
- language-pattern-catalog.json：22类模板设计，不是已部署解析器。
- sigfox-source-comparison.json、verification.json：差异记录与机械核对。
- english-source-corpus.zip：便于保存和转移的原始英文资料包。

全文扫描器位于tools/evaluation/protocol_language_corpus.py，是独立评测工具。其回归检查覆盖源位置、TOC/页眉排除、完整保留公式/附录、要求词多词组、only if方向提示、PDF标题区分和哈希变更拒绝。测试通过只支持这个工具的机械行为，不证明六模块提取或人类分析正确。

复现现有扫描与报告可在项目目录执行：

```powershell
python tools/evaluation/protocol_language_corpus.py --root artifacts/protocol-language-analysis-20260930
python artifacts/protocol-language-analysis-20260930/build_analysis_dossier.py
python artifacts/protocol-language-analysis-20260930/verify_dossier.py
python -m pytest tests/unit/test_protocol_language_corpus.py -q
```

原始下载脚本禁止覆盖已有sources目录；已有来源不需要重新下载。PDF再次提取需要带pypdf的运行时，并须先核对页面；原文件保持不变。本次复现没有调用付费模型接口。

**已完成的是全文资料保存、结构/词法覆盖、来源定位的语言分析和模板设计。尚未完成的是每一原文陈述的独立语义验收、新解析器接入生产环路，以及在未见协议上的准确率实验。** 本次结果支持继续构建有类型的条件与依赖图，不能用它宣称所有密码协议已经可自动正确解译。
