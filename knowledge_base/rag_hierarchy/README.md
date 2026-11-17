## 2026-10-03 H34 当前：六模块宿主确认与恢复边界

631项受影响回归通过，零失败、错误和跳过。已复现并修正两个入口问题：六模块任务丢失clarification_id后跳过宿主确认复核；重试未携带完整layer1_output而退回旧版输入。现在缺确认记录的结构化任务在校验、检索、缓存与输入构造处拒绝，重试保留六模块并重新准入；历史读取与旧版任务保持。

A/B/C原生E5内部宿主验证保存12份检索/恢复上下文、9份发送前输入投影、24项拒绝，成功路径实编码2文档视图/28查询。审核、抽取响应与确认都是明确的合成夹具，未调用真实生成模型或目标证明；独立进程复核不属于人工知识审核。

56卡、分类、来源、主索引、默认模型/算法/门槛保持。真实审核、独立gold、真实模型/协议效果与正式发布仍未完成。缺确认记录时保留历史，重新经过需求确认后建立新任务，不手工伪造ID或用RAG补源事实。

[接口、失败记录、真实编码与复跑命令](D:/论文B/output/rag-build-implementation-20260928/Sylph-TR-RAG六模块确认与恢复边界修正记录-20261003.md)已保存。下方日期段落保留历史状态。

## 2026-10-03 H33 当前：向量门槛核验与无答案范围

476项受影响回归通过，排序和收据复验原始cosine门槛、分数、条数与顺序。三个阶段864次真实查询及33组分数回放保持词法/BM25控制；正常空结果与索引故障明确区分。4条机器无答案查询已导出来源/卡/实际分数审阅包，全部待裁决；未知当前事实和无相关建议需分别审核，未测实际生成回答质量。

高门槛清除纯dense的机器无答案候选时严重损失有答案召回，RRF仍有词法候选。本轮不切换默认门槛、模型或布局；原卡/分类/来源及索引保持。独立审核/gold、真实六模块任务拒答、实际模型/目标协议验收与正式发布仍缺。

[接口、全部门槛结果、成本、复跑和审阅证据](D:/论文B/output/rag-build-implementation-20260928/Sylph-TR-RAG向量门槛核验与无答案查询范围记录-20261003.md)已保存。以下日期段落保留历史状态。

## 2026-10-03 H32 当前：条件完整多视图与受控比较

418项受影响回归通过；56卡实际2.0编码为292视图，固定词法仍为56完整视图。48项计划操作含14项预期拒绝；1728次真实查询比较、584次主文档编码、实际恢复/全新/复用与目录恢复一致。新增1.4宿主及显式布局版本；A/B/C会话六模块的12个案例与提供方载荷使用明确标记的合成审核/确认，未调用真实生成模型。

纯向量的开发交付预览Recall5下降，RRF略提升但未超过旧单视图dense；全部词法和BM25交付保持。2.0未选作正式默认，原1.0、MiniLM、卡/分类/来源与主索引保持。真实审核、独立gold、完整宿主/实际模型与目标协议及正式发布仍缺。

[接口、配置、结果、成本和全部证据](D:/论文B/output/rag-build-implementation-20260928/Sylph-TR-RAG条件完整多视图编码与受控比较记录-20261003.md)已保存。以下保留历史记录。

## 2026-10-03 H31 当前：词表核验优化与实际检索成本

生产改动将合并词表大小读取替换为基础大小及完整新增 token 元数据状态核验，保持实际合同变化拒绝，并修复新增 token 遮蔽基础大小变化的漏检。399 项受影响回归通过，24 项原生命令含 7 项预期拒绝。三阶段 864 次真实查询的非计时报告与 H30 全字段一致；18 对同机查询的向量字节及结果一致，热 P50 405.969 → 46.842 ms。

具体接口、准确命令、原始结果与成本范围见[本次记录](D:/论文B/output/rag-build-implementation-20260928/Sylph-TR-RAG词表核验优化与检索成本记录-20261003.md)。现有卡、分类、来源、主索引和 MiniLM 基线保持原版本；真实审核、独立 gold、完整宿主及真实模型/协议验收和正式激活仍未完成。下一步为保留条件的 focused 多视图受控比较。以下保留历史记录。

## 2026-10-03 H30 当前：模型会话保护与成本核验

本次 396 项受影响回归通过，24 项既有命令包含 7 项预期拒绝；三个阶段 864 次实际 E5 查询的非计时报告与 H29 全字段一致，18 对同机查询的实际向量字节及结果一致。Windows 查询会话先完整核验并持有只读文件/目录句柄，使用时复验文件身份与运行合同，关闭释放资源。模型数学、主索引、56 卡及分层、原始来源、主 MiniLM 候选保持原版本。

成本、具体接口、完整命令、失败与恢复证据见[本次记录](D:/论文B/output/rag-build-implementation-20260928/Sylph-TR-RAG模型会话只读保护与查询成本记录-20261003.md)。来源/卡/主张/分类真实审核、独立 gold、完整生成宿主成本及实际模型/协议验收仍缺，正式发布关闭、完整目标未完成。以下保留历史记录。

## 2026-10-03 当前：H29 原生E5与完整卡片编码工程验证

378项受影响回归通过，27项原生命令包含7项预期拒绝。现有56卡在512-token E5合同下完整编码为56视图，最长454 tokens；真实中断恢复/全新/复用及重启一致，原MiniLM候选保留。运行配置1.3、冻结评测和端到端准备已接入显式模型选择；空公开投影通道安全跳过编码并保留原因。

三个阶段144条中文机器查询完成，仍是开发观察。真实E5六模块/发送边界使用合成审核与确认，未完成实际生成模型/协议验收。原生路径含每次前后资产核验，其成本高于旧隔离实验；组件实测与全部命令见[本次记录](D:/论文B/output/rag-build-implementation-20260928/Sylph-TR-RAG原生E5接入与完整卡片编码记录-20261003.md)。独立审核/gold、任务环境no_match、完整宿主成本与正式发布仍待完成，完整目标保持未完成。以下保留历史阶段。

# Sylph-TR 知识内容分层目录

**2026-10-02 H15 实验准备更新：** 已修正准备入口接受无效宿主证据密钥的问题，242 项受影响回归通过；10 次 CLI 实跑包含 5 次预期拒绝。新增 12 个来源明确的六模块设计任务草案，引用 7 份来源、21 个片段，分为 4 个关联组。全部待审、已暴露、未授权执行，不能计作真实协议实验或独立 gold。

[接口与验证记录](D:/论文B/output/rag-build-implementation-20260928/Sylph-TR-RAG实验准备与来源任务草案记录-20261002.md)、[任务审阅入口](D:/论文B/output/rag-build-implementation-20260928/evaluation/source-grounded-task-drafts-h15-20261002/README.md)已保存。56 卡、1,534 主张与分类继续待真实审核；宿主能力核查、独立 gold、真实三组实验和正式发布尚未完成。本轮未重建主索引。下方日期段落保留历史状态。

**2026-10-02 H14 实验资源隔离更新：** 已修复无 RAG、BM25 启动预检仍加载 selected 向量资源的问题。准备阶段仍验证全部后端；控制组通过词法配置验证共同来源、发布、分类和撤回状态，运行时不读取候选索引或模型缓存。237 项受影响回归通过，零失败、错误和跳过；实际 MiniLM 索引验证 dense/融合仍可查询。

[接口、复现命令与证据](D:/论文B/output/rag-build-implementation-20260928/Sylph-TR-RAG实验资源隔离修正记录-20261002.md)已保存。10 次 CLI 实跑包含两个预期拒绝；合成审核与编号任务不构成真实协议/模型效果验收。当前 56 卡及分类继续待独立审核，独立 gold、真实三组验收和正式发布仍未完成。本轮未重建三份 434 向量候选索引。下方日期内容保留历史阶段状态。

**2026-10-02 H13 分层实验接入修正：** 现有端到端准备入口已支持封闭的运行配置 1.1/1.2，准备、实验宿主与最终验收现在要求两组使用相同分类、路由、撤回源和来源禁用清单。205 项受影响回归通过，零失败、错误或跳过；真实 MiniLM 2 卡/14 向量工程夹具完成现有 CLI 准备及三组预检。

[接口、准确命令与验证记录](D:/论文B/output/rag-build-implementation-20260928/Sylph-TR-RAG分层端到端实验接入修正记录-20261002.md)已保存。这些审核记录、12 个编号请求及模型/证明替身仍是合成夹具，不能计作真实协议实验或正式审核。当前 56 卡、分类和来源继续待真实独立审核；独立 gold、真实任务及三组模型/目标协议验收未完成，正式发布关闭。下方日期段落为历史记录。


**2026-10-02 H11 状态适用性修正：** 已修正“状态存在于映射中即视为可用”和“明确无访问权限只判未知”两处问题。当前状态值必须为布尔 `true` 才能满足可用性前提；访问元数据完整且当前角色不获允许时判 `conflict` 并排除卡片，资料不足仍为 `unknown`。

现有 14 张带状态前提的卡片完成 61 个明确标记为模拟的任务案例，另有 A/B/C × 初始/重试/修复 × 不可用/越权的 18 份原生交付材料：9 份保留未知、9 份排除冲突。35 个受影响测试文件共 721 项通过，零失败、错误和跳过。三份现有索引重新加载通过，各 434 个视图；本轮未重新编码。实际来源、56 张卡正文、分类/路由、模型合同与索引保持原版本。

当前 56 张卡及分类仍待独立审核，K0 为 17 来源/54 片段，K1/K2/K3/K4 为 9/32/12/3；239 条来源条件中原有 5 条检查提案的状态未改变。独立 gold、真实生成模型与目标协议正式验收仍缺，正式发布保持关闭。详见[本轮修正记录](D:/论文B/output/rag-build-implementation-20260928/Sylph-TR-RAG状态可用性与访问冲突修正记录-20261002.md)和[实际案例证据](D:/论文B/output/rag-build-implementation-20260928/evaluation/state-applicability-h11-current-catalog-20261002.json)。下方带日期内容是历史阶段记录。



**2026-10-02 H10 分层审阅交接更新：** 当前数据仍为 H9 的 56 张待审卡，K0 17 来源/54 片段，K1/K2/K3/K4 为 9/32/12/3，23 条导航关联。已新增固定来源/卡片/分类的审阅导出与裁决组装接口，生成[完整分类审阅包](D:/论文B/output/rag-build-implementation-20260928/independent-hierarchy-review-packet-candidate-56-20261002/README.md)和[空白裁决](D:/论文B/output/rag-build-implementation-20260928/independent-hierarchy-review-packet-candidate-56-20261002/review-decisions-blank.json)；全部 56 行仍 unassessed，真实审核记录为 0。

实际两次导出字节一致，覆盖及待审内容正式组装被拒绝，五个命令在禁止模型加载/获取且 HF_HUB_OFFLINE=0 时完成；独立进程核对全部对象/片段并重开三份 434 向量索引，向量及映射零差异。新组装接口经过 A/B/C × 初始/重试/修复九项合成审核边界验证；29 个受影响测试文件共 527 项通过，无失败、错误或跳过，其中实际 MiniLM 集成使用合成审核记录。真实模型及目标协议验收未完成。

本轮未修改原卡、来源、现有分类/路由、编码合同或索引。1,534 主张、真实分类/来源使用权审核、独立未暴露 gold、完整来源条件验证及真实三组模型/协议验收继续待完成，正式发布保持关闭。现行接口、实际参数、复现、故障拒绝与后续真实审核顺序见[H10 工程记录](D:/论文B/output/rag-build-implementation-20260928/Sylph-TR-RAG分层分类审阅与接入工程记录-20261002.md)。以下各带日期段落保留历史状态。



**2026-10-02 H9 当前候选更新：** 56 张待审卡、K0 17 来源/54 片段，K1/K2/K3/K4 为 9/32/12/3。三张 Tamarin 卡迁移到公共知识 1.4，其他 53 张保持原样。来源条件共 239 条，五条有逐条宿主检查提案，0 条独立认证；当前事件/消息唯一绑定后只解除相应局部条件，剩余来源条件保持 unknown，明确执行者/事件类型/接收者矛盾排除，不授予认证、执行或证明权限。

真实增量编码 25/复用 409，全新编码 434，同版本复建编码 0/复用 434；三份向量及 ID 映射零差异，四次真实原始查询完成，九份 A/B/C 原生交付输入及确认均明确标为模拟。942 项受影响回归通过，无失败、错误或跳过；旧 H8 整套候选/分类/索引在当前代码下只读验证通过，旧索引与新候选混用被拒绝。

全部 1,534 条主张和分类待真实独立审核，144 查询仍为机器建议，独立 gold 为 0；真实模型、目标协议证明及正式发布验收未完成。完整目标保持未完成。现行接口、配置、复现与恢复见 [H9 工程记录](D:/论文B/output/rag-build-implementation-20260928/Sylph-TR-RAG事件消息来源条件工程记录-20261002.md)和[待审材料入口](D:/论文B/output/rag-build-implementation-20260928/independent-review-packet-candidate-56-event-message-source-conditions-v1-20261002/README.md)。以下带日期段落保留历史状态。


**2026-10-02 H8 当前候选更新：** 仍为 56 张待审卡，K0 为 17 来源/54 片段，K1/K2/K3/K4 为 9/32/12/3。仅一张 JWS 卡迁移到公共知识 1.3，五条来源条件完整绑定字段及文本摘要；当前验签密钥/执行者唯一明确时，仅密钥识别条件局部 ready，其余四条来源认证、身份及编码限制仍 unknown，整卡保持有条件。239 条来源条件均未获独立审核认证，只有一条有本阶段新增的逐条宿主检查提案。

增量真实编码 7 视图并复用 427，全新编码 434，同版本复建编码 0/复用 434；三份向量和映射一致，四次原始查询编码完成，旧 H7 索引在新候选 pin 下被拒绝。895 项受影响回归通过，无失败、错误或跳过；A/B/C 三份原生交付材料使用明确标记的模拟任务、政策和确认。

新版[工程记录](D:/论文B/output/rag-build-implementation-20260928/Sylph-TR-RAG逐条来源条件与56卡候选工程记录-20261002.md)、[审阅入口](D:/论文B/output/rag-build-implementation-20260928/independent-review-packet-candidate-56-source-conditions-v1-20261002/README.md)与[独立进程复核](D:/论文B/output/rag-build-implementation-20260928/evaluation/source-condition-h8-independent-readback-20261002.json)已保存。全部 1,487 主张待真实独立审核，144 查询仍是机器建议，独立 gold 为 0；真实 Layer1/Layer2 模型及目标协议验收未完成，正式发布关闭，完整持续目标仍未完成。以下各带日期段落保留历史状态。

**2026-10-01 H7 当前候选更新：** 最新开发候选为 56 张卡，K1/K2/K3/K4 为 9/32/12/3；K0 为 17 份来源、54 个片段。三张 K4 卡来自固定官方示例的 16 次真实有界 Tamarin 运行，覆盖空真与接收状态缺失、事实签名不一致、未绑定变量。未复现的 undefined-action 告警继续隔离。全部卡、分类与 1,473 条主张仍待独立审核；144 条查询都是已暴露的机器建议，独立 gold 为 0。

两次真实 MiniLM 新建各编码 434 个视图，同合同复建新增 0、复用 434；三份向量与映射零差异，14 次真实原始查询完成。869 项受影响回归通过，无失败、错误或跳过。三项原生修复交付使用真实待审卡和明确标记的模拟任务、政策、确认；局部前提可为 ready，未解决来源条件仍为 unknown，不授予执行或证明权限。239 条来源条件尚未认证为完整宿主实现。

正式发布未启用，真实 Layer1/Layer2 模型与目标协议验收未完成，持续目标保持完整。现行接口、命令、证据和恢复步骤见[H7 工程记录](D:/论文B/output/rag-build-implementation-20260928/Sylph-TR-RAG真实修复案例与56卡候选工程记录-20261001.md)、[56 卡审阅入口](D:/论文B/output/rag-build-implementation-20260928/independent-review-packet-candidate-56-local-repair-cases-v1-20261001/README.md)和[独立复核](D:/论文B/output/rag-build-implementation-20260928/evaluation/knowledge-repair-case-h7-independent-readback-20261001.json)。以下 H6/H5 等带日期段落保留历史状态，现行候选以本段和当前验收矩阵为准。

**2026-10-01 H6 当前候选更新：** 53 张卡中，50 张有宿主算子映射的卡已增加 50 条当前操作局部编译条件和 65 条对象、密钥或状态条件；另 3 张仍只供解释。现有 221 条来源条件完整登记，0 条被本阶段认证为已完整宿主实现。局部检查通过仍保留来源条件 unknown，明确矛盾仍排除，编译失败本身保持 unknown。所有卡、分类和 1,407 条主张继续待真实独立审核。

796 项受影响回归通过，零失败、错误和跳过；108 个直接案例、50 个六模块交付案例的任务、确认和政策都是明确标记的模拟输入。实际 MiniLM 部分重建编码 389 条并复用 21 条，全新构建编码 410 条，同正文复建复用 410 条。独立进程核对三份索引并重放 4 次真实查询编码，三份向量及 ID 零差异。这些原始查询诊断未构成相关性、实际交付或端到端效果验收。

K0 仍为 10 来源/45 片段，K1/K2/K3/K4 为 9/32/12/0。正式发布保持关闭；未暴露独立 gold、真实模型/目标证明验收、K4 案例和完整来源条件实现仍缺。完整目标保持约 50 独立单元及至少 120 来源查询，不以本阶段条件或测试数量替代完成。

现行版本、接口、完整实跑命令及复现步骤见[H6 工程记录](D:/论文B/output/rag-build-implementation-20260928/Sylph-TR-RAG宿主操作条件与全映射卡候选工程记录-20261001.md)和[独立进程复核](D:/论文B/output/rag-build-implementation-20260928/evaluation/knowledge-host-check-h6-independent-readback-20261001.json)。新版审阅入口：[53 卡 / 1,407 主张材料](D:/论文B/output/rag-build-implementation-20260928/independent-review-packet-53-host-checked-premises-v2-20261001/README.md)。下列 H5/H4 等带日期段落保留当时状态，现行候选以本段和 H6 验收矩阵为准。

**2026-10-01 H5 首批来源卡迁移更新：** 新候选仍为 53 张待审卡，其中 10 张增加 22 条当前对象局部条件；另有 40 张算子映射候选和 3 张解释卡尚未迁移。现有卡片的 221 条前提、负面条件与抽象限制已完整登记，但尚未全部实现为宿主检查。局部输入检查通过时，未解决的来源条件仍使卡片保持 unknown；明确冲突仍排除，不授予执行或证明权限。

613 项当前受影响回归通过，无失败、错误或跳过；21 个直接条件案例与 15 个六模块原生案例的输入、确认和政策均为模拟夹具。真实 MiniLM 首次编码 410 条，随后从检查点恢复 410 条，另在独立副本实跑索引复用 410 条、新增编码 0。独立进程核对三份索引的向量、文本、ID 和新版正文绑定，并重放两个真实查询；原卡、来源、旧索引及 H3/H4 封存证据保持。

新版审阅包包含 53 卡、784 条未裁决主张、132 条机器建议查询；全部仍待真实独立审核。K0 为 10 份来源/45 个片段，K1/K2/K3/K4 为 9/32/12/0。当前没有未暴露 gold、实际 Layer1/Layer2 模型与目标协议证明验收，本轮未激活正式发布。约 50 个独立单元和至少 120 条来源查询的完整持续目标保持不变；卡片数量和本阶段绿灯不等于完成。

当前候选、摘要、接口、复现命令和最短剩余路径见[H5工程记录](D:/论文B/output/rag-build-implementation-20260928/Sylph-TR-RAG类型化条件与候选迁移工程记录-20261001.md)、[独立工程复核](D:/论文B/output/rag-build-implementation-20260928/evaluation/knowledge-typed-premise-h5-candidate-independent-readback-20261001.json)、[新版审阅入口](D:/论文B/output/rag-build-implementation-20260928/independent-review-packet-53-typed-premises-v1-20261001/README.md)及[空白裁决表](D:/论文B/output/rag-build-implementation-20260928/card-review-decisions-53-typed-premises-v1-template-20261001.json)。本阶段没有重新评测 132 查询的算法收益；H4 硬层优先下降仍是旧候选开发观察，不采用为正式默认。

以下带日期的阶段段落保留当时状态；其中“当前”“未迁移”“0 张类型化卡”等描述属于对应历史阶段。现行候选以本段、H5 工程记录和当前验收矩阵为准。

**2026-10-01 H4 开发评测更新：** 已实跑同一 MiniLM 索引的132查询平面/分层整卡预览（264次真实查询编码，新增文档编码0），353项相关回归通过。[H4工程记录](D:/论文B/output/rag-build-implementation-20260928/Sylph-TR-RAG分层评测工程记录-20261001.md)与[独立复核](D:/论文B/output/rag-build-implementation-20260928/evaluation/knowledge-hierarchy-h4-independent-readback-20261001.json)记录完整指标及范围。当前硬层优先策略在机器标签上使命中下降，未选择正式默认；7项筛除仍保留在分母，4项机器无答案仍获候选。实际53卡的类型化前提尚缺：50张初始建议保持unknown，3张仅解释卡按用途排除。K4=0，独立审核、未暴露gold与真实模型/证明验收仍待完成，正式发布关闭。


K0 保存来源节点；K1 概念、K2 协议机制、K3 建模与解译、K4 验证修复案例使用现有卡 ID。层级与六模块标签、知识类型、审核状态和执行权限分别管理。

[保留的 H0 初稿](development/candidate-53-hierarchy-20260930.json)通过显式迁移产生[当前 v1 开发目录](development/candidate-53-hierarchy-v1-20260930.json)。主层数量 9/32/12/0，K0 10 份来源/45 个片段，20 条待审导航关联。当前分类全部待审。分层运行时、缓存/收据及索引清单绑定已完成 H2/H3 工程验证；实际候选尚未正式启用，H4 正式效果验收及真实独立审核仍缺。

## 目录合同

schema 为 `sylph-tr.knowledge-hierarchy/1.0`，加载器不直接接受 H0 的 `development-draft/0.1`。根字段封闭为 schema_version、taxonomy_revision、namespace、classification_status、catalog_sha256、release_sha256、source_ledger_sha256、author_id、origin、source_nodes、entries。origin 保存前版 schema 与 canonical SHA，不授予审核身份。

entry 必须完整保留 document_id、content_sha256、primary_layer、module_ids、module_field_refs、family_id、source_passage_ids、operator_ids、allowed_uses、classification_reason、relations、classification_authority、classification_review。模块字段使用现有 Layer1 MODULE_BUCKETS_11 和 FIELDS；原卡已有模块映射时必须完全一致。卡正文、家族、来源、算子和用途须与当前 snapshot 一致。

relation 只有 kind、target_document_id、review_status、executable_dependency；类型是 uses_concept、mechanism_component、modeling_guidance、negative_condition、case_application。关系必须指向同目录卡，不允许自环、重复或循环；executable_dependency 必须为 false。关联不得将 unknown 或 conflict 升为 ready，不能代替既有适用性生产路径。

classification_review 包含 status、reviewer_id、reviewed_entry_sha256、notes。pending 项后三者为空；正式项须独立审核、身份与作者不同，并绑定 entry 排除 classification_review 后的完整 canonical SHA。该 SHA 包括层级、字段映射、来源和关联状态。正式目录还必须绑定已由现有门禁验证的 release v2，不接受待审卡或 v1 发布。主张、来源使用权、gold 和服务激活仍分别验收；不同 ID 不证明真实人员身份。

## 接口和操作

`load_knowledge_hierarchy(path, *, snapshot, namespace, source_ledger, repository_root, expected_hierarchy_sha256, forbidden_source_ids, revoked_hierarchy_sha256)` 校验固定来源字节与片段、完整卡集合、目录 pin 和关系。pin 必须来自宿主。返回值的 formal_admission 只表示分类适用于已审发布，不能代替运行许可。层级数组和 entry 是独立副本。此接口已由 runtime schema 1.2 的宿主加载及阶段复验调用；待审开发目录仍不能用于正式运行。

`migrate_development_hierarchy_draft` 只显式转换 pending H0，保持原件、作者和空审核记录。CLI 输出与报告使用新路径并拒绝覆盖；校验失败返回 2，正常和 --help 返回 0。

本轮只读校验的直接入口如下，移除了报告输出以免覆盖证据：

```powershell
$env:PYTHONPATH='D:\论文B\sylph-tr-paper-b\src'
$env:PYTHONIOENCODING='utf-8'
$env:HF_HUB_OFFLINE='1'
& 'C:\Users\Leezx\AppData\Local\Programs\Python\Python312\python.exe' 'D:\论文B\sylph-tr-paper-b\tools\rag\validate_knowledge_hierarchy.py' '--namespace' 'development' '--catalog' 'D:\论文B\sylph-tr-paper-b\knowledge_base\rag_cards\development\candidate-53.json' '--source-ledger' 'D:\论文B\sylph-tr-paper-b\knowledge_base\rag_sources\source_ledger_candidate-53.json' '--expected-source-ledger-sha256' '7355f8f21f13e10e188d91137921dd7c68c378d1a6096887d107f63e2fa9b46a' '--hierarchy' 'D:\论文B\sylph-tr-paper-b\knowledge_base\rag_hierarchy\development\candidate-53-hierarchy-v1-20260930.json' '--expected-hierarchy-sha256' '867da093b98a4442476b06ad5f33be4e5368b94ebb1168b975ef3a7e079e4fe6'
```

[命令与源摘要记录](D:/论文B/output/rag-build-implementation-20260928/evaluation/knowledge-hierarchy-h1-real-cli-20260930.json)保存迁移、校验及拒绝的全部实际参数、环境、退出码和日志。13 次命令在 HF_HUB_OFFLINE=0 下禁止 FastEmbed/ONNX 实例化和 Hub/GCS 获取，尝试数均为 0。这是目录工程验证，本轮未执行 embedding；原编码合同、模型和索引保持不变。正式正例使用明确标注的合成审核夹具，不是实际独立审核。

## 分层检索接入现状

2026-10-01 已实现 `sylph-tr.reviewed-card-runtime/1.2`、封闭的 `sylph-tr.knowledge-hierarchy-routing/1.0` 与 `sylph-tr.knowledge-hierarchy-route/1.0`。在词法统计和真实向量搜索前按六模块/层级确定每路允许卡；按阶段顺序、共享层额度及整卡预算交付，并绑定分类和路由摘要。初始、重试、修复与复用交付均重新验证，Layer2 实际投影含交付卡层级。`navigation_mode` 仅为 audit_only，未启用关系展开。

[H2 工程接口与证据](D:/论文B/output/rag-build-implementation-20260928/Sylph-TR-RAG分层接入工程记录-20261001.md)记录 371 项相关回归、6 项真实编码/检索测试及独立进程重开。真实编码测试使用两张实际来源卡与合成审核记录，不代表 53 卡已审核或正式激活。K4 本候选仍为 0；真实独立分类及内容审核、独立 gold 和真实模型/Tamarin 验收继续待完成。索引绑定当前已完成 H3 工程验证。

## 分层索引 1.1

[H3 当前工程记录](D:/论文B/output/rag-build-implementation-20260928/Sylph-TR-RAG分层索引工程记录-20261001.md)保存封闭分类/路由清单、完整逐卡元数据、现有 CLI 参数、53 卡/410 向量真实新建及复用、故障拒绝和独立重开证据。当前开发路由见[routing/development-20261001.json](routing/development-20261001.json)；这些参数未选作正式默认。runtime 1.2 的 dense/hybrid 必须使用绑定 1.1 索引；纯 BM25 仍无需索引或模型。实际分类全部待审，K4=0，正式发布关闭。
