# 密码协议建模的技术挑战与方法贡献

一份模型可以写对密码运算，却让角色使用错误的密钥，或在错误的时刻接受消息。SylphTR 处理两个连续的问题。人在生成前如何确认协议要求？生成后又怎样检查代码确实执行了同一要求？

## 六类解译相对 AutoSM 新增了什么

AutoSM 已能把原文解析为 λ-DSL，利用参数、嵌套项、执行顺序和配套进程组织行为，结合静态检查和人工交互处理歧义。作者还对所定义的形式模型变换给出可靠性论证。把中间表示、人工参与或静态修复列作我们的首创，都会掩盖真正的区别。

[AutoSM 论文](https://conf.researchr.org/details/icse-2025/icse-2025-research-track/230/LLM-aided-Automatic-Modeling-for-Security-Protocol-Verification)　·　[AutoSM 公开实现](https://github.com/zerrymore/AutoSM/tree/c0fd24320cbadea32e97012436395921a67f0516)

前人的组织单位是操作。　读者沿某个角色的操作序列，可直接看出它接收了哪个值、执行了哪项运算。例如在 Toy 中，AutoSM 首稿已经对双方写出了 kdf(ANonce, BNonce)，也保留了 Blake 收到 ACK 后才安装密钥的顺序。

我们的审核单位是要求。　参与方与职责、密码技术与绑定内容、初始信任与密钥归属、消息交互与接收条件、状态与威胁模型、功能与安全目标，共用一份需求计划。一条要求可以同时关联几个视图。审核人可以找到原文、查看尚待澄清的关系，并确认修改后哪些旧结论需要重审。

[六类视图定义](https://github.com/leezx2006/sylph-tr/blob/main/src/sylph_tr/requirements/structured_requirement_review.py)　·　[原文定位](https://github.com/leezx2006/sylph-tr/blob/main/src/sylph_tr/requirements/source_interpretation.py)　·　[依赖与重审测试](https://github.com/leezx2006/sylph-tr/blob/main/tests/integration/test_review_dependency_lifecycle.py)

## 从原文引证到修改后的重审

在 Toy 中，我们的首稿把 KDF 输入次序留在待审核问题里，修订后才写入有序字段并传入动作计划。这例中 AutoSM 首稿更直接。在签名挑战回归测试中，把已确认的签名载荷改为只含挑战值，系统要求重审载荷、Alice 的认证动作及依赖它的单射一致性目标，保留 Alice 的角色确认，并暂停交付。另一项测试用两句完全相同的原文，验证审核引用能定位到第二次出现并拒绝过期版本。本次复跑这两项测试均通过。

[四条要求对照表](https://github.com/leezx2006/sylph-tr/blob/main/docs/research/results/2026-11-research-archive/reports/contributions/requirement-evidence.csv)　·　Toy 动作计划　·　[载荷修改测试](https://github.com/leezx2006/sylph-tr/blob/main/tests/unit/test_partial_review_progress.py)　·　[重复引文定位测试](https://github.com/leezx2006/sylph-tr/blob/main/tests/unit/test_remote_migration_native.py)

也有比 AutoSM 更接近我们的工作。Li 等在面向 Tamarin 的 Protocol IR 中已把字段与来源、跨字段一致性和风险关联，用于指导人工审核。六类视图的价值应具体落实到哪些原文可回查、哪项确认会失效，以及实际代码是否仍满足已确认要求。声称首次提供可审核的协议中间表示，已有直接反例。

[Li 等的 Protocol IR 预印本](https://arxiv.org/html/2609.37396v1)

## 微调生成 Tamarin 难在哪里

本项目用需求计划说明必须保留什么，用动作计划规定谁在何时执行什么，RAG 提供参考写法。V8 在 Qwen2.5-Coder-7B-Instruct 上训练 LoRA 适配器，输出 Tamarin 代码。困难集中在监督数据、整份模型的一致性和评价标准。

## 其他代码任务提供了怎样的参照

Python 函数生成。　Codex 在公开代码上微调。HumanEval 给出函数接口和文档说明，通过执行单元测试评价功能正确性。作者也观察到长操作链和变量绑定会造成困难。协议建模把这项困难延伸到多个角色、多个会话和攻击者可见的数据。

SQL 查询生成。　PICARD 在微调后的 T5 解码过程中约束 SQL 候选，还用数据库执行测试评价查询含义。在协议任务中，测试还需要覆盖状态是否只能用一次、接收值是否属于当前会话，以及安全引理究竟断言了什么。

[Codex 与 HumanEval](https://arxiv.org/abs/2107.03374)　·　[PICARD](https://aclanthology.org/2021.emnlp-main.779/)　·　[Tamarin 建模手册](https://tamarin-prover.com/manual/master/book/010_modeling-issues.html)

## 我们实际遇到的三个障碍

监督样本的依据要能交代。　v30 数据整理了 9,035 条开发记录，覆盖 20 个协议或机制标签，其中 8,583 条分配给训练，452 条用于监测。训练迁移时移除了检索上下文中的资格、来源与审计字段，保留参考内容，避免把是否通过审核的标签当成解题线索。

训练数据统计　·　训练配置　·　权重回执

同叫动作计划，细节可能差很多。　部署示例把加解密、字段比较和状态创建编码为独立动作。本轮 14 份计划只把 56 次发送和 56 次接收编码为类型化操作，密码运算和接受条件写在自然语言字段里，小模型还要再解释一次。该差异对得分的影响尚未单独测量。

两种动作计划的输入对照

局部运算正确，实际使用的值仍可能错误。　Toy 明确要求 Alex 安装由两枚随机数派生的会话密钥。V8 首稿出现了正确的 KDF 表达式，但安装规则另用 Fr 生成新密钥并保存。修订稿又把名为 BothReachDone 的引理写成“若双方同时完成，则攻击者曾知道密钥”的全称条件，而原文问的是“是否存在双方均能完成的一次执行”。检查函数名、引理名甚至关键字，都容易漏掉这种语义变化。

Toy 原文　·　Toy 动作计划　·　V8 首稿　·　V8 修订稿

## 可主张的贡献及其实验依据

## 与前人相比解决到了哪一步

本项目首次把六类需求审核、动作计划交付和候选代码核对接在一起。对当前支持的要求，可以从原文定位到计划字段，再回到生成代码核对实际操作。要求发生变化时，审核人还能看到哪些旧确认失效。独立审核者是否因此更快、更准地找错，仍待盲评。

已有工作覆盖了这条流程中的多个环节。P2FGPT 从 Alice–Bob 规格抽取密码原语，借助 ProVerif 检查并修订生成结果。ModelForge 微调模型生成 CPSA 协议定义。我们的工程贡献是为 Tamarin 接通六类视图、动作计划、检索参考和 V8 LoRA，并分别核查解析、严格加载与参考判定。现有比较尚不足以确认领域首创或 LoRA 的独立增益。

[ModelForge](https://arxiv.org/html/2506.07010v1)　·　[P2FGPT](https://doi.org/10.1038/s41598-025-93373-y)　·　[生成分与分母](https://github.com/leezx2006/sylph-tr/blob/main/docs/research/results/2026-11-research-archive/reports/contributions/generation-table.csv)

## 哪些结果可以用来回答评委

检查与修复能做什么。　历史签名挑战受控试验中，52 个改变含义的变体通过了语法检查，启用源语义检查后全部被拒绝，16 个合法对照全部通过。在基础用例中，限定模板恢复了遗漏字段，也纠正了字段顺序。删除验证步骤的变体仍未恢复。此组证据支持已覆盖错误类型的检出和局部修复，尚未测量六类解译的准确率。

六类方案和 LoRA 的实测表现。　在 18 个开发协议上，使用六类计划、RAG 和 GPT-6.2 的修订稿得到 41.59 分，直接生成得到 34.53 分。移除 Otway–Rees 后两组同为 36.09 分，且模型配置不同。实际加载 V8 第 450 步权重的分支接收 14 个协议，首稿均未通过解析，修订后 1 份通过解析，0 份通过严格加载，文件级得分 0.00。

受控变体与修复对照　·　[逐协议结果与敏感性分析](https://github.com/leezx2006/sylph-tr/blob/main/docs/research/results/autosm18-20261124/Experimental_Results.pdf)　·　权重回执

## 可直接用于答辩的表述

“AutoSM 已经能让人沿协议的操作步骤检查模型。我们进一步让审核人沿一条原文要求，查清它约束了谁、哪把密钥和哪个接受条件，也能看见修改后哪些目标需要重审。到了代码生成阶段，我们让小模型同时读取需求、动作和参考，再核对它实际生成的规则。Toy 案例说明，即便模型写对了密钥派生函数，也可能安装另一把密钥。这正是我们要解决的建模偏差。”
