# 交付字段与认证事件的显式对应

日期：2026-09-04。阶段性交付，完整目标未完成；没有开展新的 LLM 泛化实验。

## 1. 本轮发现与修复

旧上层允许 Running 的参数叫 na、Commit 的参数叫 recovered_na，但没有声明它们对应。
底层性质编译器按变量名共享量词；不同名字可能产生两个独立变量，结论退化为“存在某次发送”，没有比较交付值。
这不表示变量名应全局合并：发送端和接收端必须保留各自的本地来源。

现在的链路仍是原 Requirement Plan → Semantic Action Plan → Protocol DSL → 唯一 Property AST 编译器 → Tamarin：

- Requirement Plan 的认证 security_intents 新增可选 received_agreement_fields，与原 agreement_fields 按顺序配对。
- Requirement Environment 的认证目标新增 argument_correspondence，逐对声明 running_ref / commit_ref。
- 显式映射须完整覆盖两个事件的全部参数、各出现一次、语义类型完全一致；未知字段、重复、缺项、错类型均拒绝。
- 没有显式映射而两个事件的参数列表不同，现在失败关闭，要求澄清；不再默默生成弱公式。
- 对映射中的每对参数，主机只在性质查询中生成共享逻辑变量。原规则、密码项、发送/接收、事件参数和知识来源不被重写。
- 未使用新映射且两端参数列表相同的旧接口继续使用原路径。不是宣称所有旧的弱目标都无条件兼容。
- 新语义带 event_argument_correspondence.concrete_refinement_unproved，真实证明通过也不能自动进入认证路径。

例如实际规则仍发射 FieldsSent(A,na)、FieldsDelivered(recovered_identity,recovered_na)，
而性质要求每个 FieldsDelivered(x,y) 对应之前的 FieldsSent(x,y)。这是**待证目标**，不是添加 Eq 限制假定两端相等。
映射保存在哈希绑定的 typed_action_ir.security_goals；最终 Property AST / spthy 可核对实际量词及事件模式。

本轮使用系统化排错、测试先行、完成前验证流程。新定向测试初始 5 项失败，暴露静默弱化和字段不支持；
schema 的既有精确字段白名单测试因新接口有意扩展而更新，未降低主机自有类型/公式的隔离要求。
复用了资料包 L1 对认证对象的区分、L3 对组合绑定的警示和 L6 对事件契约的方法；没有继承它们的安全定理。
本轮没有改 Property AST 的统一公式构造器，也没有新建另一条成功判定流程。

## 2. 真实 Tamarin 对照

运行：[event-binding-aa_c7tgf](../../artifacts/event-binding-aa_c7tgf/summary.json)。四个开发模型，每个 4/4 Rule Seal 通过，
完整静态检查均 passed、退出码 0。规则/静态预算各 60 秒，单引理 180 秒，内部 derivation 门限 59 秒。

| Sigfox 开发分支 | 实际交付 nonce | 字段对应性质 | 独立弱存在性探针 |
|---|---|---|---|
| identity-observed | 解密得到的 recovered_na | verified | 未运行 |
| identity-corrupt | 接收端另生成的无关 fresh nonce | falsified | verified |
| public_key-observed | 解密得到的 recovered_na | verified | 未运行 |
| public_key-corrupt | 接收端另生成的无关 fresh nonce | falsified | verified |

弱存在性探针只问“之前有过 FieldsSent”，其发送参数独立存在量化；同一个错误交付模型上它通过，而字段相等目标失败。
这是对语义缺口的正反证据，不能用弱性质通过代替强性质通过。
探针写入独立模型文件，不替换原安全目标。正确解密和错误交付都经过真实本地主链分析，没有用 mock 结果当证明。

四个模型都保留原 NotificationSecrecy、NotificationOrigin 和 NotificationReplayResistance：
前两者 verified，重放防护全部 falsified，可执行性全部 verified。合计 20 个原目标和 2 个独立探针，
16 个 verified、6 个 falsified；全部退出码 0、输出未截断，没有 timeout/unknown/tool_error。
这里的统计单位是引理，不是 22 个独立协议或生成样本。

全局 accepted 和 semantic_fidelity_passed 都是 false，新增映射均被 refinement 认证闸门阻断。
没有改变原模型让它忽然“安全”，也没有签发新证书。

实验使用已见过的 Sigfox 两个解释，明确属于开发回归。每个模型保存原 parent-input.json、新 input.json、完整原文、
variant ID 和新增建模假设。正确组增加观察事件/字段性质，坏组明确额外注入错误交付；坏组不是声称忠实于原协议。
长期密钥 at_most_once 是沿用上阶段的显式开发假设，没有独立文献保真审查。
没有新增 wire 消息、重放缓存或自动修复；模型调用数为 0，未读取 blind-oracle、隐藏参考修复或修改冻结矩阵。
本轮调用的是 canonical semantic-action 核心，不声称重测了 HTTP、UI 或自然语言 LLM 抽取。

## 3. Lean 的实际范围

新增 formal/experimental/EventArgumentCorrespondence.lean 和配套测试，复用已证明的 SignatureCryptoTerms.encode。
具体定义包括：带参数向量的 running/commit/other 观察事件、逐项编码的有限事件轨迹、按严格较早位置匹配的非注入认证性质。

三个定理：

1. 编码后的参数向量相等，当且仅当源参数向量相等。
2. 具体逐事件编码前后的有限轨迹非注入认证性质等价。
3. 字段认证蕴含弱存在性；另用可计算的两事件反例证明反向不成立。

测试包含错误交付 [1,2] → [1,3]：弱存在性成立而字段对应不成立。
没有把“模拟成立”作为定理参数，证明使用具体编码；Lean 输出只依赖 propext / Quot.sound，没有用户公理或 sorry/admit。
[运行日志](../../artifacts/event-binding-lean-c72dc860/axioms-and-tests.log)。模块与测试退出码均 0。

这仍**不是完整 refinement**：本模块的字段已按对应顺序排列；尚未证明任意命名字段映射的 Python 实现、
真实规则产生这些轨迹、同一步多事件的时间分组、妥协语义以及完整 Tamarin 多重集语义之间的对应。
观察事件是否忠实记录应用行为也仍需独立源语义证据；“字段性质证明通过”本身不能替代这一点。

## 4. 测试、修改与复现

新增 12 个定向测试；选定组件回归 **449 passed，5 subtests passed，180.96 秒，退出码 0**。
[JUnit](../../artifacts/event-binding-aa_c7tgf/regression.xml)。不是整个仓库所有测试；没有对历史 151 定理的正式包重新认证。

修改生产文件：

- src/sylph_tr/generation/requirement_semantic_plan.py：模型可见输入和确定性事件/目标生成。
- src/sylph_tr/generation/semantic_action_plan.py：映射校验、查询模式生成、保留实际事件参数。
- src/sylph_tr/benchmark/semantic_action_pipeline.py：新语义认证阻断。

新增 tests/test_event_argument_correspondence.py、tools/evaluation/run_event_correspondence_development.py、两个 Lean 文件；
更新 tests/test_requirement_semantic_plan.py 的公开 schema 断言和阶段文档。没有清理用户工作区或提交 Git。

真实开发对照（项目根目录，已有 Python 3.12.3 环境）：

```powershell
$env:PYTHONPATH='src;tests'
$env:PYTHONIOENCODING='utf-8'
python tools/evaluation/run_event_correspondence_development.py
```

每次运行都会创建新输出目录。组件回归的实际命令：

```powershell
python -m pytest tests/test_event_argument_correspondence.py tests/test_key_initialization_policy.py tests/test_sigfox_document_branches.py tests/test_semantic_pair_fields.py tests/test_protocol_dsl.py tests/test_semantic_signature_key_identity.py tests/test_frozen_document_model_workflow.py tests/test_document_contract_runtime.py tests/test_protocol_document_contract.py tests/test_canonical_tamarin_resolution.py tests/test_signature_source_admission.py tests/test_semantic_action_server_adapter.py tests/test_signature_goal_llm_adapter.py tests/test_semantic_v3_server_adapter.py tests/test_proof_summary_uniqueness.py tests/test_semantic_action_pipeline.py tests/test_semantic_asymmetric_encryption.py tests/test_requirement_semantic_plan.py tests/test_semantic_action_plan.py tests/test_benchmark_server.py tests/test_signature_public_key.py -q --tb=short --junitxml=artifacts/event-binding-aa_c7tgf/regression.xml
```

Lean 构建命令见 formal/experimental/README.md。git diff --check 通过。

## 5. 哈希与边界

Git HEAD 40542017b67da64916caa342f77213570c0f45e4，工作区仍是已有修改加本轮修改，不是干净发布。
使用现有 WSL Tamarin 1.12.0 / Maude 3.2.1 和 Lean 4.33.0；工具原件路径、版本和哈希见上阶段
[密钥初始化报告](signature-key-initialization-20260904-zh.md)，没有重新部署。

| 本轮源码 | SHA256 |
|---|---|
| semantic_action_plan.py | b9f2570880cde71185a67ee719ebbaa2ca38419ec7b1a7dc33afbd6d1dbd31a5 |
| requirement_semantic_plan.py | c4d4ef056b3dfe3e925c7a0edd6cfba39378e6a1af438a41b61397e9285b7588 |
| semantic_action_pipeline.py | ca86795800697c0d6c4793ac4ddd4a124510fe47b46f6eab9205482998aac0a8 |
| test_event_argument_correspondence.py | ce70317c7c726f4b3d1525ae79f02ea230cf39f5806dd36f086f7b29a4cf2887 |
| test_requirement_semantic_plan.py | 9484f751d0cfb3da028d4231e829eb8cd9cfcdbf0c2282dc029c3adb60887a0b |
| run_event_correspondence_development.py | 79fed8217ff39e59b79ec4eed5d47d98c2e0e1cf8223188565b924dac2e727b9 |
| EventArgumentCorrespondence.lean | b7ae02773b1fe7ae521d18b6f565701b30a449452209518f5c68317efce5db53 |
| EventArgumentCorrespondenceTests.lean | 965a903cdb2b7bec5a6c8be0701f2fccd26f5e42099677eeac08b6942de70078 |

| 模型 | SHA256 |
|---|---|
| identity-observed | c0c019b35b4935ec7ac54d497dd86ce06682fd75b923f934a0e1990c1646fb2f |
| identity-corrupt | d540d7f656050392e72e27842c814891f1d673df53346752bd20c08ac00e2482 |
| public_key-observed | a1e5cd59d2df7329c96d4c7afdfc232a102f7af580904e06ecffb1323140189f |
| public_key-corrupt | e3ec274fd3209814a160f42fd1752a8b93d50cc59c6a676c1e2f7189c8be4ac0 |

下一步应把这些具体项、知识与事件定义连接为可核查的源/目标状态语义和编译证据，再推进有明确权限的组合搜索与 RAG 修复。
完整目标不因本轮对照通过而缩减。自然语言完整保真、完整协议安全认证及陌生协议生成提升都未完成；生成能力提升**尚未验证**。
