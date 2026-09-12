# 六类协议需求输入组织：2026-09-12

## 本轮交付

在已有 canonical semantic-action 工作流上增加 `protocol_requirement_brief` 阅读导航，不新增 DSL、成功端点、模型调用阶段或协议模板。

导航由主机从当前已公开的依赖视图与文档约束生成。原始自然语言、公开 RequirementEnvironment、原始约束、动作 schema 和验证流程保持不变。

| 分类 | 提供的信息与入口 |
| --- | --- |
| participants / 参与方 | 角色 ID、完整可见时的角色数、职责阅读问题 |
| cryptography / 密码技术 | 已声明密钥用途、消息与绑定关系入口；不据此声称覆盖全部原语和等式 |
| initial_trust / 初始信任 | 初始知识、密钥所有权和受信来源入口 |
| interaction / 交互约定 | 消息 ID、检查与执行依赖入口；消息列表顺序不解释成执行顺序 |
| state_and_threat / 状态与攻击条件 | 状态 ID、生命周期入口、公开妥协义务；缺失信息不默认补全 |
| goals / 目标 | 公开目标义务入口与事件前提；事件存在不等于安全目标完整或已证明 |

分类使用英文机器字段和阅读问题，与已有英文动作接口一致。`context_refs` 指向同一请求中的已有字段，不是文件路径。每类按 ID 引用既有公开固定义务和设计孔洞，原值与原文引用继续放在 `document_constraints`，避免复制全部数据。

## 接入位置

- `src/sylph_tr/generation/semantic_action_context.py`：增加纯函数 `protocol_requirement_brief`，无检索、文件读取、模型或证明调用。
- `src/sylph_tr/benchmark/runtime_retrieval.py`：共享 `_workflow_prompt_guidance` 加入六类导航，因此调用该入口的需求/动作生成、修复路径统一获得导航。
- `tests/test_protocol_requirement_brief.py`：新增导航及 App CLI 实际请求构造测试。
- `tests/test_retrieval_search_server.py`：扩展已有生成、局部修复、重试和 RAG 开关的真实载荷检查。

没有改动独立的历史配对实验载荷构造器，也没有改写冻结实验。新导航不是 RAG 内容，RAG 关闭时仍然提供；原检索条目、隔离与绑定保持原样。导航另有自身内容摘要；现有调用记录继续保存真正发送的消息。

## 不补造语义与信任

- `model_existing` 必须保持原协议行为，包括漏洞；不能为了获得证明而改协议。
- `synthesize_new` 不增加超出当前合同和动作 schema 的设计权限；额外孔洞仍需明确授权。
- 未结构化的信息标为 `not_structurally_extracted`。这不代表原文没有写，也不是自动阻断或免责条件。
- 没有初始结构时不报告“零角色”；依赖视图截断时不声称可见角色数是完整角色数。
- 密钥种类不自动推导具体算法或完整等式理论。
- 不读取隐藏 Property AST、参考模型或审核材料，不把它们摘要给模型。
- 不把 Running/Commit 的存在解释为注入认证等具体性质。
- 保留 `authority=public_input_navigation_not_acceptance`，不授予严格成功或保真资格。

## 测试与证据

按测试先行流程执行：

1. 修改前既有专项基线：36 passed。
2. 新增要求修复前：8 failed、7 passed；六类函数缺失及生成/修复载荷缺失已复现，见 `artifacts/protocol-brief-20260912/red.xml`。
3. 中间运行 13 passed、2 failed：新测试用宽泛子字符串检测隐藏字段，误命中了说明文字 `event_preconditions_are_not_security_goals`。已改为实际 JSON 字段及独立隐藏目标 ID 检查，不删除保密要求。中间记录保留在 `green.xml`（文件名不代表成功）。
4. 最终相关回归：93 passed，见 `final-regression.xml`。

覆盖六类顺序、角色/消息/状态标识、任务模式、固定约束和允许孔洞、未知信息、截断、候选绑定、确定性、不修改输入，以及隐藏数据标记不可见。

DeepSeek 的实际 HTTP 请求构造、App CLI 的实际 prompt/schema 构造都经过离线替身测试。生成与单步修复的六类视图实际进入请求；RAG 开关未被改写。重试复用不变检查点时没有新增模型调用，仍保持未严格接受。

测试使用公开样例和独立目录。外部模型进程/网络及证明边界由测试替身替换，编译器仍运行。不能把这些结果解释为真实 LLM 成功率提升或真实 Tamarin 新证明。

## 可复现命令

在项目根目录运行：

```powershell
python -m pytest tests/test_protocol_requirement_brief.py tests/test_retrieval_search_server.py tests/test_requirement_clarification.py tests/test_retrieval_search_context.py tests/test_sketch_guidance.py tests/test_retrieval_search_cross_layer.py tests/test_structured_plan_provider_boundary.py -q --tb=short
```

本轮完整产物位于 `artifacts/protocol-brief-20260912/`：

- `source-manifest.json`：四个改动代码/测试文件 SHA-256、Git HEAD、当时工作区状态及请求样例路径。
- `brief-example.json`：从实际构造的离线测试请求中提取的六类视图。
- `verification-run1/`：独立测试数据，包含生成/修复请求及 App CLI 请求样例。
- `red.xml`、`regression.xml`、`final-regression.xml`：分阶段测试结果。

Git HEAD：`40542017b67da64916caa342f77213570c0f45e4`。工作区原本有大量未提交修改；本轮未清理、提交或重置，HEAD 不能单独代表本轮运行源码。

## 剩余边界

这是一轮输入组织调整，不是完整自然语言抽取器：原文中的功能目标、威胁和妥协条件若尚未进入现有公开结构，导航会明确提示继续读原文或使用已有澄清流程，不擅自生成字段。没有增加 Web 六栏编辑表单，也没有实现新的分阶段生成器。

本轮未调用付费 LLM，未运行真实生成小测或 Tamarin，未改变任何性质、检查器和验收规则。未启动、停止或重启服务：源码已更新，现有服务是否热加载本轮修改未验证，不能声称正在运行的服务已经生效。

测试先行使缺失的交付行为先被观测；系统性诊断纠正了测试误报；完成前验证提供了本轮新鲜回归证据。生成能力是否改善仍需另行进行真实 LLM 对照实验。
