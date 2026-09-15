# 首批职责拆分：语义编译与工作流数据

本说明限定 2026-09-10 首批拆分的职责、兼容要求和验证范围。拆分对象是 `src/sylph_tr/generation/semantic_action_plan.py` 以及 `benchmark/server.py` 内的任务数据类。它不代表整个仓库的模块整理已经完成，也不改变协议语言、安全检查、错误码、修复策略或证明权限。

后续第二批已经继续拆分后端运行编排，当前职责位置见 [后端运行模块说明](backend-runtime-modules-zh.md)。本文以下行数与测试数字保留为首批记录，不代表第二批完成后的当前布局。

## 职责与依赖

以下文件均位于 `src/sylph_tr/generation/`。

| 模块 | 职责 | Semantic Action 内部依赖 |
| --- | --- | --- |
| `semantic_action_types.py` | 版本与类型常量、错误类、`SemanticType`、类型解析、基本字段检查、作用域／类型／密钥辅助检查，以及 `_dsl_type` | 无 |
| `semantic_action_environment.py` | `RequirementEnvironment` 与完整需求环境验证 | types |
| `semantic_action_schema.py` | 动态操作 schema、角色能力域、单步骤补丁 schema | types、environment |
| `semantic_action_scheduling.py` | 发送／接收阶段展开、状态输入重排、继续执行所需状态的预检查、稳定拓扑调度 | types、environment |
| `semantic_action_elaboration.py` | 完整计划的确定性细化；作用域、值来源、证据、状态及需求关系检查；生成 Typed Action IR | types、environment、scheduling |
| `semantic_action_repairs.py` | 应用计划补丁和已有确定性局部修复 | types、environment、elaboration |
| `semantic_action_plan.py` | 兼容入口：显式重导出旧名称，并保留 DSL 投影与完整编译入口 | 上述模块，以及现有 Protocol DSL 编译器 |

现有的 `bounded_signature`、`authentication_evidence` 等支持模块继续负责各自规则；它们不因此获得新的语义或证明权限。`_dsl_type` 必须位于 types，因为环境验证与 DSL 投影都需要它。`apply_semantic_action_plan_patch` 会重新细化候选，应属于 repairs；生成补丁 schema 的 `semantic_action_plan_patch_contract` 属于 schema。

叶模块不应反向导入兼容入口。需要共享类型时直接引用 types，需要需求环境时引用 environment。特别注意 `bounded_signature` 的错误类导入：应使用唯一的 `SemanticActionError` 定义，避免通过 facade 形成隐蔽循环。

## 兼容边界

原有 `from sylph_tr.generation.semantic_action_plan import ...` 调用方式继续成立。原模块已经被其他文件使用的类型、错误类、常量、公开函数和辅助名称，都应显式重导出。重导出是同一个 Python 对象的别名，不能复制定义，否则 `isinstance`、异常捕获及类型比较可能改变。

本批优先移动既有函数体，保留输入输出、异常路径、执行顺序和数据结构。文件位置变化本身不应改变需求环境的规范化结果、动态 schema、Typed Action IR、DSL 或生成的 Tamarin 文本。生产源码指纹发生变化则是预期行为。

重导出不能自动保留所有 monkeypatch 行为：一个函数执行时使用其定义模块的全局名称。函数移动后，替换 facade 上的同名辅助函数，未必影响叶模块内部调用。当前已找到的编译器故障注入主要替换 `sylph_tr.benchmark.semantic_action_pipeline.compile_semantic_action_plan`；保留这个调用点，可以保留这些测试的注入边界。若以后替换新模块的内部依赖，应在实际使用该名称的模块中替换。

## 源码身份与开发脚本

服务的完整生产源码身份由 `benchmark/server.py` 中 `_LOADED_SOURCE_FILES` 和 `_server_source_identity` 负责。二者递归枚举 `src/sylph_tr` 下的 Python 文件，新模块自动进入源码集合。本轮还为独立的 `_VERIFICATION_SEMANTICS_FILES` 和 `_generation_runtime_code_sha256` 显式列表补入 `workflow_models.py`、原兼容入口和六个新语义模块，避免只绑定旧入口。七个新文件均有独立的内存哈希扰动测试。不能把旧已加载身份或旧缓存证据直接当作新源码的证据；本轮未重启服务，也未重签历史证书。

以下开发工具使用显式文件列表或直接读取旧大文件。对 `pyproject.toml`、生产源码、常规测试入口、环境入口及 README 的定向检索未发现它们被现行运行入口调用；找到的调用说明位于带日期的研究记录中。因此本批将其作为历史开发／诊断脚本保留，不修改、不运行。下面只记录未来复用时需要单独处理的事项。

| 工具 | 维护要求 |
| --- | --- |
| `tools/evaluation/verify_session_key_consistency_tamarin.py` | `source_paths` 应保留 facade，并加入六个新模块，使运行前后源码稳定性检查覆盖实际实现。 |
| `tools/evaluation/run_transcript_binding_development.py` | 采集与复制源码时同时包含 facade 和六个新模块。 |
| `tools/evaluation/run_verified_state_development.py` | 单个 `semantic_action_plan_sha256` 不再代表完整实现；需要同时记录新模块的路径与哈希。 |
| `tools/evaluation/compare_key_consistency_adapter_baseline.py` | `before_sources` 原来在旧模块文本内修改需求验证器。验证器移动后，应同步调整目标模块名和源码路径到 environment，并保留替换唯一性检查。 |

其他按整个 `src/sylph_tr` 递归采集源码的工具自然包含新文件。验证器可执行程序指纹、模型文本哈希和生产源码指纹是不同对象；不能因为拆分就把旧证据中的身份字段改写成新值，也不能将历史脚本仅采集旧 facade 的摘要归属于拆分后的完整实现。本文不授权运行历史实验或重新生成证明材料。

## 本批验证范围

验证应关注移动代码可能破坏的边界，而非重复验证全部协议理论：

1. 在新进程中按不同顺序导入 facade 与六个模块，检查无循环导入；旧入口与新定义的类型、错误类保持对象身份一致。
2. 对已允许的自建小输入比较拆分前后的规范化环境、操作 schema、细化结果、投影结果和编译文本；同时比较非法输入的错误码与路径。
3. 检查单步骤补丁仍会调用实际细化器；检查既有 pipeline 编译器注入点仍被执行。
4. 检查服务源码枚举包括 facade 与六个新文件；若使用显式源码采集工具，检查其清单同样完整。

这些检查无需调用 LLM 或证明器。已发现的接口阶段不一致、补丁表达范围等行为问题，不能混入纯结构拆分后当作自动解决；它们需要各自的变更和回归依据。

### 拆分前已知测试失败

首批选定回归在拆分前记录为 189 通过、1 失败。失败项是 `tests/test_semantic_asymmetric_encryption.py::test_unproved_crypto_extension_cannot_enter_certified_acceptance`，最先失败于 `executability_proved is True`。

独立临时目录诊断确认：实际返回 `evidence_binding_rejected`，错误码为 `proof.queue_identity`，原因为 `proof toolchain identity is unknown or unsupported`。该测试只导入 `test_semantic_action_pipeline.adapter`；工具链身份替身却定义在后者模块的局部 autouse fixture 中，导入 adapter 不会让这个 fixture 自动作用于前者。因此测试的假执行器在队列身份检查处被拒绝，尚未到达它要检查的实验扩展认证阶段。

仅在独立诊断进程中临时应用同款工具链替身后，原测试断言全部成立：返回 `experimental_refinement_required`，最终 `accepted` 仍为 false。此对照只执行 `tests/fake_tamarin.py`，不是实际协议证明；没有修改生产代码、测试或历史队列。本批将其归类为既有测试 fixture 作用域问题，不能算作拆分引入的回归，也不能据此宣称生产安全性质已被证明。

上述扩展回归最终已全量执行，未排除最后一项认证测试。`test_semantic_signature_key_identity.py::test_new_key_identity_extension_cannot_certify_without_refinement` 同样在 `proof.queue_identity` 处拒绝假执行器；该测试同样只导入 adapter，没有获得另一模块的局部 fixture。两个失败均保留，不修改旧测试或生产身份检查。`test_structured_plan_transport.py` 因缺少 `jsonschema` 而跳过，跳过不计入通过。

## 后端任务数据类

`benchmark/workflow_models.py` 集中维护 `BenchmarkJob`、五种 `WorkflowPayload`、`CanonicalWorkflowJob` 和 `GenerationRequest`，共八个数据类；还包括其兼容别名、两个默认常量及候选宽度计算函数。类定义和该函数的 AST 与提取前一致，公开序列化继续调用原有严格验收与展示保护。

`benchmark/server.py` 显式重导出旧名称，因此现有导入不必一次性迁移。新数据模块可以独立导入、序列化，不加载 HTTP 执行模块。实际任务运行、HTTP handler、信任注册、重试与恢复仍位于原服务模块，本轮未新建平行工作流。

Python 类／函数的定义模块随拆分而改变。旧名称可导入、同一对象可捕获和判型，不等于任何反射或内部 monkeypatch 都完全不变；新代码应直接依赖职责模块，既有调用方可继续使用兼容入口。

## 实际验证结果

- 语义入口：3930 → 570 行；六个职责模块分别为 260、671、265、568、1115、714 行。
- 后端入口：14423 → 13725 行；任务数据模块 753 行。
- 32 个原语义函数／类以及八个后端数据类和宽度函数的 AST 保持一致；这不是完整行为等价或形式化 refinement 证明。
- 两个公开合法输入的完整编译结果、schema 哈希以及一个负例的错误码、路径、内容与拆分前一致。
- 最终 16 文件联合回归：390 passed、2 failed、1 skipped，另有 45 subtests passed。新增模块边界测试 44 项全部通过。
- 没有调用真实 LLM 或 Tamarin；接口测试使用独立本地实例和测试替身。不能据此宣称生成成功率或协议安全性提高。

详细结果与复现命令位于 `artifacts/module-refactor-20260910/REPORT-zh.md`。

## 未在本批处理的部分

facade 中保留的 DSL 投影与编译入口、elaboration 中的长函数，以及其他 runtime、workflow 和 server 内的超长函数，仍可能需要后续整理。首批目标是建立清晰依赖方向和可验证兼容边界，不是仅通过文件变短宣称全库架构整理完成。
