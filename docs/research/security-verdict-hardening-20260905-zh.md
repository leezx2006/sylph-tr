# 三项安全判定缺陷修复报告（2026-09-05）

## 1. 范围与结论

项目：`C:\Users\Leezx\Documents\ChatGPT\论文B\sylph-tr-paper-b`。

本轮只修复注入认证变量捕获、恢复/缓存证据绑定、旧证据严格验收绕过，以及它们直接涉及的调用点。没有扩库、调用付费 LLM、启动生成实验、读取 `blind-oracle.json`、改变冻结实验、重部署工具链、提交 Git 或清理用户文件。

| 项目 | 本轮判定 | 证据概要 |
|---|---|---|
| 注入认证公式变量捕获 | 已修复且验证 | AST 层确定性新鲜命名；真实 Tamarin 正反例与独立手写参考公式一致 |
| 证明恢复与缓存绑定 | 已修复且验证 | 实际字节/性质/工具链/参数绑定、记录认证、原始输出复核；真实队列拒绝修改模型后的旧成功 |
| 旧证据兼容路径绕过严格验收 | 已修复且验证 | 缺少新版证据或外部可信上下文时拒绝；保留历史记录可读性；当前有效证据通过验签和绑定测试 |

这里的“验证”指本轮列出的测试及工具调用，不是全项目无漏洞证明，不是完整 Python→Tamarin refinement，也不是 LLM 生成成功率提升。

## 2. 根因与最小修复面

### 2.1 注入认证变量捕获

旧编译器用 `f"{variable}2"` 构造第二个 Commit 的参数；外层已有 `a2` 时，`a` 的重命名会捕获该绑定。重复参数会产生重复绑定。共享构造器仅按裸名称去重，还可能把消息 `j` 与时间 `#j` 混淆。

修复在 `src/sylph_tr/generation/property_ast.py`：

- 先收集 trigger、witness、其他事件及 compromise exceptions 的变量，再用一个确定性名称分配器分配新增消息和时间变量。
- 通过 AST 参数映射进行重命名；没有使用全局字符串替换。
- 重复字段共享同一个重命名后的变量；`unique_by` 字段保留原绑定。
- witness 去重按 `(sort, name)`，避免消息/时间变量互相删除。
- 已降为标量复合项的底层 DSL 不具备安全恢复绑定来源的信息；直接调用共享构造器而传入冲突重复绑定时明确拒绝，不猜测重命名。

没有改变 `unique_by`、Running/Commit 方向或时间先后条件。

**独立定义限制（不是本次变量修复的成果）**：当前公式表示“每个 Commit 有更早的匹配 Running，且每个 `unique_by` 值至多一个匹配 Commit 时间点”。它不等同于一般的 Running 实例与 Commit 实例之间的注入映射：同一键对应两个不同 Running 时仍禁止两个不同时间的 Commit；同一时间点的事件多重性不由该公式区分。键是否真正代表会话/运行，仍须由协议 freshness、状态和事件语义证明。本轮没有悄悄补设该前提或改变定义。

### 2.2 恢复与缓存证据绑定

旧恢复流程跳过 `verified` 行时没有重新核对模型实际内容；缓存外层 `status`/`proof_key` 和摘要不能证明内部工具结果成立，也不能证明来源可信。

修复在 `src/sylph_tr/verification/resumable_proofs.py` 和直接依赖的 `environment.py`：

- 新队列、引理状态、缓存格式为 `2.0`。身份绑定模型实际 UTF-8 字节、完整性质集合、引理名称/轨迹量词、工具链、证明参数、证据版本。
- 创建、恢复、缓存命中、执行后、最终端点均核对身份；未经服务端队列复核的 JSON 不能产生证明成功。
- 摘要用于完整性校验；独立本地密钥的 HMAC-SHA256 用于认证队列和缓存来源。两者分别校验。
- 即使记录重新计算摘要、甚至测试中重新认证，内部 `tool_error`、非零退出码、错误目标、截断/矛盾输出仍不能变成 `verified`。
- 对结论性输出重新检查目标唯一匹配、量词、退出码和真实文本判定；不信任外层状态。
- 每次调用使用独立、字节一致的执行快照，并在前后核对快照、公开模型及工具链。使用进程级运行锁，阻止另一个恢复器将活跃工作误当作崩溃。
- 原子写入采用临时文件、刷盘、替换；Windows 短暂共享锁只做有界重试，不截断已有证据。
- 不识别的执行器、未绑定的外部依赖/参数、错误版本失败关闭。本地 WSL 适配器和实际 Tamarin/Maude 二进制均入指纹。
- 单引理时限记录在每次证据中。仅提高资源时限不会无故重跑既有有效证明；旧 timeout 不会因此自动成为成功。改变性质、关键参数或工具链会改变身份。

`src/sylph_tr/benchmark/semantic_v3_workflow.py` 仅将服务拥有的队列传给端点验证器，避免继续依赖裸 manifest。

### 2.3 旧证据兼容路径

旧 `workflow_acceptance` 在缺少 `artifact_bindings` 时能凭三个历史哈希直接返回成功；缺少 `strict_acceptance`、旧/未知版本和三个 false 端点也没有阻断该分支。

修复在 `workflow_projection.py`、新增的 `workflow_evidence.py`，及 `server.py` 的公开状态投影：

- 读取历史记录与严格接受分离。旧成功记录可显示，但为 `legacy_unverified` / `needs_revalidation`，不计入 accepted。
- 严格验收需要三个端点均成立，且有独立传入的冻结任务/Property AST/目标集合及受信 reviewer 公钥；不从生成器结果取信任根。
- 必须有非空可执行性和安全性质集合；引理/量词/覆盖与冻结任务一致。缺失、重复、删目标、空集合不通过。
- 核对实际模型中的规范编译公式和目标声明，核对 Property AST、模型、证明报告、保真审查、任务与证据链之间的绑定。
- 原始证明输出重解析；未知版本、删除版本、缺少绑定、矛盾状态不再降级到宽松分支。
- 沿用既有 Ed25519 保真证据验签，并检查 reviewer allowlist。签名绑定完整审查、原始证明报告和冻结任务；摘要不是授权。
- 只改公开展示的状态，不重写历史对象、模型或落盘证书。

重要兼容性后果：旧 generic workflow 没有独立冻结目标与签名审查时会被拒绝。新增验证 API 能接受完整有效证据，但本轮没有新增签发服务或自动把旧结果升级为可信结果。

## 3. 测试先行证据

所有下列路径相对于专用产物根 `artifacts/security-verdict-hardening-20260905/`。红灯日志保留；不得将它们当作最终失败或覆盖成绿灯。

| 缺陷 | 修复前实测 | 修复后专项 |
|---|---|---|
| 变量捕获 | `property-red.xml`：12 失败、7 通过 | `property-green-final.xml`：23 通过 |
| 队列证据 | `queue-red.xml`：19 失败 | `queue-green-final.xml`：37 通过 |
| 旧证据验收 | `workflow-red.xml`：3 失败 | `workflow-green.xml`：20 测试、45 子测试通过 |

额外保留的红灯：公式/模型失配、畸形合同、矛盾汇总状态、公开展示状态、队列调用点、并发恢复和 Windows 原子替换。`queue-regression.xml` 中的 Windows 共享锁失败并未隐藏，后续对应回归通过。

两个旧服务器测试原来要求历史证据也可成功，与本次修复要求直接冲突。只在这两个方法中改为断言“生成循环完成、内容可读、历史数据不变、严格验收拒绝”，没有删除生成/恢复过程断言。修复前后分别保留在 `workflow-server-regression.xml` 和 `workflow-server-regression-green.xml`。

主代理最终重新运行的不重复测试集合：

| 最终报告 | 测试结果 |
|---|---|
| `final-regression.xml` | 189 测试、48 子测试通过 |
| `final-compiler-callers.xml` | 230 测试通过 |
| `final-server-regression.xml` | 5 测试通过、63 个不在本次选测范围 |
| 合计 | 424 测试、48 子测试通过；不是全仓库测试总数 |

JUnit 把子测试也写成 testcase，因此第一份 XML 的 `tests=237`；不能将其再与 48 子测试相加。单元测试用外部进程边界替身，不冒充真实 Tamarin 调用；真实结果另列。

## 4. 真实 Tamarin 结果

### 4.1 注入认证正反例

目录：`real-property-20260905T085749Z-fbac8f4b/`，`report.json` 的 `passed=true`。

| 模型 | Executable | Noninjective | Authentication | 独立手写 ReferenceAuthentication | TwoCommits |
|---|---|---|---|---|---|
| 一个 Running、可重复 Commit | verified | verified | falsified | falsified | verified |
| 一个 Running、线性状态仅允许一次 Commit | verified | verified | verified | verified | falsified |

2 次新静态检查、10 次新引理证明；全部退出码 0，无缓存。独立参考公式不是被测编译器的输出。每条证明的命令、输出、输入哈希、结果哈希、版本和前后源码/工具链哈希已保存。

### 4.2 独立队列

目录：`real-queue-01/`，`summary.json` 的 `passed=true`。

- 新静态检查通过，`Reach` 和 `Unique` 两个新证明 verified。
- 另一个同身份测试 job 命中 2 个有效缓存，新增证明尝试数为 0。
- 仅修改新建测试 job 的模型后，端点为 false，恢复报 `model bytes, properties, toolchain, or parameters drifted`。
- 损坏新建测试缓存的内部结果并重算摘要，仍被认证检查拒绝。
- 历史审计队列、生产队列、用户缓存未作为证据或被改动。

该目录故意包含失配数据，`contains_intentionally_invalid_evidence=true`。其中本地 `.proof-evidence-key` 是测试专用秘密，不能打入公开 artifact 或作为发布签发密钥。目录不是可认证协议库。

### 4.3 工作流真实证据验收集成

目录：`real-workflow-20260905T090731Z-0702d5e1/`，`report.json` 的 `passed=true`。

- 1 次新静态检查、2 次新证明，`Executable` 与 `Secrecy` 均 verified、退出码 0。
- 8 项验收调用均符合预期：正确绑定证据接受；删绑定、跨候选、跨任务、不受信 reviewer、三个端点分别置假均拒绝。
- 6 次已有输出重解析单独计数，0 次缓存复用，不冒充新的证明调用。
- reviewer 私钥为内存中的临时测试密钥，未持久化或写入生产 allowlist。gate/closure 和审查为明确标记的开发夹具；此测试不等于生产签发或独立专家保真审查。

### 4.4 计数口径

| 验证部分 | 新静态检查 | 新引理证明 | 有效缓存复用 | 验收中的输出重解析 |
|---|---:|---:|---:|---|
| 注入认证正反例 | 2 | 10 | 0 | 结果分类不另算新证明 |
| 证明队列 | 1 | 2 | 2 | 每次证据核验重解析；未另做次数插桩 |
| 工作流证据集成 | 1 | 2 | 0 | 6 次（已插桩） |
| 合计 | 4 | 14 | 2 | 不与新证明相加；不声称全局重解析总次数为 6 |

没有读取历史输出来冒充新证明。LLM 调用数为 0；所有实际调用均使用新建测试模型和目录。

## 5. 可复现命令

在项目根目录执行；测试使用临时目录。实际运行器不覆盖既有输出目录：正反例和工作流运行器自动新建带时间戳/随机后缀的目录，队列运行器需要给出新目录。

```powershell
Set-Location -LiteralPath 'C:\Users\Leezx\Documents\ChatGPT\论文B\sylph-tr-paper-b'
python -B -m pytest -q tests/test_property_ast.py tests/test_property_formula_hygiene.py tests/test_property_templates.py tests/test_protocol_dsl.py tests/test_workflow_projection.py tests/test_workflow_legacy_public_status.py tests/test_resumable_proofs.py tests/test_proof_evidence_binding.py tests/test_proof_summary_uniqueness.py tests/test_proof_toolchain_environment.py tests/test_semantic_v3_workflow.py tests/test_semantic_v3_server_adapter.py tests/test_obligation_workflow.py tests/test_compiled_attack_property_contract.py
python -B -m pytest -q tests/test_event_argument_correspondence.py tests/test_event_compilation_check.py tests/test_executable_protocol_operator.py tests/test_operator_attack_slice_binding.py tests/test_protocol_sketch.py tests/test_repair_decision.py tests/test_requirement_semantic_plan.py tests/test_semantic_action_plan.py tests/test_sigfox_document_branches.py tests/test_signature_goal_search.py tests/test_signature_operator_search.py tests/test_verifier_conditioned_rag.py
python -B -m pytest tests/test_benchmark_server.py -q -k 'restored_accepted_workflow_rejects_artifact_drift or health_tolerates_null_optional_artifacts_from_recovered_workflow or running_workflow_restores_as_interrupted_without_execution or generation_workflow_runs_real_langgraph_closure_loop or typed_dsl_canonical_workflow_accepts_codex_provider'
python -B tools/evaluation/verify_property_hygiene_tamarin.py
python -B tools/evaluation/verify_proof_evidence_binding.py --output artifacts/security-verdict-hardening-reproduce/new-queue
python -B tools/evaluation/verify_workflow_evidence_tamarin.py
git diff --check
```

运行器强制把此工作区 `src` 放在导入路径首位。裸 Python 在本机可能导入 `D:\sylph-tr\src` 的已安装副本，不能用该副本宣称验证了此工作区。pytest 由本项目配置选择 `src`。

## 6. 工具链与版本绑定

使用已有 `tools/environment/tamarin-wsl.cmd` → PowerShell → WSL Ubuntu 24.04，无重新部署。

| 实际程序 | 版本 | SHA-256 |
|---|---|---|
| `/usr/local/bin/tamarin-prover` | 1.12.0 | `9d3fcbaa65aeea244cff5b8074338d129427161cc8b02e5aee72d30ee072acc9` |
| `/opt/maude-3.2.1/maude.linux64` | 3.2.1 | `9eded3b48756c9a38c130fdf9616d193a4e28e1f118e066f32908353adef7698` |

队列和工作流采用项目规范 JSON 编码（UTF-8、`ensure_ascii=False`）的工具链指纹：`e3450daaf6c02e255d2e65cfb2187de2f74f5c621ccbeefac875ad9efab6605a`。注入认证独立运行器在自身报告中使用 ASCII 转义 JSON 编码，记录为 `c79a293d39737f7fb29e944c4b00e4346924484941bb8fea45f8c7bfbf86b839`；两个 `toolchain.json` 内容一致，不能脱离序列化口径直接比较这两个摘要。模型本身始终使用实际文件字节 SHA-256。完整执行器链哈希见真实证明报告。工具链发现专项红/绿日志在 `artifacts/proof-toolchain-fingerprint-20260905/`。

Tamarin 自报 revision `82780bbaf3328a45f624ddb41e51bf75425f851c` **with uncommitted changes**。这里只声明绑定并测试了这些实际二进制，不声明它们是干净的上游发行构建，也未证明完整动态依赖闭包或发行来源真实性。

## 7. 信任与尚未覆盖的边界

1. 队列 HMAC 信任服务账户、执行代码和本地密钥。不能抵御能读取/修改该密钥的同用户恶意进程或管理员。磁盘摘要不是来源认证，HMAC 也不是独立证明内核。
2. 稳定快照、运行锁和前后校验覆盖测试中的模型/执行器变化；不宣称抵御已控制运行器、内核或同权限写入的恶意进程。
3. 工作流验签说明允许的 reviewer 签署了固定内容，不自动证明其自然语言判断正确。测试 reviewer 只用于验签/绑定回归，不能冒充独立专家审查。
4. 模型/Property AST 的规范公式比对是受限编译输出的漂移检测，不是完整 Tamarin 解析器或语义 refinement。任意等价手写公式不自动获得接受。
5. 注入认证保留现有 `unique_by` 的条件性语义，未把它改成一般协议上的任意事件实例注入映射。调用者仍须证明事件、会话标识和需求的对应关系；字段唯一性不能代替完整协议保真。
6. 旧 schema、未知工具链、损坏缓存保留审计价值，但不能自动迁移为当前可信证据。需要独立新队列/新证据重验；本轮不改写历史 store。
7. 没有验证所有密码协议、完整标准合规、计算安全、实现安全或新协议生成质量。未做全量实验或全服务器测试；不把缺失、unknown、timeout、tool_error 当成功。

## 8. 修改清单与 Git 状态

本轮生产代码：`property_ast.py`、`resumable_proofs.py`、`environment.py`、`workflow_projection.py`、新增 `workflow_evidence.py`；以及 `semantic_v3_workflow.py` 的端点调用和 `server.py` 的公开状态投影。没有借机统一所有 workflow。

新增测试：`test_property_formula_hygiene.py`、`test_proof_evidence_binding.py`、`test_proof_toolchain_environment.py`、`test_workflow_legacy_public_status.py`。调整直接相关的 `test_resumable_proofs.py`、`test_workflow_projection.py`、`test_semantic_v3_workflow.py` 和 `test_benchmark_server.py` 的两个旧验收契约。

`tests/test_proof_summary_uniqueness.py` 和 `src/sylph_tr/verification/proofs.py` 是工作区已有修改，本轮复用并回归，没有将这些已有修改冒称为本轮实现。

Git HEAD：`40542017b67da64916caa342f77213570c0f45e4`。开始和结束均为含大量用户既有修改/未跟踪文件的非干净工作区；未提交、未清理。真实运行报告内保存 `git_status`。仅 checkout 该 HEAD 不会得到本次代码，需保留本次差异和新增文件。

本轮主要代码的当前实际文件 SHA-256：

| 文件 | SHA-256 |
|---|---|
| `src/sylph_tr/generation/property_ast.py` | `d8b306c1866b7e184bbfd4ac86cc80491cd51cf10ca6501b9fa21876850a39d0` |
| `src/sylph_tr/verification/resumable_proofs.py` | `01379c8811738a03764e2ea540e6c824e9d3b3d0b3c665f062439707bec1a355` |
| `src/sylph_tr/verification/environment.py` | `3b55fa200c808fb9d65fdb1a0e7faffd8788ef6495a3ff2703d67d677fda9afb` |
| `src/sylph_tr/benchmark/workflow_projection.py` | `c0782f500bc1a90fd5c3b6b7d3ea2d9b0cf085576cad5f1a16bbcbab40d8709c` |
| `src/sylph_tr/benchmark/workflow_evidence.py` | `01466a9b55a5928375414bbaeeb13d8b67612be96068326f36797ae8162b7884` |
| `src/sylph_tr/benchmark/semantic_v3_workflow.py` | `af5079c4ba82ea3fe562b546aafe0016380e554fd34e534153d42e9b826f9d80` |
| `src/sylph_tr/benchmark/server.py`（含既有用户修改） | `495c383a64c7a5a0ede9b77e3846bc90b6efb79e3df84f62aa2f928681ff98e1` |
