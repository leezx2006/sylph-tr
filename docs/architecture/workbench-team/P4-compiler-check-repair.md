# P4 任务书：后端编译、独立语义检查与受限修复验证

状态：**待执行任务书**；依据：`workbench-interface/0.1.0`；日期：2026-11-03。

本任务书可以单独交给 P4。它描述后续开发任务，不表示新接口已经实现、完整语义链已经闭合或严格验收已经通过。
共享依据：[总接口文档](../six-person-workbench-interface-v1.md)、[OpenAPI](../contracts/workbench-v1.openapi.json)、[交互样例](../contracts/workbench-v1.examples.json)、[六人任务索引](README.md)。

## 1. 你的目标与完成位置

将冻结需求及 P3 交付物接入已有 canonical 编译链，并独立读取实际源与目标，识别语义偏离；修复时只验证被授权的实际变更范围。
首先交付 M1：固定动作计划经过真实编译、独立检查及 P6 候选绑定；P5 用工具替身也必须保留全部研究 blocker。
随后为 SAPIC+ 发布清楚的实验能力表和适配边界。源合同对应未完成的 SAPIC+ 只能进入明确的 analysis_only，不能冒充已有 canonical/Lean 保证。

## 2. 文件所有权与 P5 精确划界

| 文件/范围 | 负责人及规则 |
| --- | --- |
| `src/sylph_tr/compiler/` | P4 主责；保留 `semantic_action_compilation.py` 等正式入口，先核验正常实现 |
| `verification/canonical_source_obligations.py` | P4：从实际冻结源与实际产物检查义务 |
| `verification/event_compilation.py` | P4：核对事件、参数、安全公式与状态/密码操作对应 |
| `generation/repair/semantic_repair_contract.py`、`generation/repair/evidence_impact.py` | P4：实际差异、模板前提、依赖影响；与 P3 的提案构造分离 |
| `verification/canonical_kernel_bridge.py` | P5 主责，P4 必须评审；禁止两人同时写 |
| `verification/lean_kernel_client.py`、工具 runner、proof queue | P5；P4 调用约定端口，不改执行资格 |
| `acceptance/strict_verdict.py`、`acceptance/refinement_policy.py` | P5；P4 提供实际特征与检查结果，不清除 blocker |
| `domain/`、HTTP DTO、候选身份和工件库 | P6 集成，P4/P2/P5 会签相关语义；不在 compiler 内另建任务库 |

上表中相对模块路径均位于 `src/sylph_tr/`。未列的交叉文件先与 P6/P5确定单一负责人，再开始修改。
P4 不负责英文需求确认、模型推理、HTTP 路由、前端或最终裁决，不允许调用生成器/lowering 获取独立检查的“期望答案”。
保留现有未提交成果；使用独立 worktree，建议分支 `codex/workbench-p4-compiler`。先记录 HEAD、工作区差异、关键源码和输入摘要。

## 3. 输入、输出与后端矩阵

| 输入 | 来源 | 要做的检查 |
| --- | --- | --- |
| 冻结原文、需求计划、环境、确认、`task_mode` | P2/P6 | 按正式版本解码，不能把旧结构环境自动升级为当前准入 |
| `GenerationProduct` | P3/P6 | 核对 requirement/plan/rag/code/provenance 工件及所选后端必需组合 |
| `backend_profile`、`support_profile` | P6，P2/P5 共审 | 显式支持操作、威胁、状态、公式与未完成义务；不默默切换后端 |
| 失败报告、修复提案、父候选 | P3/P5/P6 | 重读实际 before/after，提案自报影响范围不授予证据复用 |

| 后端 | 必需交付与处理 | 结论范围 |
| --- | --- | --- |
| canonical | 合法 `plan_ref`；`generated_code_ref=null`；主机确定性编译 | 进入已有检查/证据链；编译完成不等于严格接受 |
| sapic_experimental | 原始 SAPIC+ 代码、完整需求与来源；保留已有计划 | 保存实际编译目标；缺源合同映射时 analysis_only、严格资格阻断 |
| 原始 Tamarin/LoRA 完整代码 | 首版新接口无此 profile | 明确 unsupported；不修改旧入口，也不伪装成 canonical |

输出 `CandidateDraft` 给 P6：完整需求/计划/IR/目标/公式及映射工件、后端/检查器/语义身份、支持范围和诊断，不含证明资格。
P6 分配 `candidate_id`、从实际 bytes 重算 `CandidateBinding` 并形成不可变 `Candidate`；P4 不能以自报摘要取得 host 权威。
随后 `CheckReport` 绑定该 candidate、binding 摘要、checker 身份、status、diagnostics 和 evidence_refs；`passed` 仅表示指定检查通过。
不能表示的 IR 槽位明确为空，并阻断需要它的证据；不能造空 IR 冒充成功映射。`unsupported/tool_error/cancelled` 与语义 `rejected` 必须区分。

拟新增进程端口由 P6 注册，不是仓库已有同名函数：

```python
class ModelPort:
    def compile_or_import(self, confirmed_snapshot, product,
                          backend_profile, ctx) -> CandidateDraft: ...
    def check(self, source_artifacts, actual_target_artifacts,
              support_profile, ctx) -> CheckReport: ...
    def validate_repair(self, before, proposed_after, frozen_contract,
                        template_id, ctx) -> CheckReport: ...
```

公共 `CheckReport` 需要候选 ID：若差异预检发生在正式绑定前，使用内部诊断返回 P6，不虚构 ID；P6 为拟议子候选分配不可变身份后再发布完整报告。
`ctx` 提供取消、截止时间、工件库和资源权限；P4 不启动自己的模型/证明进程，也不写工作流成功状态。

## 4. 按顺序执行的任务

**P4-01 / M0：核对现有入口。** 复用 `compile_semantic_action_plan`、`check_source_obligations`、`check_event_compilation`；逐项记录正式输入/输出、支持范围及实际缺口。

**P4-02 / M0：冻结后端能力表。** 同 P2/P5 逐项确认角色、密钥、fresh、状态、消息、操作、攻击者和安全目标的映射；不支持字段不能删掉后继续编译。

**P4-03 / M0：冻结边界 fixture。** 使用实际完整 SignedChallenge 及最小错误变体；源与目标分别保存。测试确认记录只属于 fixture，不能取得用户确认资格。

**P4-04 / M1：实现 canonical 适配。** 主链仍为需求环境→动作计划→typed IR/DSL→实际模型与全部公式；保留原公开入口、异常身份和序列化行为。

**P4-05 / M1：实现独立读取。** 检查器读取完整实际 `.spthy` 与源义务，覆盖全部规则、声明、restriction、lemma 及顺序/重数；禁止通过再次运行编译器制造期望值。

**P4-06 / M1：输出有边界的诊断。** 说明缺失来源、比较、状态或参数绑定；坏节点不能遮蔽独立错误。局部令牌不是会话身份，不能输出为协议事实。

**P4-07 / M1：落实修复差异核验。** 先复用已登记 continuation/transcript/comparison 模板；核对实际失败和修改位置，需求、攻击者、消息、事件及目标保持冻结。

**P4-08 / M1：连接身份与失效。** 修复产生新候选及父子关系；完整重验，不继承旧 passed 标志。变更 checker/语义/profile/目标后由 P6 标记旧证据失效并交 P5 重核。

**P4-09 / M1：贯穿 HTTP 联调。** P6 驱动实际编译、独立检查和裁决投影；正常、拒绝、不支持和工具替身保持不同结果，不增加第二套生成主链。

M1 后再实施 SAPIC+ 编译适配，先交能力表、固定输入和命令方案；缺正式对应时保留 analysis_only。真实工具实验由 P5/P6按授权和资源门控执行。

## 5. 受限修复与证据底线

现有三模板为 `continuation.restore_declared_flow.v1`、`transcript.restore_requirement_components.v1`、`comparison.restore_declared_acceptance.v1`；是否适用于新后端必须重新核验。
允许模板恢复已声明行为，不允许新增限制攻击者的假设、删除消息/事件/目标或增加排除攻击的 restriction。改变协议设计转需求修订及用户确认。
`check_semantic_repair` 的实际差异合规不等于错误父协议与新协议轨迹等价；报告保留未完成义务和 `requires_complete_reverification`。
严格保留 `typed_signature_key_identity.concrete_refinement_unproved` 及所有适用 blocker；P4 没有权力因局部检查或 Lean 执行成功将其全局删除。
历史来源摘要算法不同：环境 natural_language 摘要按原实现 `canonical_sha256(source.strip())`，文档 source 摘要为原文 bytes；适配必须分别重算，不直接互换。
未证明的 JSON 提取、官方语义连接、自然语言保真和真实目标安全仍分别登记，不能统一改成“已验证”。

## 6. 独立开工与交接

不等模型：使用已有固定动作计划运行离线编译；为实际模型构造最小变体；准备字段覆盖表、支持矩阵和差异报告样例。
不等真实证明：用替身验证取消/超时/证据拒绝的工程行为，但必须标 test_double，不能计为真实攻击或证明。

| 接收者 | 交接内容 | 接收条件 |
| --- | --- | --- |
| P3 | 后端必需字段、允许动作/模板及拒绝诊断 | 生成器可按冻结 schema 输出，无需猜测编译细节 |
| P2 | 无法表示的需求字段及最小复现 | 显式澄清/不支持；不能让 P4 擅自缩小协议 |
| P5 | 完整实际目标、冻结公式、源/目标检查及未闭合义务 | 同一候选身份；无法构造证明前提必须明确失败 |
| P6 | 端口实现、CandidateDraft、CheckReport、失效列表 | P6统一落盘与身份；不重写父候选或终态 |

## 7. 可检验的验收用例

| 编号 | 触发 | 必须到达的断言 |
| --- | --- | --- |
| P4-T01 | 完整固定 SignedChallenge | 真实 canonical 编译、独立读取通过范围内检查，仍保留适用 blocker |
| P4-T02 | 改角色/密钥配对/公钥来源/消息参数 | 目标层独立检查拒绝，不能只依赖更早 schema 失败冒充覆盖 |
| P4-T03 | 线性改持久、重复消费、字段交换或跨状态拼接 | 来源、类型、归属、可获得性与状态资源分别核对 |
| P4-T04 | 缺 challenge 路径、验签、比较、Running/Commit | 义务缺失明确拒绝；不可达模型不能靠全称性质变绿 |
| P4-T05 | 额外规则/restriction、弱化公式或攻击者 | 完整目标检查/修复范围拒绝；保留原模型与最小差异 |
| P4-T06 | 合法模板与越界模板成对输入 | 新子候选、实际差异合规/拒绝、全部必要证据重验 |
| P4-T07 | 重算hash、跨候选或旧checker证据 | 身份重建或证据复核拒绝，不能因摘要形式正确而通过 |
| P4-T08 | SAPIC+ 无源合同对应 | 明确 analysis_only；不能获得 canonical 证据或严格接受 |
| P4-T09 | timeout/unknown/取消/工具异常 | 各自记录；不当作预期语义负例或成功 |

## 8. 复现入口与交付物

以下路径已核对存在，是后续执行命令，不表示本任务书已跑过这些测试。独立终端使用已有依赖，先核对环境，不自动安装大型资源。

`D:\sylph-tr` 是示例根，个人验证替换为自己的冻结 worktree，PYTHONPATH 指向同一副本。公共合同核验交 P6 在新目录完成，不覆盖旧交付日志或把旧源码漂移报告当成当前验证。

```powershell
Set-Location D:\sylph-tr
.\.venv\Scripts\python.exe tools/testing/run_test_group.py check
$env:PYTHONPATH = "$PWD\.local\test-deps;$PWD\src"
.\.venv\Scripts\python.exe -m pytest -q tests/unit/test_event_compilation_check.py tests/unit/test_semantic_repair_contract.py tests/integration/test_canonical_offline_chain.py
```

新增测试登记正式入口；定向通过后由 P6 协调 `tools/testing/run_test_group.py core`、`api`、`search`。涉及形式连接的改动由 P5提供并执行匹配源码的真实 Lean 构建/公理审计命令，不能拿替身代替。
交付代码、支持矩阵、完整源/目标工件、成对反例、修复差异报告、失效关系、原始日志、精确命令和源码/输出摘要，放入 `artifacts/workbench-p4-<实际时间戳>/`。
不改历史证据，不删断言、不无依据 skip/xfail；不得调用模型、训练、下载、迁移、部署或启动未授权实验。
完成标准：P6 能发布真实不可变候选，P5能核验同一实际模型，所有无法证明或不支持之处继续明确阻断；不把结构检查通过写成协议安全。
