# 第一层规则、有限证明与实现对应

日期：2026-10-02。本说明对应 [解释覆盖合同](../contracts/layer1-interpretation-contract-1.0.md) 与 [有限语言语义](../contracts/layer1-language-semantics-1.0.md)。它区分定义、实现、测试、数学证明与来源审核。

## 1. 规则清单及前提

| 规则 | 适用前提/判断 | 类别 | 正例与反例 | 不适用范围 | 实现与验证 |
| --- | --- | --- | --- | --- | --- |
| R01 schema | 当前支持版本、形状及字段契约 | 确定错误 | 正确 cell；反例 structure:null/错误种类 | 不判断原文含义 | layer1_schema、validate_structure；test_layer1_bundle/shape/diagnostic |
| R02 identity | 对象/事实/关系/陈述/逻辑组身份唯一 | 确定错误 | 跨模块引用同 ID；反例两个实体抢同 ID | 名称/别名同一性待审 | layer1_checks；test_layer1_relation_contract |
| R03 reference | specified 引用必须存在且符合字段允许种类，protocol 为保留范围标记 | 确定错误 | key→密钥；反例 key→消息或悬空 ID | 未声明的事实不能通过改名补成事实；prose 不作引用 | FIELDS/REFERENCE_KINDS、check_structure；32 对应实例、bundle/relation tests |
| R04 scope/alias | 已声明对象按 ID 区分；可用性来源限定已支持的 scope | 确定结构约束/未知 | 同名 m/m2 不合并；不同会话的生产者不自动供应当前输入 | 不证明跨会话迁移不存在；身份匹配仍需来源 | object_registry、layer1_checks；bundle 和 alpha contract tests |
| R05 order | 显式 before 的严格单次节点闭包不能有环 | 确定错误/实例未知 | A→B 无环；单次 A↔B 冲突；重复模板回边待审 | 文本顺序、合法循环展开和并发交错 | layer1_checks；test_layer1_occurrence_scope |
| R06 key/availability | 规范原语、已声明知识与穷尽性前提；有限有来源路径 | 确定错误/未知 | 初始已知输入可用；未来生产者不可供给；部分持有者名单待审 | 缺路径不证明协议不可执行；拥有不等于授权 | layer1_checks；bundle/alpha tests |
| R07 linear state | 同对象、同执行范围、同分支、显式顺序及 at_most_once 初始化 | 确定错误/未知 | 单次消费或中间 create；无补充的顺序双消费冲突 | 实例未绑定、访问策略/重建未规定 | layer1_checks；bundle/occurrence tests |
| R08 source | 文档 ID、目录、精确位置与引文、来源版本 | 确定位置错误 | 正确切片；反例错引文/换源 | 定位吻合不能证明支持性 | layer1_source_versions/extraction/bundle；bundle/language tests |
| R09 meaning | 映射缺失或条件/方向/强度/范围未证明保留 | 语义疑点 | 有映射仍提示 preservation_unverified；无映射保留来源 | 不从疑点直接签发错误或修复权限 | layer1_language_alignment；alignment/review tests |
| R10 review | 当前源/候选/报告上的来源解释确认先于候选错误确认 | 审核状态机 | 当前证据决定；反例模型自授/旧审核/无精确证据 | 本地意见不是独立语义真值或签名身份 | layer1_language_review；review/runtime tests |
| R11 patch | 当前上下文、精确路径/操作、具体新增 ID/类型/来源、受影响实体闭包 | 确定授权错误 | 有依据局部修改可提交；错引用不授权删操作 | 授权不证明建议含义正确 | layer1_source_repair/language_repair/language_revision；source/language repair tests |
| R12 publication | 副本完整验收后生成子版本；认证保存及共享两轮预算 | 确定流程错误 | 合法子版本仍需审核；失败/信息不足保留父版本 | 两轮只保证有界尝试，不保证成功 | runtime/api/layer1_workflow.py、layer1_repair_response.py、layer1_language_runtime.py；repair_store、source/shape/language repair runtime tests |
| R13 handoff | 当前候选和侧记录、任务充分性、主机信任签名及旧 bundle 绑定 | 流程准入 | 已配置的当前审核；反例换候选/签名失效 | 签名不证明语义或安全 | layer1_language_handoff；handoff/runtime tests |
| R14 views | 六视图、公共结构、语言记录及外部候选身份完整重建 | 确定导出绑定 | 原样往返；反例删侧记录后仅重算包哈希 | 导出不验收草稿、不自动处理叙述分歧 | layer1_interpretation_contract；interpretation/CLI tests |

字段 specified 表示候选明确声称的值，不是已审核事实。自动结构修复可能提出 specified 值，但不得自动取得来源确认状态。未知升级需按具体修复渠道的证据/授权前提执行；正式语义确认由审核状态和新版本绑定表达。

## 2. 三项机械性质

### 引用检查可靠性

数学模型为 Registry: Nat→Option Kind 和 Reference=(target,allowedKinds)。checkReference 实际查表，缺失返回 false，存在时判定种类属于允许集合。checkReferences 对有限列表逐项检查。

`checkReferences=true ↔ ∀ref, ∃kind, registry(ref.target)=some(kind) ∧ kind∈ref.allowed`。

定理直接证明执行判断与逻辑谓词对应，没有把“检查通过必正确”作为假设。实际 ID 唯一性、完整引用枚举、schema 解析与保留 protocol 标记属于投影前提；函数型 Registry 不模拟重复声明。R01/R02 在实际入口分别检查这些前提。此结论只说明结构引用合法，不说明选中了原文要求的对象。

### 一致改名不变性

双射 r 同时改名引用和注册表：`renamedRegistry(i)=registry(r⁻¹(i))`。allowedKinds 不变。`checkReferences_rename` 证明布尔判断相同；`wellFormedReferences_rename` 证明逻辑判断保持且反映。

实际候选须同步修改全部对象/事实/关系/陈述/逻辑组及结构化引用，保证新 ID 满足语法、不撞名、不改保留标记。引文、显示文字、原语名称与文本字段不作为待改名引用。报告中的具体 ID、哈希值和诊断次序可以变化；规范化诊断种类、结构判定和可用性状态应相同。

本轮发现有限路径排序使用 ID 字典序，使改名改变可用性。新模式以事实结构位置稳定打破同长路径平局；不改变数组顺序的 ID 改名不改变此排序。明示 legacy 路径保留旧算法。有限路径裁剪仍可能给出 unknown；这个修复不声称搜索完备性，也不声称数组重排不影响有限搜索。

### 补丁范围保持

数学模型把不重叠的原子位置编码为 Nat，Store 是位置→值。Edit 实际更新其位置；admitPatch 用可执行 allowed-membership 检查所有编辑，然后执行列表写入。定理证明成功提交的模型补丁在 allowed 外逐位置不变。

模型不假设补丁已满足 frame property；结论由具体写入及列表归纳得到。将 JSON 子树写入展开成有效原子位置、数组新增索引、容器长度及序列化元数据等，仍是实际实现的对应义务。实际允许的是明确路径和完整原子范围，不是“凡属某容器均获授权”。追加对象/事实需具体 ID、类型、来源及相关引用一并审查。

## 3. 数学模型与 Python 对应

| 数学对象/结论 | 实际对应 | 已取得证据 | 尚未证明 |
| --- | --- | --- | --- |
| Registry/Kind | check_structure 的对象/事实表；R01/R02 唯一性 | 正反引用案例与重复 ID 回归 | 所有版本的 JSON→Registry 通用 refinement |
| Reference/allowed | schema FIELDS/REFERENCE_KINDS；局部 reference 检查 | 32 个显式字段/目标类型的 Python 与 Lean 对应 | 逻辑组、来源及任意嵌套输入的完整投影 |
| 双射改名 | 结构化引用一致改名；位置排序 | 实际有限搜索改名前后、类型和对象范围回归 | 整个检查器所有规则/所有输入的普遍 alpha 定理 |
| Store/Edit/allowed | 明确 JSON 目标、scope 与副本上的实际写入 | 合法局部修复、越界/删除/过期拒绝及父版本不变回归 | JSON 子树/新增/原子落盘的通用 frame refinement |
| 原文要求 K | 来源解释及任务充分性审核 | 确认状态机和版本绑定机械检查 | 独立判断的真实性与一般英文理解 |

三项定理位于 `formal/SylphTRFormal/Layer1Interpretation.lean`，分别为 `accepted_references_exist_and_have_allowed_kind`、`checkReferences_rename/wellFormedReferences_rename`、`admitted_patch_changes_only_allowed_locations`。C16 是本轮第一层结果；C1-C15 的构造/编译证明不被提升为第一层语义证明。

## 4. 核验与兼容

离线运行：

```powershell
python tools/evaluation/verify_layer1_theory_contract.py --output-dir artifacts/layer1-theory-verification-NEW
lake build
```

工具默认生成 32 个手工规则期望、执行实际 Python 字段引用检查、生成 Lean 闭合实例并核验，另重建两份冻结首次候选。这两份存在历史错误，原样重建仅证明表示未丢失，不计首次成功或语义正确。新输出目录必须不存在。`--python-only` 是显式机械模式，报告 lean_checked=false，不冒充已核验 Lean。

工具保留原始 schema、源/候选/包绑定、证明源代码身份、运行日志及零模型调用记录。#print axioms 用于检查核心定理的公理依赖；基础 Lean 公理与 sorry/custom axioms 必须区分。

历史原响应、草稿、审核、来源关系和交接对象没有重写。新 export 为可选独立格式；旧格式继续按旧合同读取。当前检查器行为改变需要新代码版本证据，不能回填旧试次或重算旧报告来提高历史通过率。最终验收报告逐项列出定义、实现、测试、证明、待审核和未覆盖范围。

### 修正上下文的迁移

单文档来源修正、形状修正、语言关系修正，以及多文档引用/来源/形状修正这六条通道，新生成的上下文增加 `structure_checker_sha256`，绑定实际 `layer1_checks.py` 文件内容。单文档来源修正的 `checker_revision` 更新为 `review-registry-10`。这个身份只供机械版本核对，不证明规则理论正确或原文支持。

历史上下文、补丁与 receipt 仍作为原版本记录读取，不回填新字段、不重算旧哈希。执行新补丁时，缺少新绑定、绑定不同或诊断/来源/候选/授权已改变的旧上下文均拒绝。需要在当前候选上重新检查，生成新的授权上下文与补丁；不能仅把旧补丁的哈希换成新值。提案和审核状态遵循既有规则，新候选不继承语义通过。

文件摘要适用于当前磁盘部署并假定进程运行的规则与已部署源文件相同；它没有形式化证明 Python 模块热替换、运行环境或全部间接依赖的真实性。现有 schema 与其他代码绑定继续单独核对。19 项新增回归覆盖六通道的旧授权拒绝、新授权成功，以及缺字段/伪造绑定仅重算哈希的拒绝。形状补丁仍需逐实体来源与原子范围检查，绑定摘要不授予任何新增权限。
