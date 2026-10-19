# Canonical 内核接入 v1

本文件记录 2026-10-16 架构改造。历史 `formal/SOURCE_SHA256SUMS` 和冻结实验仍对应其原版本；新代码不能继承历史实验结论。

## 改造台账

| 链路 | 原实现与缺口 | 本轮职责 | 主要验收 |
| --- | --- | --- | --- |
| canonical → Lean | semantic_action 编译、surface/event 检查与 direct-online 内核分离 | 对实际模型进行独立 lowering，检查源操作义务和数值见证；内核检查控制证明入口 | 实际 HTTP 正例、工件变异负例、真实 Lean 调用 |
| 稳定证书 → 搜索 | Python 证书提案可能在独立核验前清空候选 | 已检查的非空稳定证书才授权语义剪枝；保留开放义务、启发式丢弃、资源停止的区别 | 可完成前缀、空证书、跨分支重放、取消及预算 |
| 模板 → 冻结需求 | 原修复有操作级权限，缺乏统一语义后置义务 | 冻结 continuation 与 transcript 纠错模板，独立 delta 检查、具体 Lean 结果、完整重检 | 合法纠错、越界、旧证据失效、实际 workflow 调用 |
| 内核 → 验收/恢复 | 原结果没有当前内核见证 | 宿主回执绑定报告；验收重读模型并重新检查源/目标见证及检查器身份 | 缺失、篡改、旧版本、实际字节漂移 |

## 结论层次

```mermaid
flowchart TD
  A[原文与澄清] --> B[用户确认与宿主冻结合同]
  B --> C[RAG 候选知识与动作规划]
  C --> D[现有 canonical 编译器与实际目标模型]
  D --> E[独立解析目标与源操作义务]
  E --> F[实际数值见证与共享 Lean 静态内核]
  F --> G[受限 Tamarin 检查与性质证明]
  G --> H[独立保真审核与严格验收]
  C --> S[物化候选的 draft 与 sealed 前缀]
  S --> T[独立检查稳定错误证书]
  T --> C
  G --> R[宿主修复合同与实际差异检查]
  R --> D
  B -.冻结合同.-> E
  B -.权限与后置义务.-> R
```

其中工具缺失、超时、取消和非法证书进入明确停止状态。unsupported 片段可以保留开发分析，但不关闭对应认证义务。图中的回边不表示自动授权协议重新设计。

1. 静态内核：项、绑定、fact、规则、状态与事件合同的有限检查。
2. 源/目标对应：限定操作片段的实际规则义务与独立解析结果的对应。
3. 协议证明：仍由受限 Tamarin 运行、完整冻结性质及经过身份验证的证明队列负责。
4. 原文保真：仍须用户确认与最终独立审核。词法覆盖、哈希或模型输出均不能替代审核。

内核有限反射不等于任意 trace refinement，不证明密码学计算安全，不证明自然语言蕴含。现有 typed-key、泄露及其他 concrete refinement 阻断继续有效。未知、超时、取消和工具不可用均不能授权成功或稳定剪枝。

严格验收从实际冻结环境与源计划重新推导 refinement 义务。状态携带的相等关系使用保守的源比较闭包和状态字段/公开背景推导，不依赖可以被删除的 IR audit 标签；这个近似可能保留额外待证明义务，但不能关闭现有义务。

## 信任与证据

宿主拥有工具配置和检查器选择；HTTP 候选不能选择替身、关闭检查或提交权威布尔值。报告包含实际环境、计划、IR、模型、见证及检查器身份。字节绑定用于识别工件；独立检查用于判断声明，二者不能互相替代。恢复和审核时重新检查当前模型与见证，不自动升级旧证据。

Python 解析器、序列化/数值编码、Lean 调用适配器、操作系统和宿主回执仍属于可信计算基。共享解析器存在共同失效风险；变异回归和 Lean 检查减少风险，但不能宣称 Python 编译器已经完成端到端机器证明。

运行时数值检查使用 Lean `#eval`；反射定理由 Lean 内核检查。`#eval` 的执行运行时仍在可信计算基内，不能把返回 true 本身称为内核产生的具体证明项。本轮另从实际公开编译结果导出一个 `checkB ... = true := by decide` 的封闭实例及其 `StaticGood` 证明项，并单独保存输入与源码身份；它只证明该具体数值实例。

## 定理与运行时对应

| 新定理 | 实际连接 | 不涵盖 |
| --- | --- | --- |
| `CanonicalBridgeV1.encode_preserves_variables` | 实际完整项进入数值 surface；三参数 verify 编码保留全部变量 | 等式理论模拟、编码单射性 |
| `CanonicalBridgeV1.encodeFact_preserves_header` | 保留实际规则、位置与 fact 签名 | MSR trace 对应 |
| `CanonicalBridgeV1.checkB_sound` / `checkB_complete` | 对实际 surface/claimed state/contract 检查相等、Finish 与覆盖，反射到已有静态谓词 | 协议可达性、安全、自然语言保真 |
| `RepairCarryV1.check_reflects` | 实际修复前后完整操作编码与冻结字段进入有限检查 | 依赖抽取正确性本身 |
| `RepairCarryV1.checked_correction_preserves_original_operations` | 删除新增内部状态操作后恢复原有操作序列 | 保持错误模型的全部 trace |
| `RepairCarryV1.checked_correction_carries_declared_ordered_payload` | 新增端点携带冻结角色、端点与有序字段 | 新协议设计合法性 |

证书搜索复用既有 `stable_error_certificate_sound` / `rejection_sound`；其 `Extends` 前提保持已提交片段，只授权所声明静态合同下的稳定错误剪枝。新增模块和公理审计另行版本化，历史 formal root 和 manifest 不被改写。

细节见[独立 bridge 合同](canonical-kernel-bridge-v1.md)、[证书搜索](checked-certificate-search.md)和[语义修复合同](semantic-repair-contract-v1.md)。

## 首期支持矩阵

| 项目 | v1 范围与结论 |
| --- | --- |
| 密码项 | perfect signatures 的 `pk/1`、`sign/2`、`verify/3` 与有序 tuple；数值表示保留验签全部参数，不声称已经证明 Tamarin 等式理论模拟 |
| 操作 | fresh、收发消息、构造 transcript、身份/上下文绑定、注册签名与验签、线性 state 创建/消费、事件、字段比较、终止；逐源操作核对实际目标规则 |
| 密钥/攻击者 | 明确的 active Dolev-Yao、`compromises=[]`、repeatable signing registration；其他声明明确 unsupported，绝不改成无泄露 |
| 状态 | 非初始、非持久的显式线性 continuation；角色访问、字段顺序及实际参数检查 |
| 目标 | 所选片段的 host-derived executability 与同字段向量的 injective/noninjective agreement；实际 lemma、量词和 restriction 必须对应冻结合同 |
| 暂不纳入 | 加密、DH、初始私有知识/状态、持久 continuation、泄露时序、at-most-once 初始化、额外事件对应/密码语义；继续使用各自已有阻断 |
| 会话/trace | 无有限会话成功率声明。静态和局部转换检查均不建立任意长度 Tamarin trace refinement；协议性质仍须实际证明 |
| 搜索 | 在实际物化候选的 draft/sealed 规则前缀上检查稳定错误。尚不证明部分图枚举的完备性或 beam 保留全部可行设计 |
| 修复 | 恢复冻结 continuation、恢复冻结 transcript 字段属于建模纠错；新消息/新假设/弱化威胁或目标必须走 authorized revision |

## 工具与复现

`SYLPH_TR_LEAN_LAKE_PATH` 指定宿主 Lake 可执行入口，兼容已有 `SYLPH_TR_LAKE_PATH` 配置。Windows 本机可使用 `tools/environment/lake-wsl.cmd`；其他部署需安装 `formal/lean-toolchain` 固定版本。不得把缺失工具改成成功或收集跳过。

```powershell
Set-Location D:\sylph-tr\formal
& ..\tools\environment\lake-wsl.cmd build
& ..\tools\environment\lake-wsl.cmd build SylphTRFormal.CanonicalBridgeV1 SylphTRFormal.RepairCarryV1
& ..\tools\environment\lake-wsl.cmd env lean CanonicalV1Audit.lean
Set-Location D:\sylph-tr
& .\.venv\Scripts\python.exe tools/testing/run_test_group.py check
& .\.venv\Scripts\python.exe tools/testing/run_test_group.py core
& .\.venv\Scripts\python.exe tools/testing/run_test_group.py api
& .\.venv\Scripts\python.exe tools/testing/run_test_group.py search
```

测试的 `real_lean` 标记必须实际执行已安装内核，依赖缺失即失败。其余控制流测试仅在测试目录的显式传输/执行权威接口注入替身，报告 `test_double` 与零真实进程调用；它们不是形式化证据。`kernel_transport_boundary` 用例不做这些替换，证明真实生产验收和剪枝拒绝 synthetic 权威。HTTP/序列化配置不暴露替身或跳过检查的选项；宿主 Python 保留依赖注入接口，其中的 `test_double` 不能获得正式验收或语义剪枝权威。

## 验证状态

2026-10-16 本轮正式入口结果：Core 3016 通过，API 898 通过 / 18 跳过，Search 171 通过，Vector 55 通过；主用例合计 4140 通过。通过的 79 个 subtest 另计。前端 157 项通过，类型检查、零警告 lint 与隔离构建通过。新增四个测试模块已登记，manifest 检查通过。

API 的 18 项跳过包含 17 项依赖历史本机 Lean 路径/配置的旧扩展用例和 1 项显式 opt-in 的真实 Tamarin 测试；本轮 canonical、证书、修复与 HTTP 的关键真实 Lean 测试没有跳过。HTTP 回归实际执行 HTTP/runtime 与 Lean；模型提供方、Tamarin 和审核者使用明确的 synthetic 夹具，不验证真实模型质量、真实 Tamarin 证明或其部署能力。

Core 完整运行期间仅证书测试文件调整了跨平台工具发现和取消标记，生产源码未变，完整源码 guard 因此如实记录不一致；该最终测试文件另行完整复验，不能将原运行改记为新测试快照。Search/Vector 与每次复验分别保存源码身份，不将早先快照改写为最终版本。

共享内核、新两个版本模块、七个新增定理的公理审计、旧 151 个定理审计，以及实际编译实例的封闭 `by decide` 证明均由已有 Lean 4.33.0 检查。历史 manifest 保持原字节。未执行真实 Tamarin、付费模型或研究实验，未运行云端 CI；原服务没有重启。

首轮 API 的一个真实 Lean 负例出现过 WSL `return_code=9` 且无输出的运输失败，系统保持失败关闭。相同 probe 单独复测、受控双探针与最终串行 Core/API 均通过，但该次外部终止根因未确认；没有通过重试或放宽断言掩盖。WSL1 上的离线 Lean 结果不能替代严格 Tamarin 所需的 WSL2 资源条件。受信公开 RAG 目录仍未配置，实际能力保持 `atomic_only`。
