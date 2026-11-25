<p align="center">
  <img src="docs/assets/readme-hero.svg" alt="sylphtr — 从密码协议需求到可审查的形式化证据" width="1280" />
</p>

<p align="center">
  <strong>面向密码协议的需求解译、确定性编译、形式验证与需求保持修复</strong>
</p>

<p align="center">
  <a href="#quickstart">快速开始</a> ·
  <a href="#workflow">工作流程</a> ·
  <a href="#architecture">工程结构</a> ·
  <a href="#documentation">文档索引</a> ·
  <a href="#scope">能力与证据</a>
</p>

<p align="center">
  <sub>研究原型 · Python · Tamarin / Maude · Lean 4 · React / TypeScript</sub>
</p>

---

Sylph-TR（展示名 **sylphtr**）将文字协议需求整理为可审核的动作计划与 Tamarin 候选模型，结合知识检索、编译检查、形式化分析和受限修复，帮助研究者逐步核对：**需求表达了什么、模型实际做了什么、现有证据支持什么结论。**

**2026-11-25 整合版**提供包含检索数据和 V8 适配器的单文件下载包。使用说明见[整合版安装与运行](docs/integrated-release-20261125.md)，模型入口见[V8 三输入生成](deploy/v8/README.md)。实验报告可分别打开[实验一 · 需求解译与交接](docs/research/results/autosm18-20261124/experiment-1.pdf)和[实验二 · 直接生成与六视图方法](docs/research/results/autosm18-20261124/experiment-2.pdf)。[下载发布包](https://github.com/leezx2006/sylph-tr/releases/tag/v2026.11.25)

18 个协议的四组首稿消融与检索库分类已公开。[解译与大库 RAG 消融报告](docs/research/results/autosm18-module-ablation-20261125/README.md) · [2,658 个模型的三类构造清单](docs/research/results/autosm18-module-ablation-20261125/rag-classification/README.md)

完整的[实验报告索引](docs/research/results/README.md)收录开发集、新协议族与历次复核。补充实验提供[逐案证据和离线复算](docs/research/results/supplement-20261125/REPRODUCE.md)。

整套实验图和报告可从[实验报告与结果图总目录](docs/research/results/2026-11-research-archive/README.md)浏览，包含 8 个新协议族的补充实验、消息遗漏对照、LoRA 样本审计，以及中英文论文图与逐项数据。

从早期 RAG、训练和返修实验到 11 月的协议复现，可按主题浏览[全部实验报告与遗漏核查](docs/research/experiment-reports/README.md)。

当前研究整改的可证伪问题、相关工作、实验分层和开放证明义务见[需求保持检查研究计划](docs/research/requirement-preserving-model-checking.md)。实际模型的表示适配与证明边界见[正规化合同](docs/development/canonical-surface-normalization.md)。文档中的能力说明不替代当前快照的真实实验。

模型负责提出草案，宿主负责校验与编排，形式化工具提供对应范围内的检查和分析证据。每次修改都需要重新核对候选与证据的绑定关系。

| 需求驱动 | 受约束的建模 | 可追溯的结论 |
| :--- | :--- | :--- |
| 提取角色、消息、密钥、状态与安全目标，通过澄清固定需求。 | 联合检查类型、来源、知识可推导性和状态生命周期，再编译模型。 | 分别核验可执行性、安全性质与需求保真，记录诊断、修复和重新验证。 |

> **项目状态** · 当前为研究原型，自动合成与搜索主要覆盖受支持的签名认证及相关有限组合。源代码与公开材料可供审查；按项目所有者选择，**暂不授予开源许可**。详见[能力边界](#scope)与[发布和许可状态](NOTICE.md)。

<a id="quickstart"></a>

## 快速开始

建议先完成一次公开的离线验证，再按需配置模型与证明工具。参考 Python 环境为 **3.12**。

**1. 获取代码与 Git LFS 数据**

```sh
git clone https://github.com/leezx2006/sylph-tr.git
cd sylph-tr
git lfs install --local
git lfs pull
python -m venv .venv
```

激活虚拟环境：Windows 使用 `.\.venv\Scripts\Activate.ps1`，Linux / macOS 使用 `source .venv/bin/activate`。

**2. 安装依赖并运行公开 smoke**

```sh
python -m pip install -c constraints/core.txt -c constraints/test.txt -e ".[test]"
python tools/reproducibility/reproduce.py smoke --output .local/reproduce/smoke-01
```

该入口执行实际需求展开、canonical 编译和独立检查，包含一个正常公开用例与一个故障注入负例。它不调用模型、下载权重或运行 Tamarin；通过不代表安全证明或最终验收。每次复现使用新的输出目录。

**3. 按需检查已有 Tamarin 模型**

```sh
sylph-tr check path/to/model.spthy
```

此命令需另行配置 Tamarin / Maude；当前项目使用 **Tamarin Prover 1.12.0** 与 **Maude 3.2.1**。安装 Python 包本身不会安装证明工具或配置模型提供器。仅安装核心包可使用 `python -m pip install -c constraints/core.txt -e .`。

→ [完整复现指南](REPRODUCING.md) · [安装与测试分组](docs/engineering-baseline.md) · [Web 控制台说明](docs/benchmark-web-manual.md)

<a id="workflow"></a>

## 从需求到证据

<p align="center">
  <img src="docs/assets/readme-workflow.svg" alt="需求解译与澄清 → 知识检索与动作规划 → 编译与独立检查 → 分析与修复 → 独立审核。候选发生修改后重新检查。" width="1280" />
</p>

| 阶段 | 核心工作 | 需要守住的边界 |
| :--- | :--- | :--- |
| **01 · 语义解译** | 从原文提取参与方、密码原语、消息、顺序、状态、安全目标和妥协条件。 | 未说明或有歧义的内容保留为不确定项，不擅自补充协议假设。 |
| **02 · 需求确认** | 检查结构和约束，通过用户澄清形成后续建模遵守的需求。 | 需求确认本身不等于安全证明或保真认证。 |
| **03 · 动作规划** | 检索公开协议知识、算子契约与依赖上下文，生成 Semantic Action Plan。 | 动作规划不能重新解释或弱化已确认的需求。 |
| **04 · 编译检查** | 将动作转为带类型、作用域和来源信息的 IR，确定性生成 Tamarin 代码。 | 独立核对实际源/目标义务；适用片段进入共享 Lean 内核，检查失败阻断证明入口。 |
| **05 · 分析修复** | 执行逐规则检查、完整良构检查及目标性质分析，根据诊断提出受限修复。 | 检查实际语义差异，使旧证据失效，再完整进入检查与证明链。 |
| **06 · 严格验收** | 分别核验可执行性、安全性质、需求保真与同一候选的证据绑定。 | 机器证明通过不能替代自然语言保真审核。 |

**两层 LLM 各司其职。** 语义解译回答“原文要求的协议是什么”，动作规划回答“怎样用受支持的操作准确表达这个协议”。已有合格结构化需求时，可以跳过重复解译。

候选搜索只在独立检查通过的稳定错误证书支持下进行语义剪枝。修复受到宿主合同约束；恢复冻结 continuation 和 transcript 的模板会检查实际差异，不能通过弱化目标取得成功。

**工具结果分层解释。** 固定模型使用独立输入模式，不计作 LLM 自主生成；未注册、未审核或证据不完整的任务，不会因为工具返回 `verified` 就自动获得严格接受资格。对于原本不安全的协议，忠实建模并找到攻击可以是分析任务的正确结果，但不能计作安全协议生成成功。

<a id="architecture"></a>

## 工程结构

```text
sylph-tr/
├── apps/benchmark-web/       Web 控制台与本地鉴权代理
├── src/sylph_tr/
│   ├── requirements/        需求解译、澄清与来源合同
│   ├── generation/          动作规划、受限搜索与修复
│   ├── compiler/            类型、作用域、IR 与 Tamarin 编译
│   ├── rag/                 知识治理、检索与上下文选择
│   ├── verification/        Lean / Tamarin 适配与证明队列
│   ├── acceptance/          保真审核、证据绑定与严格验收
│   ├── runtime/             HTTP、任务编排、提供器与持久化
│   ├── domain/              共享语义、MSR 类型与依赖合同
│   ├── execution/           预算、取消与受控进程资源
│   ├── obligations/         义务图、检查者授权与证据闭包
│   ├── evaluation/          评测任务、指标与实验入口
│   ├── training/            V7 工件校验与本地候选工作器
│   ├── compat/              旧模式兼容与历史准入政策
│   └── benchmark/           旧 Python 导入路径兼容层
├── formal/                  范围明确的 Lean 定义与证明
├── knowledge_base/          协议知识与检索材料
├── examples/                公开开发示例与负例
├── tests/                   单元、集成与历史回归
└── docs/                    使用、架构、研究与复现文档
```

Web 控制台用于需求审核、任务进度、检索上下文、模型产物、验证结果与修复记录的展示。后端统一管理任务存储、锁、证明队列与信任资源；语义动作执行主链按需求、动作、验证、确定性修复、跨层修复、局部修复和收尾拆分。

义务图服务仍由 API 实例化，但图闭包不能替代 canonical 严格验收。`benchmark/` 保留导入兼容，不再承载生产实现。目录迁移不表示全系统依赖已经解耦；历史数据、冻结源码、证书与 Lean 材料保留原址。

→ [目录职责与兼容规则](docs/architecture/repository-layout-zh.md) · [架构整改说明](docs/architecture/architecture-remediation-20261018.md)

<a id="documentation"></a>

## 找到你需要的文档

| 你的目标 | 建议入口 |
| :--- | :--- |
| **运行与复现** | [复现指南](REPRODUCING.md) · [工程基线](docs/engineering-baseline.md) · [离线工程验收](docs/offline-engineering-acceptance.md) |
| **使用与部署** | [Web 控制台](docs/benchmark-web-manual.md) · [VM 验证后端](docs/vm-backend-deployment.md) · [当前入口与历史功能](docs/runtime-entrypoints-and-history-zh.md) |
| **理解当前合同** | [入口、版本与支持范围](docs/architecture/current-contracts-zh.md) · [当前签名 pilot 输入](docs/development/signature-pilot-current-contract.md) |
| **检查研究结论** | [研究声明与证据](docs/research/claims.md) · [证据与能力状态](docs/research/current-evidence-20261018-zh.md) · [前瞻实验方案](docs/research/experiment-protocol.md) |
| **了解形式内核** | [v1 · 内核、证书与修复](docs/development/canonical-kernel-v1.md) · [v2 · 局部 refinement](docs/development/canonical-refinement-v2.md) · [v3 · 执行轨迹](docs/development/canonical-trace-v3.md) · [V4 · 双向核心轨迹](docs/development/canonical-bisimulation-v4.md) |
| **查看公开案例** | [签名认证正例与攻击负例](examples/bounded-signature-v1/README.md) · [公开正负用例准备](docs/development/public-trace-pilot-v3.md) |
| **配置可选能力** | [可复现 RAG 构建](docs/development/reproducible-rag-builds-zh.md) · [V7 QLoRA 并入](docs/development/lora-v7-integration.md) · [本地 V7 工作流](docs/development/local-lora-workflow.md) |
| **准备演示与实验** | [竞赛作品准备](docs/competition/README.md) · [实验执行入口](docs/competition/experiment-execution.md) · [总预算与证明合同](docs/development/experiment-proof-budget.md) |

全部文档见[文档导航](docs/README.md)。竞赛准备包含当前 v3 的六类公开开发案例、实际纠错对照、可选 Lean 实例、待授权实验清单及明确标注的文件回放，不代表真实模型或 Tamarin 实验已经完成。实验执行入口支持 dry-run、顺序预算、取消、恢复和宿主记录核验；真实证明要求实际资源探针和独立执行授权，模型实验暂缓。

<a id="scope"></a>

## 能力与证据边界

| 层次 | 当前定位 |
| :--- | :--- |
| **协议建模** | 自动合成与搜索集中于受支持的签名认证及相关有限组合，尚无任意密码协议的通用建模保证。草图库条目数量不等于已支持的端到端协议族数量。 |
| **形式化结果** | V4 已接入限定签名 MSR 核心的双向有限轨迹对应。完整原始动作 DSL、实际性质公式与官方 Tamarin 的语义连接仍未闭合，原有认证阻断继续保留。 |
| **工具分析** | Tamarin 证明针对给定模型与威胁假设，不自动意味着标准合规、计算安全或实现安全。`timeout`、`unknown`、`tool_error`、缺失结果和缺失目标均不算安全证明成功。 |
| **可选 V7** | 已登记独立发布的历史生成/修复 Adapter，提供哈希校验、结果核对、HTTP 候选准备与本地推理 CLI。当前可选工作流的实际候选仍需完整验证和审核。 |
| **工程验证** | 测试、构建、接口替身和离线检查分别说明相应工程行为，不能直接推导 LLM 成功率、协议泛化或安全性。 |

<details>
<summary><strong>展开：当前入口、版本与兼容约定</strong></summary>

当前新生成任务使用 `semantic_action` canonical workflow。`semantic_v3` 已退役，只保留历史读取与审计，不允许新建、重试或恢复，也不会自动继承旧证据资格。

当前源语义合同为 `sylph-tr.source-semantics/3.0`，要求显式数据来源和值提供、源原子分组、密钥及状态实例策略、消息接收绑定与目标上下文。旧输入可读取，不自动取得当前任务确认或执行资格；迁移需要重新审核，不能推断补齐协议假设。详见[当前入口与合同](docs/architecture/current-contracts-zh.md)。

项目展示名为 `sylphtr`，现有安装包与命令 `sylph-tr`、Python 包 `sylph_tr` 保持兼容；已绑定的协议标识与历史证据路径保留。

架构整改中的事件观察引理连接公开样例的闭合核心执行，完整源 DSL 与官方 Tamarin 的 refinement 仍未完成。可选 CPU 驻留 worker 的存在不代表已经启用或运行真实权重。

</details>

<details>
<summary><strong>展开：历史实验、模型与发布范围</strong></summary>

- 历史 V7 Adapter、当前宿主合成能力与当前模型实际生成效果分别评价。CPU 部署与历史 CUDA 实验分别记录，历史六例与编译器回退不作为当前主链的实证成绩；Git 仓库不分发完整 7B 基座权重。
- 代码重构、单元测试通过与固定响应接口测试，不构成 LLM 生成成功率提升的证据。支持的工程分组、资源依赖组与历史实验分开验证，以实际源码运行报告为准。
- 最近一次完整工程终验的冻结源码、原始统计及未就绪项见[证据与能力状态](docs/research/current-evidence-20261018-zh.md)。后续检出或文档修订不能继承为一次新的测试结果。
- 发布范围为代码与公开说明；不新增上传隐藏评测答案、私有审核材料、运行缓存、模型权重或本地密钥，并非完整实验 artifact 发布。
- 第三方知识和模型保留各自条款，使用时需核对来源、许可证与数据切分；公开检索材料不能自动成为可信审核证据。
- 既有实验只支持其原始版本；当前未宣称完成通用自然语言 → Python → Tamarin 的 refinement，或取得新的顶会级实验结果。
- 实际 SignedChallenge 的新增原文规则语法证书及未闭合连接见[输入与目标解析保真边界](docs/development/input-surface-soundness.md)；局部 Lean 证明不等于官方 Tamarin 语义或严格接受。
- 解码规则树的顺序局部绑定、全部事实解释及实际核心分量对应见[规则到核心的连接](docs/development/rule-core-connection.md)。后续[完整目标文本与执行连接](docs/development/full-surface-semantics.md)覆盖项目受限理论语法及投影核心运行；官方语义和严格验收义务仍开放。
- [固定参考语法与签名等式连接](docs/development/reference-syntax-equations.md)补充完整文本的参考语法嵌入及受限项代数的双向相等对应；官方源码转录、攻击者与执行语义连接仍未验证，不授予严格接受。

</details>

---

<p align="center">
  <strong>sylphtr</strong><br />
  <sub>需求有来源，模型有约束，结论有证据。</sub><br /><br />
  <a href="CONTRIBUTING.md">参与开发</a> ·
  <a href="CITATION.cff">引用信息</a> ·
  <a href="THIRD_PARTY.md">第三方材料</a> ·
  <a href="NOTICE.md">发布与许可</a>
</p>
