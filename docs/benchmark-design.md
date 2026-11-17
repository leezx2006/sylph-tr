# 面向 LLM 的 Tamarin 符号模型生成 Benchmark 设计

> 汇报人：[姓名]  
> 项目：[项目名称]  
> 日期：[日期]

---

## 1. 研究背景与问题

### 1.1 背景

Tamarin 是密码协议形式化验证工具。研究者需要将自然语言协议描述转化为 `.spthy` 符号模型，并进一步证明保密性、认证性等安全性质。

该过程门槛高，主要困难包括：

- 自然语言中的角色、密钥、消息和安全目标容易存在歧义；
- Tamarin 模型不仅需要语法正确，还必须可执行、符合协议语义；
- 模型通过某个 lemma 并不必然代表协议建模正确，可能出现不可执行或过度简化的“空洞证明”；
- LLM 生成失败后，还需要理解 Tamarin 的验证日志并完成修复。

### 1.2 现有工作与不足

Mao 等人的工作构建了自然语言协议描述与符号模型的配对基准，重点评估从协议文档生成符号模型的能力。

本项目进一步聚焦原生 Tamarin `.spthy` 建模，补充以下评测缺口：

- 模型是否可执行；
- 安全性质是否得到正确的“证明或攻击”结果；
- 模型是否忠实表达原协议；
- 模型能否在验证反馈下修复错误；
- Paper B 在线约束、验证器反馈与 RAG 是否分别带来可量化收益；
- RAG 是否因检索到测试答案而产生数据泄漏。

---

## 2. Benchmark 的目标与定位

### 2.1 一句话定位

构建一个面向 Tamarin 的验证驱动 benchmark，评估 LLM 从自然语言生成、验证和修复密码协议符号模型的真实能力。

### 2.2 核心目标

```text
自然语言协议 + 威胁模型 + 安全目标
              ↓
      结构化建模计划（可审计 CoT）
              ↓
        生成 Tamarin .spthy 模型
              ↓
  Tamarin 解析、可执行性与性质自动验证
              ↓
     验证日志 / 攻击轨迹驱动的模型修复
```

### 2.3 与 Mao benchmark 的差异

| 维度 | Mao 等工作 | 本项目 benchmark |
|---|---|---|
| 核心任务 | 文档到符号模型生成 | 原生 Tamarin 模型生成、验证与修复 |
| 输出形式 | λ-DSL、SAPIC+ 及后端模型 | `.spthy` 多重集重写规则与 lemma |
| 正确性 | 模型是否正确生成 | 解析、可执行、验证结果、语义保真共同判定 |
| 修复能力 | 流程中的轻量修复 | 独立量化“日志到最小修复”任务 |
| RAG 评测 | 非重点 | 隔离 RAG 库并测量检索收益与泄漏 |
| 泛化能力 | 总体案例成功率 | ID、组合 OOD、家族 OOD 分层评测 |

---

## 3. Benchmark 任务设计

### 3.1 任务一：ModelGen - 自然语言到 Tamarin 模型

**输入：** 协议描述、威胁模型与待证明安全目标。  
**输出：** 完整 `.spthy` 文件。  
**目标：** 评估 LLM 的端到端形式化建模能力。

### 3.2 任务二：PlanGen - 结构化建模计划生成

**输入：** 协议自然语言描述。  
**输出：** 结构化协议计划，例如角色、密钥、新鲜值、消息、攻击者与性质。  
**目标：** 以可审计的结构化推理替代不可控的自由 CoT。

```json
{
  "roles": ["Initiator", "Responder"],
  "fresh_values": ["ni", "nr"],
  "long_term_keys": ["skI", "skR"],
  "messages": [],
  "threat_model": ["Dolev-Yao"],
  "properties": ["secrecy", "injective_authentication"]
}
```

### 3.3 任务三：PropertyGen - 安全性质形式化

**输入：** 协议模型与自然语言安全目标。  
**输出：** action facts 与 Tamarin lemmas。  
**目标：** 评估从安全需求到形式化性质的转换能力。

### 3.4 任务四：ModelRepair - 验证反馈驱动修复

**输入：** 错误 `.spthy` 文件、Tamarin 日志或攻击轨迹。  
**输出：** 最小修复补丁或完整修复模型。  
**目标：** 评估模型定位并修复建模错误的能力。

---

## 4. 数据集与案例组织

### 4.1 案例目录结构

```text
case_id/
├── spec.md                  # 面向模型的自然语言协议描述
├── protocol_plan.yaml       # 人工标注的结构化协议计划
├── reference.spthy          # 参考模型
├── oracle.yaml              # 预期验证结果
├── semantic_contract.yaml   # 协议语义约束
├── buggy.spthy              # 错误变异模型（可选）
├── failure.log              # Tamarin 失败日志（可选）
├── repair.patch             # 最小修复补丁（可选）
└── provenance.yaml          # 来源、版本、许可与标注记录
```

### 4.2 数据来源

- Tamarin 教材中的理论、习题和配套 `.spthy` 示例；
- Tamarin 官方 GitHub 示例库；
- 有公开形式化模型的经典密码协议与论文案例；
- 在公开协议规范基础上人工制作的简化案例与缺陷变体。

### 4.3 难度层次

| 层级 | 主要特征 | 示例能力 |
|---|---|---|
| L1 基础 | 两角色、少量消息 | 对称/非对称加密、哈希、保密性 |
| L2 组合 | PKI、签名、DH、多步流程 | 认证、会话绑定、状态 fact |
| L3 有状态 | 三角色、分支、泄露规则 | TTP、票据、可信信道、重放 |
| L4 挑战 | 计数器、循环、XOR、DH、重同步 | 5G AKA / Noise 的简化子集 |

### 4.4 推荐 v0.1 规模

| 集合 | 建议数量 | 用途 |
|---|---:|---|
| Generation/RAG corpus | 80-120 个案例 | 在线生成示例和检索知识 |
| Dev | 12 个案例 | 调参、改 prompt、调试评测器 |
| Test-ID | 12 个案例 | 同分布泛化 |
| Test-Compositional OOD | 12 个案例 | 已见要素的新组合 |
| Test-Family OOD | 12 个案例 | 未见协议家族 |
| Repair | 每个核心案例 1 个变异 | 修复能力评测 |

---

## 5. 正例、反例与修复对

每个核心协议包含一对语义相关模型：

```text
P_secure：正确模型，安全性质应被证明
P_buggy ：最小错误变异，目标性质应被 Tamarin 攻击推翻
```

典型错误变异包括：

- 删除或复用 fresh nonce，制造重放；
- 删除消息中的身份、nonce 或 session key 绑定；
- 删除状态 fact，制造跨会话混淆；
- 混淆线性 fact 与持久 fact；
- 缺失长期密钥泄露/角色泄露规则；
- 将强认证性质错误写成弱认证性质。

**设计意义：** 同时测试“安全时能证明”和“有漏洞时能发现攻击”，避免模型通过过度简化协议或攻击者来获得虚假高分。

---

## 6. 自动验证与语义检查

### 6.1 四层验证链

```text
第 1 层：语法解析
第 2 层：exists-trace 可执行性
第 3 层：lemma 的证明 / 攻击结果
第 4 层：协议语义约束检查
```

当前工程实现状态：统一案例契约、隔离准备、stage 编排和报告链已完成；第 1 层
语法/良构、第 2 层隐藏 `exists-trace` 多目标门禁、第 3 层隐藏安全 lemma
oracle 对照和第 4 层 AST-lite 语义契约均已接入同一顺序门禁 pipeline。

### 6.2 语义约束示例

```yaml
schema_version: "2.0"
constraints:
  - id: nonce_is_fresh
    type: action_arg_fresh
    description: Running records a nonce created with Fr.
    parameters: {action: Running, arg: 2}
  - id: signature_binds_peer
    type: action_args_in_function
    description: The signature binds both identities and the nonce.
    parameters: {action: Running, args: [0, 1, 2], function: sign}
  - id: long_term_key_not_public
    type: fact_arg_not_directly_output
    description: The private key is not a direct network output.
    parameters: {fact: Ltk, arg: 1}
```

实现使用平衡括号和规则区段解析提取 facts、terms、builtin、`Fr`、`Out` 与
函数载荷关系。当前约束是有限、可解释、确定性的语义近似，不宣称等价于完整
Tamarin AST 或自然语言协议等价判定。

### 6.3 为什么必须检查可执行性与语义

若一个模型没有角色完成规则、缺失状态转换，或严重弱化攻击者，它仍可能让安全 lemma “证明成功”。因此，只有同时满足“可执行 + 验证结果正确 + 语义完整”的模型才可被视为正确。

---

## 7. 量化评估指标

### 7.1 语法解析率

\[
\mathrm{PR}=\frac{1}{N}\sum_{i=1}^{N}P_i
\]

其中 \(P_i=1\) 表示第 \(i\) 个生成模型可被 Tamarin 解析。

### 7.2 可执行率

\[
\mathrm{ER}=\frac{1}{N}\sum_{i=1}^{N}E_i
\]

其中 \(E_i=1\) 表示该模型的 `exists-trace` lemma 被证明。

### 7.3 性质结果正确率

\[
V_i=\frac{1}{m_i}\sum_{j=1}^{m_i}
\mathbb{I}[\hat y_{ij}=y_{ij}]
\]

\[
\mathrm{VRA}=\frac{1}{N}\sum_{i=1}^{N}V_i
\]

其中 \(y_{ij}\) 是第 \(i\) 个案例第 \(j\) 个 lemma 的预期结果，\(\hat y_{ij}\) 是 Tamarin 实际结果。

另外分别报告：

\[
\mathrm{PSR}=\frac{\#\text{正确证明的正向性质}}{\#\text{正向性质}}
\]

\[
\mathrm{ADR}=\frac{\#\text{正确发现攻击的负向性质}}{\#\text{负向性质}}
\]

### 7.4 语义保真度

\[
\mathrm{SC}_i=
\frac{\sum_{k=1}^{q_i}w_kC_{ik}}
{\sum_{k=1}^{q_i}w_k}
\]

其中 \(C_{ik}\) 表示第 \(k\) 个语义约束是否满足，\(w_k\) 为其权重。

建议权重：消息绑定 0.30、角色状态机 0.25、密钥与新鲜值 0.20、攻击者模型 0.15、事件映射 0.10。

### 7.5 完全正确率 - 主指标

\[
F_i=P_i\cdot E_i\cdot
\left(\prod_{j=1}^{m_i}\mathbb{I}[\hat y_{ij}=y_{ij}]\right)
\cdot\mathbb{I}[\mathrm{SC}_i=1]
\]

\[
\mathrm{FCR}=\frac{1}{N}\sum_{i=1}^{N}F_i
\]

只有模型可解析、可执行、所有性质结果正确、所有语义约束满足时，该案例才记为完全正确。

### 7.6 连续辅助分数

\[
\mathrm{TamiScore}_i=100\cdot P_i
\left(0.15E_i+0.45V_i+0.40\mathrm{SC}_i\right)
\]

该分数用于观察渐进改进；主结论仍以 FCR 为准。

### 7.7 修复能力

\[
\mathrm{RSR}=\frac{1}{B}\sum_{b=1}^{B}R_b
\]

其中 \(R_b=1\) 表示错误案例修复后达到完全正确。

\[
\mathrm{ARR}=
\frac{\sum_b R_b\cdot r_b}{\sum_bR_b}
\]

其中 \(r_b\) 为成功修复所需轮数。

### 7.8 CoT 与 RAG 指标

结构化建模计划用字段级 F1 衡量：

\[
\mathrm{PlanF1}=\sum_h\alpha_h\cdot\mathrm{F1}_h
\]

检索证据覆盖率：

\[
\mathrm{EvidenceRecall@k}=
\frac{1}{N}\sum_{i=1}^{N}
\frac{|G_i\cap R_i^k|}{|G_i|}
\]

RAG 带来的增益：

\[
\Delta_{\mathrm{RAG}}=
\mathrm{FCR}_{\mathrm{PaperB+RAG}}
-\mathrm{FCR}_{\mathrm{PaperB}}
\]

---

## 8. 防泄漏与泛化设计

### 8.1 两种评测模式

| 模式 | 允许检索内容 | 目的 |
|---|---|---|
| Closed-book | 不允许检索 | 测试 Paper B 在线约束本身的建模能力 |
| Grounded RAG | 文档、原语模板、训练案例 | 测试 RAG 的实际增益 |

**约束：** 测试案例、同源变体、参考答案与攻击轨迹均不得进入 RAG 索引。

### 8.2 三类泛化测试

| 切分 | 含义 |
|---|---|
| ID | 训练中见过相近类型的协议与原语 |
| Compositional OOD | 原语见过，但组合方式未见过 |
| Family OOD | 整个协议家族未见过 |

泛化保持率：

\[
\mathrm{GR}_{OOD}=\frac{\mathrm{FCR}_{OOD}}{\mathrm{FCR}_{ID}}
\]

---

## 9. 实现框架与复现设计

### 9.1 推荐技术栈

```text
Windows + WSL2 Ubuntu
Tamarin 1.12（版本固定）
Python 3.11
Pytest：评测测试框架
Pydantic：样本字段校验
PyYAML：案例配置读取
Git / GitHub：版本管理与复现
Docker：评测器稳定后封装环境
```

### 9.2 自动化评测流程

```text
候选模型 .spthy
      ↓
临时目录隔离运行
      ↓
调用 tamarin-prover，并设置 timeout
      ↓
解析 verified / falsified / error / timeout
      ↓
对照 oracle.yaml 与 semantic_contract.yaml
      ↓
输出逐案例 JSON 结果与汇总表
```

### 9.3 应记录的复现实验信息

- Tamarin 版本与容器镜像 hash；
- 在线生成模型、不可变 revision、服务参数与输入数据版本；
- RAG 索引版本、检索文档 ID、top-k；
- prompt 模板版本、temperature、随机种子；
- timeout、硬件与推理成本；
- 原始模型输出、Tamarin 原始日志与最终评分。

---

## 10. 实验设置与消融

### 10.1 对照组

| 编号 | 方法 |
|---|---|
| B0 | Base LLM + Prompt |
| B1 | Base LLM + Structured CoT |
| B2 | Base LLM + RAG + Structured CoT |
| B3 | Paper B + Tamarin detect-only |
| B4 | Paper B + Tamarin + Paper A detect-only |
| B5 | B4 + Paper A 不透明诊断反馈循环 |

### 10.2 应报告的结果

```text
PR、ER、VRA、PSR、ADR、SC、FCR、TamiScore、
RSR、ARR、PlanF1、EvidenceRecall@k、
FCR_ID、FCR_CompOOD、FCR_FamilyOOD
```

### 10.3 结论表达模板

> 相较于基线模型，[方法名称] 将 FCR 从 [x]% 提升至 [y]%，提升 [z] 个百分点；其中，RAG 在 [哪类协议] 上主要改善了 [语义保真/性质正确率]，Paper B 在线约束改善了 [语法/建模模式]，Paper A 不透明反馈将修复成功率提升至 [r]%。在 Family OOD 测试中，模型仍保持 [g]% 的 ID 性能，说明其具备一定跨协议家族泛化能力。

---

## 11. 阶段计划

| 阶段 | 工作内容 | 可交付结果 |
|---|---|---|
| 第 1 周 | 搭建 WSL/Tamarin/Python 环境 | 可运行 `.spthy` 与版本记录 |
| 第 2 周 | 建立 6 个种子案例 | 标准化案例目录与手工验证结果 |
| 第 3 周 | 开发评测器 | 自动输出 PR、ER、VRA、FCR |
| 第 4 周 | 制作错误变体与修复任务 | repair pairs 与 RSR/ARR |
| 第 5-8 周 | 扩展案例、做去重与 split | v0.1 benchmark |
| 后续 | 接入 Paper A/B、RAG 和反馈条件消融 | 完整实验结果与论文材料 |

---

## 12. 预期创新点

1. 面向原生 Tamarin `.spthy` 的自然语言建模、性质生成与修复一体化 benchmark。
2. 以“解析 + 可执行性 + 验证结果 + 语义保真”定义完全正确率，避免空洞证明。
3. 引入安全/漏洞成对案例，统一评估证明安全性与发现攻击的能力。
4. 建立 Tamarin 验证日志驱动的模型修复任务，并量化修复成功率与修复轮数。
5. 建立 RAG 隔离与 ID/OOD 分层评测机制，区分真实泛化与检索泄漏。

---

## 13. 汇报结尾

> 本项目的 benchmark 不只回答“LLM 会不会写 Tamarin 语法”，而是回答“LLM 是否能够忠实建模协议、生成可执行模型、正确证明或发现攻击，并在验证失败后完成可量化修复”。该 benchmark 将为 Paper B 在线约束生成、Paper A 独立认证与 RAG 的效果提供可复现、可解释的评测基础。
