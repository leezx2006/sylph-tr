# Sylph-TR

**面向 Tamarin 的 LLM 辅助密码协议建模与验证反馈修复研究原型。**

Sylph-TR is a research prototype for LLM-assisted security protocol modeling in Tamarin, combining structured semantic plans, deterministic compilation, retrieval guidance, and verifier-guided repair.

它不是已经训练完成的专用大模型，也不是任意自然语言协议的一键安全认证器。项目研究的是：如何把现有 LLM 接入受约束、可检查、可恢复的建模流程，并保留候选与验证证据之间的对应关系。

## 工作流程

```text
自然语言协议描述
    ↓
结构化需求草案 → 用户澄清与确认
    ↓
公开知识检索与依赖上下文
    ↓
LLM 生成 Semantic Action Plan
    ↓
主机确定性编译 → 类型、作用域、来源、状态与事件检查
    ↓
Tamarin Rule Seal → 完整良构检查 → 可执行性与安全性质分析
    ↓
失败诊断 → 受限补丁或重新搜索 → 重新验证
    ↓
独立保真审核与证据绑定检查 → 严格验收
```

已经给定的固定模型使用独立的输入模式，不应被当成 LLM 自主生成结果。未注册、未审核或证据不完整的任务，不会因为工具返回 `verified` 就自动获得严格接受资格。

## 目前具备什么

| 部分 | 职责 |
|---|---|
| 需求整理 | 将协议描述组织为参与方、密码机制、安全目标与交互/状态约定，保留不确定项供澄清 |
| 检索与上下文 | 使用公开协议知识、草图和原子算子，提供当前候选的依赖信息，并执行 benchmark 隔离策略 |
| 结构化生成 | 让模型输出语义动作计划；主机负责低层 IR 和 Tamarin 代码的确定性构造 |
| 编译与检查 | 检查变量与类型、密钥使用、值来源、状态生命周期及事件条件 |
| 验证与修复 | 对接 Tamarin，区分证明、攻击、超时与工具错误，并将受限修复重新送入检查链 |
| 长时任务 | 逐引理持久化、受控暂停/恢复、证据身份校验及有效结果复用 |
| Web/API | 提交与查看任务、检查诊断、重试、审核和下载；区分执行状态与严格验收结果 |

上述能力的成熟度并不一致。当前可执行合成与搜索主要集中于受支持的签名认证及相关有限组合；草图库中的条目数量不等于已支持的端到端协议族数量。

## 如何理解结果

系统分别判断：

1. **可执行性**：指定执行见证是否被证明；
2. **安全性质**：固定目标引理是否得到证明，或是否发现攻击；
3. **语义保真**：模型是否忠实对应受信需求，仍需相应独立审核；
4. **证据绑定**：模型、性质、合同、工具结果及审核是否属于同一候选。

`timeout`、`unknown`、`tool_error`、缺失结果和缺失目标不能算作安全证明成功。
对于原本不安全的协议，忠实建模并找到攻击可以是分析任务的正确结果，但不能算作“安全协议生成成功”。

Tamarin 的符号模型证明不自动意味着标准合规、计算安全或实现安全。本仓库中的 Lean 探索和局部编译检查，也不代表已经完成整个自然语言 → Python → Tamarin 链路的通用 refinement 证明。

## 工程结构

- `src/sylph_tr/generation/`：需求表示、语义动作、编译、知识状态与受限搜索；
- `src/sylph_tr/rag/`：知识治理、分词与检索；
- `src/sylph_tr/verification/`：Tamarin 适配、结果解析、证明队列与编译检查；
- `src/sylph_tr/benchmark/`：合同、任务编排、受限修复、证据与严格验收；
- `apps/benchmark-web/`：Web 控制台、前端状态展示与本地鉴权代理；
- `tests/`：单元、边界与回归测试；
- `examples/`：公开开发示例及负例；
- `formal/`：范围明确的形式化定义与证明探索。

语义动作执行主链已按需求、动作、验证、确定性修复、跨层修复、局部修复和收尾拆分。原有任务存储、锁、证明队列和信任资源仍由既有服务管理，不为新模块重复创建另一套运行时。

## 开始使用

从仓库根目录安装 Python 包：

```bash
python -m pip install -c constraints/core.txt -e .
```

使用已有 Tamarin 检查模型：

```bash
sylph-tr check path/to/model.spthy
```

实际证明还需要配置受支持的 Tamarin / Maude 环境。当前项目使用 Tamarin Prover 1.12.0 与 Maude 3.2.1；安装 Python 包本身不会安装证明工具或配置模型提供器。

- [安装、依赖与测试分组](docs/engineering-baseline.md)
- [公开签名认证正例与攻击负例](examples/bounded-signature-v1/README.md)
- [当前入口与历史功能边界](docs/runtime-entrypoints-and-history-zh.md)
- [Web 控制台说明](docs/benchmark-web-manual.md)
- [VM 验证后端说明](docs/vm-backend-deployment.md)

当前新生成任务使用 `semantic_action` canonical workflow。`semantic_v3` 已退役，只保留历史读取与审计，不允许新建、重试或恢复，也不会自动继承旧证据资格。

## 研究与发布边界

- 本项目没有发布已训练的 Sylph-TR 模型权重；主机合成能力与 LLM 自主生成能力必须分开评价。
- 代码重构、单元测试通过和固定响应接口测试，不构成 LLM 生成成功率提升的证据。
- 工程原型仍有历史测试失败与未完成的集成边界，不宣称全库测试全绿。
- 此次发布以代码与公开说明为范围，不新增上传隐藏评测答案、私有审核材料、运行缓存、模型权重或本地密钥；并非完整实验 artifact 发布。
- 文档中的历史实验和路线记录仅代表对应版本，不能直接作为当前版本的能力承诺。
- 第三方知识与模型的使用仍需核对来源、许可证和数据切分；公开检索材料不能自动成为可信审核证据。
