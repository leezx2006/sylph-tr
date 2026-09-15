# sylphtr

## 本地工作目录

当前工作副本位于 **`D:\sylphtr`**，从原仓库的实际工作区选择性复制，包含未提交的代码修改，不是旧 Git HEAD 的完整检出。

- 日常开发看 `src/`，前端看 `apps/benchmark-web/`，测试看 `tests/`，知识数据看 `knowledge_base/`。
- 保留现有目录相对关系、兼容导入、知识来源和库内证据；没有重新签发证书或继承旧任务验收资格。
- 历史实验、论文、下载副本、隐藏答案和旧任务存储仍在 `C:\Users\Leezx\Documents\ChatGPT\论文B\sylph-tr-paper-b`，原仓库未删除。依赖这些材料的历史复现实验应在原仓库进行。
- DeepSeek 配置已存入被 Git 忽略、限当前用户访问的 `.local/console-auth/provider.env`，不进入前端。SSH 私钥、旧任务注册和审核信任配置没有复制，新工作区不继承旧任务的验收资格。
- 当前 3000/8788 服务已切换至 D 盘。启动入口为 `tools/environment/start_local_console.ps1`，它不会抢占已有端口；重启复用本工作区口令，进程与日志位置记录在 `.local/console-state.json`。
- 前端访问 `http://127.0.0.1:3000/`，后端只监听本机 `8788`。本地启动器启用自动会话，无需手动登录；后端 Bearer 鉴权仍启用。自动会话仅限本机同源页面，不适用于共享或远程部署，也不防御同一电脑上的恶意程序。手动口令保留在 `.local/console-auth/browser-session-token.txt`，不要放入 URL 或提交 Git。远程部署须关闭 `SYLPH_TR_LOCAL_AUTO_LOGIN` 并使用独立认证。
- 本目录不是可直接整包上传的公开发布物。复制清单与校验记录放在 `.local/migration-20260912/`，不纳入 Git。

**以 LLM 语义解译为起点，面向 Tamarin 的密码协议建模、形式验证与反馈修复研究原型。**

sylphtr is a research prototype for LLM-assisted security protocol modeling in Tamarin, combining semantic interpretation, structured action planning, deterministic compilation, and verifier-guided repair.

sylphtr 将自然语言协议描述逐步转换为可分析的 Tamarin 模型。系统不是让大模型一次性输出整份代码，而是分离“理解协议”“规划操作”“编译检查”和“验证修复”，让不同阶段的错误能够被定位和审查。

## 核心流程

1. **LLM 语义解译**

   从原文提取参与方、密码原语、消息内容、交互顺序、状态、安全目标和妥协条件。未说明或存在歧义的内容应保留为不确定项，不能擅自补成协议假设。

2. **需求检查与澄清确认**

   主机检查结构和约束，用户澄清关键问题，形成后续建模需要遵守的需求。需求确认本身不等于安全证明或保真认证。

3. **知识检索与 LLM 动作规划**

   系统提供经过公开字段过滤的协议知识、算子契约和依赖上下文。LLM 据此生成 Semantic Action Plan，明确接收、构造消息、签名、验签、状态操作及事件发射等行为。

4. **确定性编译与语义检查**

   主机将动作计划转换为带类型、作用域和来源信息的 IR，再生成 Tamarin 代码。非法密钥使用、不可推导的值、状态生命周期错误等不能绕过检查。

5. **Tamarin 分析与反馈修复**

   执行逐规则检查、完整良构检查及目标性质分析。失败后，根据诊断和保守相关范围提出受限修复，并重新进入检查与证明链；超时和工具错误不算成功。

6. **独立保真审核与严格验收**

   分别核验可执行性、安全性质、需求保真，以及模型和证据是否绑定到同一候选。机器证明通过不能替代自然语言保真审核。

## 两层 LLM 的分工

**语义解译回答“原文要求的协议是什么”；动作规划回答“怎样用系统支持的操作准确表达这个协议”。**

后者不能重新解释或弱化前者已经确认的需求。对于已经提供合格结构化需求的输入，可以跳过重复解译。

已经给定的固定模型使用独立的输入模式，不应被当成 LLM 自主生成结果。未注册、未审核或证据不完整的任务，不会因为工具返回 `verified` 就自动获得严格接受资格。

## 当前边界

sylphtr 仍处于研究原型阶段，自动合成与搜索主要覆盖受支持的有限协议结构，尚不具备任意密码协议的通用建模保证。当前可执行合成与搜索主要集中于受支持的签名认证及相关有限组合；草图库中的条目数量不等于已支持的端到端协议族数量。

项目没有发布专用训练权重，也不将主机合成、单元测试或固定响应测试称为 LLM 能力提升。Tamarin 证明仅针对给定模型和威胁假设，不自动意味着标准合规、计算安全或实现安全。

`timeout`、`unknown`、`tool_error`、缺失结果和缺失目标不能算作安全证明成功。对于原本不安全的协议，忠实建模并找到攻击可以是分析任务的正确结果，但不能算作“安全协议生成成功”。

本仓库中的 Lean 探索和局部编译检查，也不代表已经完成整个自然语言 → Python → Tamarin 链路的通用 refinement 证明。

## 工程结构

- `src/sylph_tr/runtime/`：HTTP 入口、任务编排、模型提供器和持久化；
- `src/sylph_tr/requirements/`：语义解译、标准需求、澄清和需求环境；
- `src/sylph_tr/generation/`：动作规划、受限搜索和修复决策；
- `src/sylph_tr/compiler/`：类型、作用域、调度、IR、性质公式与 Tamarin 编译；
- `src/sylph_tr/rag/`：知识治理、分词与检索；
- `src/sylph_tr/verification/`：Tamarin 适配、结果解析、证明队列与编译检查；
- `src/sylph_tr/acceptance/`：受信合同、保真审核、证据绑定与严格验收；
- `src/sylph_tr/evaluation/`：评测任务、阶段评分、指标和实验入口；
- `src/sylph_tr/compat/`：仍须兼容的旧模式；是否可执行仍由原有准入政策决定；
- `src/sylph_tr/benchmark/`：旧 Python 导入路径兼容层，不再承载生产实现；
- `apps/benchmark-web/`：Web 控制台、前端状态展示与本地鉴权代理；
- `tests/unit/`、`tests/integration/`、`tests/regression/`：单元、跨组件和历史回归测试；
- `examples/`：公开开发示例及负例；
- `formal/`：范围明确的形式化定义与证明探索。

语义动作执行主链已按需求、动作、验证、确定性修复、跨层修复、局部修复和收尾拆分。原有任务存储、锁、证明队列和信任资源仍由既有服务管理，不为新模块重复创建另一套运行时。

目录职责与兼容规则见 [仓库布局](docs/architecture/repository-layout-zh.md)，使用入口见 [文档导航](docs/README.md)。目录迁移不代表完成全系统依赖解耦；历史数据、冻结源码、证书和 Lean 材料继续保留原址。

## 开始使用

从仓库根目录安装 Python 包：

项目展示名称统一为 `sylphtr`。现有安装包和命令 `sylph-tr`、Python 包 `sylph_tr` 保持兼容，不改动已绑定的协议标识和历史证据路径。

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

- 本项目没有发布已训练的 sylphtr 模型权重；主机合成能力与 LLM 自主生成能力必须分开评价。
- 代码重构、单元测试通过和固定响应接口测试，不构成 LLM 生成成功率提升的证据。
- 工程原型仍有历史测试失败与未完成的集成边界，不宣称全库测试全绿。
- 此次发布以代码与公开说明为范围，不新增上传隐藏评测答案、私有审核材料、运行缓存、模型权重或本地密钥；并非完整实验 artifact 发布。
- 文档中的历史实验和路线记录仅代表对应版本，不能直接作为当前版本的能力承诺。
- 第三方知识与模型的使用仍需核对来源、许可证和数据切分；公开检索材料不能自动成为可信审核证据。
