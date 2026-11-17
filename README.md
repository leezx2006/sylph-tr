# Sylph-TR

稳定、可复现的安装与分层验证命令见
[工程基线说明](docs/engineering-baseline.md)。

Verifier-guided typed-patch beam search：参见
[docs/verifier-guided-test-time-search.md](docs/verifier-guided-test-time-search.md)。
规则变量来源、状态生命周期与受约束自动修复：参见
[docs/variable-origin-and-state-lifecycle.md](docs/variable-origin-and-state-lifecycle.md)。
Linux VM 正式后端、部署前探针和真实 Tamarin smoke：参见
[docs/vm-backend-deployment.md](docs/vm-backend-deployment.md)。

> 当前 benchmark 已包含 6 个“安全参考模型 + 最小漏洞变体”协议家族，
> 并在真实 Tamarin 1.12.0 环境完成 13/13 端到端验收。范围、变体契约和
> 运行方法见 [Benchmark 协议语料与漏洞变体](docs/benchmark-corpus.md)。

Benchmark Web 控制台位于 `apps/benchmark-web/`，支持协议浏览、候选
`.spthy`/`.zip` 通用检查、按案例 Action 接口进行隐藏 Oracle 评测、报告导入、
指标重算和 CLI 命令生成。在线前端通过受限 API 把检查交给本地或 Oracle VM
中的 Tamarin 执行。操作说明见
[Benchmark Console 使用手册](docs/benchmark-web-manual.md)。

Sylph-TR 是一个面向 Tamarin Prover 的在线语义约束生成与认证系统：Paper B
把自然语言安全协议、威胁模型和安全目标转换为 `.spthy`，真实 Tamarin 提供
证明与前端证据，Paper A 再用候选独立需求契约做最终的 fail-closed 认证。

项目中的 benchmark 是 Sylph-TR 的内部评价系统，用来测量代码生成、性质形式化、Tamarin 验证、错误修复和跨协议泛化能力；它不是项目本体。

## 项目目标

```text
自然语言协议 + 威胁模型 + 安全目标
                 ↓
        Paper B 在线约束生成
                 ↓
     Typed DSL 编译 + Tamarin 验证
                 ↓
       Paper A 候选独立认证
                 ↓
       接受或受限诊断修复
```

最终希望覆盖四类核心任务：

- `ModelGen`：从协议描述生成完整 Tamarin 模型；
- `PlanGen`：生成角色、密钥、消息流和性质组成的结构化建模计划；
- `PropertyGen`：把自然语言安全目标转换成 action facts 与 lemmas；
- `ModelRepair`：根据 Tamarin 日志或攻击轨迹修复模型。

## 当前状态

Sylph-TR 目前处于工程原型阶段。仓库只对已经完成的能力做可运行承诺：

| 模块 | 状态 | 说明 |
|---|---|---|
| 项目与 benchmark 设计 | 已有 | 包含任务、指标、数据切分与实验方案 |
| Tamarin 分层验证器 | 可运行 | 已实现语法/良构、隐藏可达性、安全性质 oracle 和语义契约四层验证 |
| Benchmark Web/API | 可运行 | 前端检测 VM 执行链、提交受控任务、可视化 LangGraph-style 生成流程并自动加载四层验证报告 |
| 自然语言生成桥接 | 可运行接口 | Web 输入自然语言协议，后端生成 Prompt Bundle、输入 hash，并预留受信 AI Agent 回调 |
| 义务闭包超图后端 | 可运行 | 有限 AND 超图、双向闭包、哈希绑定证据账本、失败关闭和认证 API |
| 数据集契约 | 建设中 | 案例契约可自动校验，已有 smoke 案例；正式语料和固定 split 尚待扩充 |
| Paper B 在线生成 | 可运行 | Typed DSL、确定性编译、检索与验证器引导修复 |
| Paper A 最终认证 | 可运行 | 候选独立契约、NativeFragment-v1、source-bound Tamarin attestation |
| LoRA/QLoRA 训练 | 不采用 | 当前架构不维护 adapter 训练或玩具低秩训练路径 |
| Paper C refinement | 研究原型 | 模型到实现的 refinement artifact 与再认证边界 |

仓库当前不包含已训练权重，也不宣称已经获得模型实验结果。

## 仓库结构

```text
src/sylph_tr/        Sylph-TR Python 包与验证能力
  generation/         候选生成、Protocol IR 与受限修复
  verification/       Tamarin 执行、版本与证明证据
  adequacy/           Paper A 候选独立语义认证
  refinement/         Paper C 模型到实现 refinement
configs/             模型与生成配置契约
data/                数据构建约定（不混入 benchmark 测试答案）
benchmark/           Benchmark 案例、切分、指标与评测说明
tests/               单元测试和 fake Tamarin fixtures
docs/                Benchmark 设计、模型卡、数据卡和项目材料
tools/               Tamarin 环境与报告生成工具
third_party/         第三方 Tamarin 教材和示例
references/          研究参考文献
```

完整模块所有权、允许依赖方向、Paper A/B/C 连接契约和冻结产物规则见
[工程边界与整体脉络](docs/architecture/system-boundaries.md)。Paper A 的新生产调用
统一从 `sylph_tr.adequacy.api` 进入；包根仅保留历史兼容导入。

生成的权重、实验运行目录和评测报告应写入 `checkpoints/`、`runs/` 或 `artifacts/`，这些目录不会提交到 Git。

## 当前可运行能力

要求 Python 3.10 或更高版本：

```bash
python -m pip install -c constraints/core.txt -e .
python tools/testing/run_test_group.py core
python tools/testing/run_test_group.py search
```

安装 Tamarin 后，可以检查单个模型或整个目录：

```bash
sylph-tr check path/to/model.spthy
sylph-tr check path/to/models --timeout 60 --jobs 4
```

校验正式 benchmark 案例契约：

```bash
sylph-tr benchmark validate benchmarks/sylph_tr_legacy/cases
```

运行参考模型自检，依次执行语法/良构、可执行性、安全性质和语义契约验证：

```bash
sylph-tr benchmark run benchmarks/sylph_tr_legacy/cases \
  --output-dir artifacts/benchmark-reference
```

评测模型生成的候选代码：

```bash
sylph-tr benchmark run benchmarks/sylph_tr_legacy/cases \
  --candidates path/to/generated-models \
  --fail-on-case-failure \
  --fail-on-unknown
```

也可以显式指定 Tamarin：

```bash
sylph-tr check path/to/models \
  --tamarin /usr/local/bin/tamarin-prover \
  --output-dir artifacts/syntax-check
```

`check` 命令只负责通用 Tamarin 检查；`benchmark run` 使用案例 oracle、
evaluator-held lemmas 和版本化语义契约驱动四层 stage 链。完整操作、案例制作
和核心技术说明见 [验证与评测说明手册](docs/validation-manual.md)。

Benchmark API 的自然语言生产入口统一为 `POST /api/generation-workflows`。
工作流先建立需求分析与 Protocol IR，再生成 Typed DSL、确定性编译 `.spthy`、
运行真实 Tamarin 与前端 attestation，最后执行 Paper A 认证。主工作流默认采用
VOST-CoT：初始轮生成候选束，修复轮只生成与父源码哈希绑定的局部补丁；静态门
幸存分支逐个交给 Tamarin，并按可信验证进展保留分支和回溯。旧的
`/generation-requests/{id}/deepseek-run` 兼容转发器已删除。外部受信 Agent 回调
仍可用于非生产生成请求，但不能建立主工作流的 accepted 真值。详见
[VOST-CoT 设计与接口](docs/vost-cot.md)和
[Tamarin-in-the-loop](docs/tamarin-in-the-loop.md)。

## 文档

- [可复现工程基线](docs/engineering-baseline.md)
- [工程边界与整体脉络](docs/architecture/system-boundaries.md)
- [知识库分发归属清单](knowledge_base/distribution-manifest.json)
- [固定效果评测清单](benchmarks/effectiveness/fixed-evaluation.json)
- [现阶段使用手册](docs/current-user-manual.md)
- [Benchmark 总体设计](docs/benchmark-design.md)
- [模型卡模板](docs/model-card.md)
- [数据卡与防泄漏要求](docs/dataset-card.md)
- [CrypFormBench 复现入口](benchmark/README.md)
- [原 Sylph-TR Benchmark 案例契约](benchmarks/sylph_tr_legacy/cases/README.md)
- [Benchmark 切分规则](benchmark/splits/README.md)
- [验证与评测说明手册](docs/validation-manual.md)
- [义务闭包超图：数学内核、证明与后端实现](docs/obligation-hypergraph.md)
- [VOST-CoT：验证器引导的义务搜索树](docs/vost-cot.md)
- [Tamarin-in-the-loop：同步候选验证与受限修复](docs/tamarin-in-the-loop.md)

当前 VOST 已升级到 V2–V4：后端使用持久化 AND-OR DAG 和成功证书缓存，修复轮强制使用 schema 2.0 typed AST，并将真实失败—修复—验证轨迹作为独立检索通道。实现与验证边界见 [VOST V2–V4 文档](docs/vost-cot.md)。

## 近期工程里程碑

1. 扩充候选独立 Paper A 契约与 NativeFragment 支持范围；
2. 完善 Paper B 在线生成、受限诊断反馈与配对消融实验；
3. 固定 Tamarin 版本、前端 transcript 和最终认证证据链；
4. 扩充真实协议案例与跨协议泛化评测；
5. 将 Paper C refinement 与 Paper A 再认证边界接入独立实验链；
6. 发布数据卡、证据清单和可复现的 A/B 基准实验结果。

## 第三方材料

`third_party/` 和 `references/` 中的材料不自动视为 Sylph-TR 的训练集或 benchmark。使用前必须确认来源、许可、版本和数据切分归属，避免测试集泄漏。
