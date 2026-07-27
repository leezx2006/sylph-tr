# Sylph-TR

> 当前 benchmark 已包含 6 个“安全参考模型 + 最小漏洞变体”协议家族，
> 并在真实 Tamarin 1.12.0 环境完成 13/13 端到端验收。范围、变体契约和
> 运行方法见 [Benchmark 协议语料与漏洞变体](docs/benchmark-corpus.md)。

Benchmark Web 控制台位于 `apps/benchmark-web/`，支持协议浏览、候选
`.spthy`/`.zip` 通用检查、按案例 Action 接口进行隐藏 Oracle 评测、报告导入、
指标重算和 CLI 命令生成。在线前端通过受限 API 把检查交给本地或 Oracle VM
中的 Tamarin 执行。操作说明见
[Benchmark Console 使用手册](docs/benchmark-web-manual.md)。

Sylph-TR 是一个面向 Tamarin Prover 的专用大语言模型项目，目标是通过微调让模型把自然语言安全协议、威胁模型和安全目标转换为可验证、语义忠实的 `.spthy` 代码。

项目中的 benchmark 是 Sylph-TR 的内部评价系统，用来测量代码生成、性质形式化、Tamarin 验证、错误修复和跨协议泛化能力；它不是项目本体。

## 项目目标

```text
自然语言协议 + 威胁模型 + 安全目标
                 ↓
          Sylph-TR 生成模型
                 ↓
           Tamarin 验证
                 ↓
      诊断反馈与自动修复（规划中）
                 ↓
          Benchmark 统一评分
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
| Benchmark Web/API | 可运行 | 前端检测 VM 执行链、提交受控任务并自动加载四层验证报告 |
| 数据集契约 | 建设中 | 案例契约可自动校验，已有 smoke 案例；正式语料和固定 split 尚待扩充 |
| 微调训练 | 待实现 | 尚未选择并固化基座模型、训练框架和正式配置 |
| 模型推理 | 待实现 | 尚未发布 Sylph-TR adapter 或推理服务 |
| 验证反馈修复 | 待实现 | 当前验证器将作为修复闭环的基础 |

仓库当前不包含已训练权重，也不宣称已经获得模型实验结果。

## 仓库结构

```text
src/sylph_tr/        Sylph-TR Python 包与验证能力
configs/             模型、训练和生成配置契约
data/                数据构建约定（不混入 benchmark 测试答案）
benchmark/           Benchmark 案例、切分、指标与评测说明
tests/               单元测试和 fake Tamarin fixtures
docs/                Benchmark 设计、模型卡、数据卡和项目材料
tools/               Tamarin 环境与报告生成工具
third_party/         第三方 Tamarin 教材和示例
references/          研究参考文献
```

生成的权重、实验运行目录和评测报告应写入 `checkpoints/`、`runs/` 或 `artifacts/`，这些目录不会提交到 Git。

## 当前可运行能力

要求 Python 3.10 或更高版本：

```bash
python -m pip install -e .
python -m unittest discover -s tests -v
```

安装 Tamarin 后，可以检查单个模型或整个目录：

```bash
sylph-tr check path/to/model.spthy
sylph-tr check path/to/models --timeout 60 --jobs 4
```

校验正式 benchmark 案例契约：

```bash
sylph-tr benchmark validate benchmark/cases
```

运行参考模型自检，依次执行语法/良构、可执行性、安全性质和语义契约验证：

```bash
sylph-tr benchmark run benchmark/cases \
  --output-dir artifacts/benchmark-reference
```

评测模型生成的候选代码：

```bash
sylph-tr benchmark run benchmark/cases \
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

## 文档

- [Benchmark 总体设计](docs/benchmark-design.md)
- [模型卡模板](docs/model-card.md)
- [数据卡与防泄漏要求](docs/dataset-card.md)
- [Benchmark 案例契约](benchmark/cases/README.md)
- [Benchmark 切分规则](benchmark/splits/README.md)
- [验证与评测说明手册](docs/validation-manual.md)

## 近期工程里程碑

1. 固定基座模型、tokenizer 和训练框架；
2. 建立可追溯的数据转换流水线与首批完整案例；
3. 提供 LoRA/QLoRA 训练入口和可复现配置；
4. 提供自然语言协议到 `.spthy` 的推理入口；
5. 扩充真实协议案例，并持续扩展第四层语义约束类型；
6. 接入验证日志驱动的自动修复循环；
7. 发布模型卡、数据卡、adapter 和基准实验结果。

## 第三方材料

`third_party/` 和 `references/` 中的材料不自动视为 Sylph-TR 的训练集或 benchmark。使用前必须确认来源、许可、版本和数据切分归属，避免测试集泄漏。
