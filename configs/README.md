# 配置目录

该目录用于保存 Sylph-TR 可复现实验所需的配置，而不是保存模型权重。

当前配置分为：

```text
configs/
├── model/         基座模型、tokenizer 与 revision
└── generation/    temperature、top-p、最大长度与停止条件
```

正式配置必须满足：

- 使用不可变的模型 revision，而不只写模型别名；
- 记录数据集 manifest 和 split 版本；
- 记录随机种子、精度、硬件假设和输出目录；
- 不在配置中写入令牌、密码或其他秘密；
- 尚未被训练代码消费的示例配置必须明确标记为 `example`。

当前已提交以下冻结配置：

- `model/qwen2.5-coder-1.5b-instruct.json`：固定模型与 tokenizer revision；
- `generation/typed-dsl-eval.json`：Typed DSL 评测的采样参数与预算。

当前项目以在线语义约束生成与验证器引导搜索为主，不维护 LoRA/QLoRA
adapter 训练配置。未来若引入新的训练范式，必须单独记录固定 revision、数据
manifest、硬件、随机种子与产物哈希。
