# 三类语义动作样本的 LoRA 训练预检 1.0

`tools/training/preflight_semantic_lora.py` 读取原始 JSONL 样本、宿主配置和固定版本的 tokenizer，导出一份不含原文或目标答案的预检回执。它只检查进入训练前的数据和 token 边界，**不执行 LoRA 训练**，也不验证审阅者现实身份、模型权重、目标层是否存在或语义保真。

配置版本为 `sylph-tr.semantic-lora-config/1.0`，顶层字段恰为 `schema_version`、`base_model`、`tokenizer`、`max_length`、`assistant_only_loss`、`packing`、`lora`、`training`。模型和 tokenizer 各需 `id` 与 40 位十六进制提交 revision；拒绝 `main` 等可移动引用。`assistant_only_loss` 必须为 `true`，`packing` 必须为 `false`。LoRA 参数为正整数 `r`、`alpha`、区间 `[0,1)` 的 `dropout` 和非空去重的 `target_modules`。训练参数为正整数 `epochs`、`batch_size`、`gradient_accumulation`，正的有限 `learning_rate` 和非负整数 `seed`。`max_length` 是正整数 token 上限。

预检先调用现有 `validate_dataset` 和 `export_sft_rows`，因此三类计划生成、局部修复、澄清样本继续执行六模块、审核、来源、补丁和分组隔离检查。默认只允许 `reviewed_correct` 的训练样本；`--allow-synthetic-smoke` 才允许全合成样本，回执固定标记 `synthetic_smoke_only=true`。混合样本和待审核的实际提取输出不得通过该训练门槛。

tokenizer 必须有助理生成标记，并在不截断的情况下返回等长的 token ID 与 assistant mask。每条样本须有至少一个助理目标 token，且系统/用户 token 不得进入助理 loss；完整长度超过 `max_length` 立即拒绝。回执记录自身、配置、导出消息和模板哈希，以及逐样本总 token 和助理 token 数。[TRL 的 SFT 文档](https://huggingface.co/docs/trl/sft_trainer)要求助理专属 loss 使用支持生成区间的聊天模板；[Transformers tokenizer 文档](https://huggingface.co/docs/transformers/main_classes/tokenizer)说明 `return_assistant_tokens_mask` 的用途；TRL 的 `max_length` 超限行为会截断，因此本预检在训练前对完整序列单独拒绝。

命令示例：

```powershell
python tools/training/preflight_semantic_lora.py --dataset <reviewed-rows.jsonl> --config <pinned-config.json> --output <new-preflight.json>
```

默认只读取本地已缓存 tokenizer。若宿主明确允许下载，可加 `--allow-download`，但仍使用固定提交 revision 且禁用远程自定义代码。`--allow-synthetic-smoke` 只用于合成数据链路检查。当前环境未安装 Transformers、PyTorch、TRL、PEFT，也未固定真实底座模型；因此没有实际 tokenizer 预检回执或 adapter 权重。正式训练前还须在加载真实模型后核对 `target_modules`、实际可训练参数、上下文窗口和有效助理 mask，并确保训练器使用**同一**模板与不截断策略。[PEFT 排错文档](https://huggingface.co/docs/peft/developer_guides/troubleshooting)明确指出目标层部分不匹配可能被跳过，不能仅凭配置名称认定已训练到预期层。
