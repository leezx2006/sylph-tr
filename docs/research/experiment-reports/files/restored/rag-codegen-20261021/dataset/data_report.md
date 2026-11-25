# 带 RAG 的 Tamarin 代码生成数据收集报告

本轮仅构建代码生成数据，没有训练模型或调用付费模型。

合格训练/验证/测试条数：{'train': 0, 'validation': 0, 'test': 0}。
候选与检查统计：{'candidate_messages': 293, 'condition:normal': 205, 'category:basic': 4, 'category:semantic_contrast': 239, 'lean_passed': 293, 'processed': 300, 'pending': 300, 'category:state_lifecycle': 37, 'condition:controlled_redundancy': 59, 'condition:controlled_empty': 29, 'category:composition': 13}。
共 300 个不同计划对，均属于 1 个公开 SignedChallenge 开发来源组；不是独立协议数量。
按去名称的操作、状态、消息和转录形状分为 78 个粗结构组，全部仍同分区。
当前没有可声明为未见家族的验证/测试组，因此对应文件保持空。

`candidates.jsonl` 是待验证消息，不能当作已合格 train.jsonl 使用。
每条请求、目标代码、检索记录、检查结果均在 cases/ 内。
Tamarin 就绪状态：{'ready': False, 'reason': 'proof.runtime_unsupported', 'diagnostic': 'unsupported memory enforcement: guest hard address-space limit was not demonstrated', 'proof_calls': 0}。
真实 Lean 尝试 293 次，通过 293 次；完整逐例记录见 label_checks.jsonl。
人工语义复核尚未完成，不能用自动检查替代或声称严格接受。

RAG 使用源绑定核验通过的公开快照，通过现有 bm25_rrf、适用性与来源隔离入口检索。
先固定来源分组与保守排除，再检索；查询只来自输入计划。论文扩展通道因家族隔离未建立而不启用。
70/20/10 是预先按序号分配的正常检索、受控冗余、受控空上下文。实际数量和预算后内容以记录为准。
受控冗余只重复已准入的完整参考，不改写原文或伪造自然命中。

实际 tokenizer 长度统计：
```json
{
  "input_tokens": {
    "min": 1471,
    "median": 10619,
    "p95": 12188,
    "max": 12288
  },
  "answer_tokens": {
    "min": 647,
    "median": 858,
    "p95": 1103,
    "max": 1164
  },
  "total_tokens": {
    "min": 2171,
    "median": 11518,
    "p95": 13065,
    "max": 13420
  },
  "rag_incremental_tokens": {
    "min": 0,
    "median": 8952,
    "p95": 10415,
    "max": 10774
  },
  "whole_reference_omissions": 174
}
```

4090 后续试训建议：采用当前 7B 基座、4-bit QLoRA、micro-batch 1、梯度检查点；
先用本报告最长样本实测显存。输入、参考和输出的总长度不截断，按 4K/8K/16K 长度分桶。
本轮没有测量 GPU 显存，也不保证 16K 训练可装入 24 GB。长度合同和监督起点见各条 tokenization。
具体建议见 training-suggestion.json；4-bit NF4 及量化准备方法依据 [PEFT 官方文档](https://huggingface.co/docs/peft/developer_guides/quantization)。

下一步：在通过有界运行预检的 Linux 主机重新执行工具验证；完成绑定原文/计划/目标的人工语义复核；
收集新来源家族再建立验证/测试集。现有候选应保持原字节，并在新目录保存新验证。
源码在运行期间保持一致：True。
目录包含源码快照、来源和 tokenizer 摘要及全部产物校验清单。
覆盖边界：双角色签名挑战响应；单个一致性目标；主动 Dolev–Yao 攻击者、无密钥泄漏假设。
多角色、多目标、其他密码机制及独立来源覆盖尚未完成，不能将这些变体当成 300 个独立协议。
代码来源候选清点：{'sources': 52, 'tamarin_files': 813, 'source_bytes_verified': 813}。这些代码没有因来源可读就晋升为训练标签。
