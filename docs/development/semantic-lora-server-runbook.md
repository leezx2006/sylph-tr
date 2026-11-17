# 顶会论文来源的语义计划 QLoRA：本地闭环与服务器运行

2026-10-04 数据整合更新：论文清单准入增加规范名称 `IEEE CSF`，来源清单中的 `CSF` 在转换时规范化。该更新只修复会议名称兼容性，不授予样本独立审核、许可、分区或训练资格。研究概念动作和原始 Tamarin 补丁仍不能只改名为当前三类任务；必须转换并通过实际运行时合同。

## 当前边界

本入口训练 `SemanticPlanGenerate`、`SemanticPlanRepair`、`SemanticPlanClarify` 三类第二层结构化任务。模型只学习提出候选计划、局部补丁或澄清请求；合同检查、增量语义约束、Tamarin 证明和独立来源忠实度判定由宿主执行，不能由 adapter 的训练损失或自评代替。

2026-09-29 的本地闭环使用**随机初始化的小模型和三条合成接口样本**，不是顶会论文训练，也不是 QLoRA 效果实验。它验证了真实 PEFT 优化、adapter 保存、重新加载和生成入口。正式 QLoRA 的 GPU、4-bit 算子、真实论文数据和效果尚未实测。输出在 `../output/semantic-lora-smoke-20260929-v4/`；该路径相对本仓库位于工作区 `output` 目录。

## 正式数据如何从顶会论文进入训练

论文 PDF 是**来源材料**，不是现成的监督标签。纳入范围可以覆盖 CRYPTO、EUROCRYPT、ASIACRYPT、IEEE S&P、USENIX Security、ACM CCS 和 NDSS 等会议；不能因为会议等级高就把所有论文混入训练。只收能够定位协议语义、威胁模型及安全目标的案例：优先使用公开的 Tamarin 工件；没有工件时，由领域标注者构建模型，再让独立审阅者逐项检查原文到六模块需求、语义动作和模型的映射。

每个案例需要两份配套文件：

1. 原始 JSONL 样本，使用现有三类 [训练合同](../contracts/semantic-lora-preflight-1.0.md)。`input` 是完整运行时 packet，`output` 是符合 `operation_contract` 的结构化 JSON，`audit`、来源和谱系只在宿主元数据中。正式训练只接受 `reviewed_correct`，合成样本必须显式开启烟测标志。
2. 论文来源 JSON 对象，以样本 `id` 为键；每项记录 `venue`、`year`、`title`、`publication_url`、`pdf_sha256`、`label_basis`，以及至少一条带页码和引文的 `evidence`。当前准入会议为上列七个名称及 `IEEE CSF`。`label_basis` 为 `published_tamarin_artifact` 或 `independently_reviewed_annotation`；前者另需 `artifact_url`。这只是可追溯性门槛，**不自动证明引文解释正确**。

论文来源记录的形状如下；占位文本和哈希必须替换为真实、核查过的值：

```json
{
  "paper-case-001": {
    "venue": "IEEE S&P",
    "year": 2025,
    "title": "<official title>",
    "publication_url": "https://<official publication page>",
    "pdf_sha256": "<64 lowercase hex characters>",
    "label_basis": "independently_reviewed_annotation",
    "evidence": [{"page": 4, "quote": "<exact source passage>"}]
  }
}
```

先按论文、协议族、原始来源、结构同源和派生关系切分 train/dev/test/OOD，**再**生成局部修复及负例。参考模型、同源变体、攻击轨迹和私有审核结果不得进入训练 prompt 或 RAG 索引。记录论文及工件的许可和获取条件，不以来源 URL 代替许可判断。当前 `D:/论文/` 的三大密码会议本地筛选并未发现以 Tamarin 为主要建模工具的已存论文，因此不能把现有 PDF 数量当成可训练配对样本数。

## 算法和产物

1. `validate_dataset` 检查三类输出、来源和跨分区泄漏；论文清单门槛检查正式样本的公开出处与页码。固定 tokenizer 与聊天模板检查所有样本的完整长度和助理 token mask；超限直接拒绝，禁止静默截断。
2. 冻结固定 revision 的 Qwen2.5-Coder-1.5B-Instruct；服务器以 4-bit NF4、双重量化加载底座，训练 LoRA 投影。目标是只在助理答案 token 上最小化交叉熵。加载后逐项检查目标层确实存在且有可训练参数。
3. 保存 adapter、tokenizer、训练配置、数据 manifest、训练分区锁、预检回执和运行报告；卸载后重新加载 adapter，并做一次推理探针。
4. 独立评测脚本只接收 dev/test/OOD，拒绝与训练集共享协议族、来源哈希或派生组。它输出 JSON、动作合同与宿主机械检查结果。**该脚本是无增量约束基线**；`strict_success_count` 保持 0，因为它没有独立忠实度证据或 Tamarin 证明。
5. 论文主实验还需将训练出的 adapter 接入现有增量动作约束器：同一模型、同一测试集和预算，比较无约束、批量校验及在线约束；逐步记录允许动作、错误剪枝、生成 token、修复轮数、Tamarin 调用和耗时。最终候选由独立来源审阅器对照原文并绑定候选哈希，另由 Tamarin 检查可执行性与性质。现有 adapter 入口尚未实现在线动作级解码或独立忠实度审阅器，不能把本次本地闭环报告成论文完整实验。

## 本机复现

在仓库根目录安装 PyTorch、Transformers、PEFT 和 Accelerate 后运行：

```powershell
python tools/training/run_semantic_lora_smoke.py --output-dir ../output/semantic-lora-smoke-new
python tools/training/evaluate_semantic_qlora.py --dataset ../output/semantic-lora-smoke-new/assets/smoke-dataset.jsonl --run-dir ../output/semantic-lora-smoke-new/run --output ../output/semantic-lora-smoke-new/evaluation.json --max-new-tokens 16 --allow-train-smoke
```

烟测使用随机小模型和 `lora` 模式，绝不能报告为 QLoRA 的任务效果。已有三条合成样本用固定 Qwen tokenizer 与 [助理掩码模板](../../configs/training/qwen25-assistant-mask.jinja)另做过预检：完整长度分别为 13,943、12,671、13,054 token，助理目标（包含结束标记）分别为 268、114、43 token；与原生 Qwen 聊天模板生成的 token ID 一致。正式论文样本变更后必须重新预检。

## 租服务器后的命令

建议从 Linux、NVIDIA GPU 和足够容纳 16k 上下文的显存开始；显存需求须用首批真实样本实测，不能仅由 1.5B 参数量推算。先按服务器 CUDA 版本安装兼容的 PyTorch，再执行：

```bash
python -m pip install -e .
python -m pip install -r configs/training/requirements-semantic-qlora.txt
python tools/training/preflight_semantic_qlora.py \
  --dataset /data/reviewed/train.jsonl \
  --paper-manifest /data/reviewed/papers.json \
  --config configs/training/semantic-plan-qlora.json \
  --chat-template configs/training/qwen25-assistant-mask.jinja \
  --output /runs/semantic-plan-preflight.json --allow-download
python tools/training/train_semantic_qlora.py \
  --dataset /data/reviewed/train.jsonl \
  --paper-manifest /data/reviewed/papers.json \
  --config configs/training/semantic-plan-qlora.json \
  --chat-template configs/training/qwen25-assistant-mask.jinja \
  --output-dir /runs/semantic-plan-qlora-001 \
  --mode qlora --allow-download
python tools/training/evaluate_semantic_qlora.py \
  --dataset /data/reviewed/ood.jsonl \
  --run-dir /runs/semantic-plan-qlora-001 \
  --output /runs/semantic-plan-qlora-001/ood-evaluation.json \
  --max-new-tokens 1024 --allow-download
```

当前固定参数 `r=32`、`alpha=64`、dropout 0.05、学习率 `2e-4`、3 epochs 是起始实验设置。真实训练应以独立 dev 集选 checkpoint 与超参数；正式 test/OOD 只做冻结评测。论文结论要把微调收益和增量约束收益分开做 2×2 消融，并单独报告独立忠实度通过率。
