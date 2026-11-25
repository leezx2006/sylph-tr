# AutoSM-18 实验环境与分段交付

2026-11-23，本机核对，配合本目录的实验设计与运行清单使用。

## 一、按算力安排实验

| 阶段 | 在哪里做 | 输入 → 输出 | 进入下一阶段的条件 |
|---|---|---|---|
| 1. SylphTR 解译 | 现在的电脑 + GPT-5.6 Sol 服务 | 18 份英文原文 → 每次运行的结构化需求计划、动作计划、诊断和来源位置 | 能按协议及重复编号独立读取两份计划，原文和计划均有哈希，澄清未完成的案例保留原状态 |
| 2. 检索与打包 | 现在的电脑 | 已冻结的计划、原文、RAG 发布版本 → 检索结果、代码生成请求、离线输入包 | 核实实际传给生成器的完整字段；消融分支分别保留无参考、无计划等输入 |
| 3. 模型生成 | 租用 Linux NVIDIA GPU 时执行 | 离线输入包、Qwen 底座、V8 适配器 → 首稿、生成回执；修复启用时再产生修订稿 | 回执能区分加载 V8 与裸底座，返回每个版本的实际代码和哈希 |
| 4. 检查与评分 | 现在的电脑 + WSL | 返回代码 → 源码诊断、真实 Tamarin 查询结果、独立原文审核与分数 | 能从结果定位到相同版本的候选、查询、参考判定和原文 |

第 3、4 阶段在 full 条件下会往返。可以在 GPU 租用期间让本机接收首稿、检查并发回限定修复请求，或将相同版本的检查代码和资源随生成器部署。每次修复引用原计划、诊断和前一版代码的哈希。若先退租，只能把已经完成的首稿计入首稿结果，后续生成仍需相同推理配置。GPU 只承担实际使用本地代码模型的调用。初始解译、AutoSM 的通用模型调用、直接生成基线均可在本机经 API 完成。

## 二、第一阶段今天需要什么

- **协议输入。** 项目根目录为 `D:/sylph-tr`，原文位于 `artifacts/autosm18-20261018-inputs/benchmark/`。本次按实验清单重算，18/18 份 SHA-256 与记录一致。记录当前 Git 提交 `311a60cabcee`，正式实验还需归档实际用到的未提交修改、提示、Schema、配置及运行脚本。
- **运行环境。** 使用项目的 `D:/sylph-tr/.venv/Scripts/python.exe`。实测 Python 3.12.14，sylph-tr 0.3.0.dev0，现有环境通过 `pip check`。核心依赖在 `pyproject.toml` 和 `constraints/core.txt`。现有环境可用于调度、解析 JSON、记录哈希和本地检查。
- **通用模型服务。** 使用 ChatGPT 登录的 Codex CLI；同一型号的配对条件显式指定相同型号与 ultra 推理强度。保存提交参数、真实响应及用量，禁用生成工具和参考答案访问。首批为两款模型各 18 次解译尝试。
- **小规模验收。** 先用测试集外的一份短协议验证真实模型回执、中文或英文提示版本、完整 JSON 与计划重载。再按清单处理 18 份原文。每份一遍可形成首批 18 条解译尝试；主实验预设每份独立运行 3 次，共 54 条尝试。第一次配置已冻结且记录完整时，可直接作为第一次重复。一次尝试可能包含多个模型请求。失败、超时或需要澄清也要归档。
- **分段边界。** 先保存首次完整解译，再保存进入生成器前的计划。若动作计划由另一步程序或模型产生，另记其版本和调用，不要把它标成首次解译结果。这里产出的计划可用于 full 及明确要求共享计划的消融。AutoSM 独立读取相同原文产出自身的 λ-DSL；direct 独立读取原文；raw-query 按实验设计从原文检索。

## 三、从本机带到租用服务器的文件

每份材料以“协议标识 / 通用模型 / 重复编号 / 条件”定位。下列是约定的离线目录格式；实施时需验证导出与导入。

```text
bundle/
  manifest.json                       # 代码版本、模型配置、文件 SHA-256
  prompts/                            # 实际使用的提示、Schema、模板及版本
  runs/<protocol>/<repeat>/
    source.txt                        # 与注册清单同字节的原文
    requirement_semantic_plan.json
    semantic_action_plan.json
    interpretation.json               # 首次与最终版本指针、诊断、澄清或失败状态
    rag_context.json                  # 卡片、片段、顺序、来源及索引版本
    requests/<condition>.json         # 实际生成输入；不同消融使用不同请求
    metadata.json                     # 各阶段实际模型、请求 ID、预算、耗时
```

将代码模型、分词器和适配器作为公共资源上传一次，不随每条协议重复复制。目标代码、参考模型、人工答案和预期性质判定单独存放于本机评分目录。生成器只读输入包及指定资源。返回包带首稿、修订稿、适配器加载回执、请求哈希、设备信息、实际 token 和运行日志。用一条开发协议走通“本机导出 → 独立进程读包 → 返回候选 → 本机核验”，再批处理。

**RAG。** 本机已有 `knowledge_base/active/`，包括模型目录、SQLite 索引和文本片段；项目环境引用的 `.local/rag-remediation-20261017/release-C-compatible-20261022.json` 已找到。正式运行记录实际加载的发布清单、索引和检索器哈希，冻结排除测试答案后的检索库。若在本机预先产出各条件的检索结果，可只上传这些结果；若修复流程会再次检索，则为该步骤提供同一快照或本机检索接口。

## 四、租卡时需要的配置

| 资源 | 本实验的配置依据 |
|---|---|
| GPU | 一张支持 CUDA、FP16 与所选 bitsandbytes NF4 算子的 NVIDIA GPU。需要可复用的镜像和持久盘。项目归档在 Tesla V100S 32 GB 上训练过；租卡可优先按单卡 32 GB 规划。正式显存需求以最长生成输入、预留输出长度、batch=1 的推理实测为准 |
| 系统与依赖 | 建议按 V8 归档复建 Linux x86_64、Python 3.10.12、PyTorch 2.8.0+cu126、Transformers 4.57.6、PEFT 0.18.1、Accelerate 1.15.0、bitsandbytes 0.49.2、safetensors 0.8.0、NumPy 2.2.6。驱动须支持该 PyTorch CUDA 构建。完整版本见下方环境归档 |
| 底座 | 本机 `.local/lora/base/Qwen2.5-Coder-7B-Instruct-c03e6d3/` 已找到四片权重，合计约 15.23 GB，连同配置、权重索引、tokenizer 和聊天模板一起部署。传输后核验所有分片 |
| V8 LoRA | 本机 `artifacts/training-resume-deployment-20261022/new-gpu-backup/step-00450.zip` 中的 `checkpoints/step-00450/`。已从 ZIP 内读取权重和配置并核对回执。适配器文件 161,533,192 字节，SHA-256 为 `4170290029551915bc5e6b3a35b5bc4e7655de8d70ea9107dd2e81d2ac616b18` |
| 推理 | 加载相同 NF4 双重量化底座，FP16 计算。V8 秩 16、alpha 32。full 开启适配器，no-lora 在相同硬件、量化、解码和上下文下关闭。保存加载的适配器名及哈希、实际生效模板与上下文长度；开发样本验证开关与重载 |
| 容量 | 规划值为持久存储 60 GB 起，容纳权重、环境和每条候选及日志；是否需要更多空间取决于镜像和缓存是否重复落盘。首轮单任务运行测峰值显存、磁盘及吞吐量，再确定并发和租期 |

**现有入口差异。** 本机 `.local/lora/runtime.json` 指向 `.local/lora/v7`，执行配置为 `cpu_nf4`；项目本地 provider 还调用 V7 工件校验逻辑。需要接好独立的 V8 推理入口或适配该 provider，并验证一条真实生成。仅修改目录名无法确认权重正确加载。本轮只需使用已保存的 V8 做推理。

## 五、AutoSM 和独立评分环境

| 部分 | 配置与现状 |
|---|---|
| AutoSM | 本地作者工件位于 `artifacts/autosm-ir-audit-20261108/upstream/AutoSM-c0fd24320cbadea32e97012436395921a67f0516/`。作者采用 Python 3.10；单独创建环境，按该目录 requirements 安装，包括 Flask 2.2.4、openai 0.27.4、transformers 4.28.1、tiktoken、dirtyjson 和 lark。保留提示、切段、修正和重写实现。旧客户端传入传统采样参数，需用兼容的调用层实测 GPT-5.6 Sol 的参数、流式返回及 token 计数。SylphTR、AutoSM、direct 的通用模型使用同一实际部署 |
| Tamarin | 选定 WSL 发行版 `Sylph-TR`，实测 `/usr/local/bin/tamarin-prover` 1.12.0、Maude 3.2.1、Graphviz 2.43.0、Python 3.12.3。最小 SAPIC+ 进程产生事件后，存在性引理返回 verified（3 steps）。原 AutoSM 的 1.8.0 与本次共同验证器分开记录。固定当前二进制 SHA-256 为 `9d3fcbaa65aeea244cff5b8074338d129427161cc8b02e5aee72d30ee072acc9` |
| CrypFormBench | 本机 `D:/CrypFormBench` 快照对应运行清单中的 b554065。复用 Generation 评分方法及 `tools/crypformbench/` 的真实工具回放、聚合逻辑。外部核验读取候选的真实逐性质结果，另外进行独立原文要求审核 |
| 任务调度 | 每项预登记性质从同一候选分别调用真实 Tamarin，统一超时，建议 600 秒/性质；按可用 CPU 和内存确定固定并发。现有回放脚本的 timeout 作用于一整个文件，且默认验证全部引理；正式逐性质评测应按指定引理单独调度并保留调用日志 |
| 独立参照 | 准备各协议的参考工件、关键要求清单、可达性和性质查询、预期判定、事件命名对照及盲审表。提前固定，终评分之前可与 GPU 生成准备并行。GPT-6 Astra 配对组另需核实可用额度，可独立排期 |

## 六、当前机器及开始顺序

Windows 11 Pro、i7-14700K（20 核 / 28 线程）、约 32 GB 内存；WSL 可见约 15 GiB。检测到 RX 5700 XT 和 Intel UHD 770，Windows 项目虚拟环境为 `torch 2.9.1+cpu`。本机适合解译调度、RAG、检查与评分。核查时 C 盘约余 18 GiB、D 盘约余 11 GiB；打包优先复用已有文件，传输底座时避免在 D 盘再复制一整套分片。

1. 先确认 GPT-5.6 Sol 候选路由、凭据与可用配额，在测试集外走通一次原文到计划的导出。同时为全部批次固定总 token、调用次数与费用上限。
2. 运行首批 18 份原文，按计划补足重复，冻结各版本和检索结果；失败位置原样登记。
3. 核实 V8 离线推理入口能读取输入包，再租卡做开发样本试跑；根据实测每次耗时安排批次。租期结束前同步候选、全部修复记录和回执。
4. 用真实验证器和冻结的人工参照评分。主组最终 432 个评分位置，GPT-6 Astra 组另有 162 个；其中部分复用首稿，评分位置不能直接用来估算 API 调用数或 GPU 小时。

### 项目依据

- [实验设计](autosm18-crypformbench-design-zh.md) · [18 份原文及配置清单](autosm18-crypformbench-manifest.json)
- [V8 环境原始记录](../../artifacts/training-resume-deployment-20261022/new-gpu-backup/step-00450/telemetry/environment.json) · [第 450 步保存回执](../../artifacts/training-resume-deployment-20261022/new-gpu-backup/step-00450/checkpoints/step-00450/receipt.json)
- [当前 LoRA provider](../../src/sylph_tr/runtime/providers/local_lora_provider.py) · [真实 Tamarin 回放](../../tools/crypformbench/run_tamarin_replay.py)
