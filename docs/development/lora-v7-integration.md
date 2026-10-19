# V7 QLoRA 实验并入与候选接口

后续接线已加入 [本地 V7 候选工作流](local-lora-workflow.md)，包含显式 CPU 部署配置、
生产调度及前端适配。下文“并入阶段”和“环境配置阶段”的未运行状态保留为阶段记录，
不能用作当前运行结论；当前实际推理、回归及部署阻断见 `.local/lora-workflow-20261017-01`。

2026-10-17 将已有的 [V7 Release](https://github.com/leezx2006/sylph-tr/releases/tag/v7-qlora-experiment-20261012)
登记到当前源码、离线验证和 HTTP 接口。Release 发布于北京时间 2026-10-15 21:44:57，
附件名中的 20261012 是实验备份日期。标签指向 `311a60c`，新增内容在 Release 附件，
不能根据标签源码判断附件是否存在，也不能假定包内未提交源码等于标签提交。

本轮取得并验证了整个 635,718,804 字节压缩包的 SHA256：
`71987c31ff83038453102c99b6e189cdc552b9fa29e532ea0c4dfde37a210d1d`。
全部 1,585 个归档成员与原始 `backup_manifest.json` 核对，导入其中 1,038 个实验与基座
元数据文件。旧 `repository/` 源码快照和 `tools/` Tamarin 可执行文件保持在原归档，
不覆盖当前源码，也不自动执行。

## 模块位置与实际能力

```mermaid
flowchart LR
    A[已检查的需求与动作计划] --> B[现有确定性编译主链]
    A --> C[V7 本地候选 CLI]
    C --> D[生成或修复 Adapter]
    D --> E[实际候选 spthy]
    E --> F[独立源与目标检查及可选真实 Lean]
    F --> G[当前候选的证明 保真审核和用户确认]
    B --> G
```

V7 接收 `requirement_semantic_plan` 和 `semantic_action_plan`，输出完整 Tamarin 代码。
生成与修复使用不同 Adapter；修复还接收 `erroneous_model` 和 `diagnostic`。此接口不负责
自然语言需求提取或 RAG 检索，也不能直接替代当前动作计划 JSON 提供方。

新增入口默认仅进行本地元数据检查或候选准备。HTTP 工作流已提供可选 `v7_lora` 候选来源，
接线、资源配置和真实生成成功是三个不同条件。CPU 与 CUDA 配置及既有超时记录见
[本地工作流说明](local-lora-workflow.md)。本机两次 CPU 尝试尚未取得完整候选；不能从导入
工件或接口替身测试推导出推理成功。所有准备、导入和检查报告均保持 `accepted=false`。

## 文件组织

| 内容 | 位置 |
| --- | --- |
| 固定 Release、4 份 Adapter 文件身份及实际配置 | `configs/training/v7-release.json` |
| 原始来源和逐文件哈希 | `benchmarks/lora-v7/PROVENANCE.json` |
| 原字节训练日志、运行配置、检查摘要和回退决策 | `benchmarks/lora-v7/evidence/` |
| 导入、校验、结果汇总、准备和候选检查 | `tools/training/manage_v7_release.py` |
| 可选环境检查、基座绑定和单次本地推理 | `tools/training/run_v7_adapter.py` |
| 本机原数据、原脚本、原输出与权重 | `.local/lora/v7/experiment/` |
| 基座原元数据和 LICENSE | `.local/lora/v7/base_model_metadata/` |

权重和原始数据不复制进 Git，不加入公开 RAG 索引。已经公开并被检查的六例属于开发证据，
后续调试不能再把它们当成新的独立隐藏测试。原始训练、验证、测试和输出仍按原目录分离；
候选提示只包含调用者提供且经当前支持检查的计划，永不读取这些参考答案。

## 已发布实验的结果与边界

实际训练使用 Qwen2.5-Coder-7B-Instruct、4-bit NF4 QLoRA，rank 16、alpha 32、dropout 0.05，
学习率 0.0001、seed 42、3 轮；生成 352 次更新、修复 114 次更新。这与原来
`sylph-tr-qlora.json` 中的 1.5B/rank 32 规划不是同一次实验，两者分别保存。

| 方案 | 六例解析通过 | 严格检查通过 | 归因 |
| --- | --- | --- | --- |
| Base | 0/6 | 0/6 | 已发布基座输出 |
| V7 原始生成 | 3/6 | 1/6 | 模型原始候选 |
| V7 学习式修复 | 3/6 | 1/6 | 未增加通过数 |
| 编译器回退 | 6/6 | 6/6 | 六例均由编译器接管，共 31 项性质 verified |

原始 1/6 案例的可执行性公式遗漏最后步骤；后续补全后 7 项性质通过是单独的开发探针，
不能改写原始生成成功率。合成数据为 222 个完整模型变体、37 个辅助规则、14 个生成验证
样本、75 个修复训练样本、30 个修复验证样本和 6 个相关家族测试样本；不能称为 222 个
独立真实协议。本轮只重新核对工件与汇总，没有重新训练、调用模型或运行真实 Tamarin。

原训练配置和 Adapter 的基座 revision 为缺失/null。文件哈希可以复核已发布 Adapter，
不能恢复未记录的基座权重身份，也不能保证逐位重现原实验。新运行要求显式本地基座快照
和 revision 声明，记录每个实际加载文件的哈希；该声明不冒充历史训练版本的证明。

## 获取与离线验证

私有仓库需要已有 GitHub 登录权限。可从 Release 页面下载压缩包和校验文件，或使用已
登录的 GitHub CLI；普通 `git clone` 和 `git lfs pull` 不会下载 Release 附件。

```sh
gh release download v7-qlora-experiment-20261012 --repo leezx2006/sylph-tr --pattern 'V7._20261012_201456.tar.gz*' --dir .local/lora-download
python tools/training/manage_v7_release.py import --archive .local/lora-download/V7._20261012_201456.tar.gz --output .local/lora/v7
python tools/training/manage_v7_release.py verify --root .local/lora/v7
python tools/training/manage_v7_release.py results
python tools/training/run_v7_adapter.py environment
```

导入拒绝错误哈希、成员哈希与清单不符、重复/越界路径、链接和已有输出目录。它只读取原始
脚本，不执行脚本。校验重新计算真实字节，伪造 `import-receipt.json` 不能绕过校验。
每个 Adapter 同时检查 safetensors 数据范围、张量类型、成对 A/B 矩阵和 rank，不使用 pickle。

## 当前链路的候选准备与检查

请求文件只包含 `source_text`、`requirement_semantic_plan`、`semantic_action_plan`，可选
`task=generation|repair`；修复模式必须提供错误模型与诊断。当前需求展开、编译和独立
支持检查在模型调用之前执行，超范围输入直接阻断，不能自动删字段或弱化威胁。

当前入口要求 v2 计划中的明确共享密钥、独立目标主体、会话和行为约束，并调用生产的
`validate_canonical_requirement_environment`。历史 v1 输入必须重新审核，不自动升级。
`examples/lora-v7/request.json` 是依据原公开文字新写的 v2 开发草案，不改动原冻结用例。
V7 历史训练使用旧 schema，当前新字段对模型的实际影响还需新的真实评估。

```sh
python tools/training/manage_v7_release.py prepare --request examples/lora-v7/request.json --output .local/v7/prepare-01
python tools/training/manage_v7_release.py audit --request examples/lora-v7/request.json --candidate candidate.spthy --lean --output .local/v7/audit-01
```

准备输出的 `messages` 沿用原实验提示和紧凑 JSON 序列化，只发送两份计划（修复时加错误
模型和诊断）。不向模型发送编译器参考代码、历史测试答案或保真证书。输入、当前 Python
实现、形式内核检查器、Release 和实际候选分别绑定身份；实现变化后应重新准备与检查。

`audit` 将真实候选代码送入当前独立源/目标义务检查，可再执行现有真实 Lean 内核。
不会用编译器代码替换错误候选。它只支持当前 canonical 已明确支持的片段；旧 V7 中的
MAC 等输入不因此获得新的 refinement 保证。通过仍需当前 Tamarin 验证、独立保真审核和
用户确认，当前剩余 refinement 义务照常阻断。可将候选交给现有 `/api/checks` 做工具层
分析；该通用检查也不签发严格验收或替代需求绑定。

HTTP 查询和准备接口共用当前鉴权、来源检查、限流和请求大小控制：

- `GET /api/lora/v7`：历史结果与资源边界，存在导入回执不等于权重已加载。
- `POST /api/lora/v7/prepare`：与 CLI 相同的离线准备，最多 256,000 字节；无模型调用。

## 可选本地推理与剩余资源

原训练环境为 Python 3.10.12，torch 2.9.1+cu126、transformers 4.57.6、peft 0.18.1、
accelerate 1.15.0、bitsandbytes 0.49.2。直接版本记录见 `constraints/lora-v7.txt`；完整历史
依赖见原 `backup_manifest.json`。这不是跨操作系统通用锁文件，也没有自动安装进核心环境。
推理实现要求受验证的 CUDA/BF16 环境、足够显存和完整的本地 7B safetensors 基座。

```sh
python tools/training/run_v7_adapter.py bind-base --base-model LOCAL_BASE_DIRECTORY --revision IMMUTABLE_40_HEX_REVISION --output .local/v7/base-identity.json
python tools/training/run_v7_adapter.py generate --request examples/lora-v7/request.json --base-model LOCAL_BASE_DIRECTORY --base-manifest .local/v7/base-identity.json --artifacts .local/lora/v7 --max-new-tokens 8192 --timeout 300 --lean --output .local/v7/inference-01
```

显式 `generate` 才启动推理，始终 `local_files_only=true`、禁用远程代码和联网下载，要求
safetensors。父进程使用现有拥有进程树的取消/超时控制。输入加输出超过 16,384 token
时拒绝，不截断需求；达到输出预算、取消、超时、工具失败和未知响应均不能记为成功。
产出候选后继续检查实际候选；不进行自动编译器回退或自动确认。

并入阶段已验证下载、工件、四个权重头部、离线候选和 HTTP 接口。该阶段没有执行真实
Adapter 推理、重新训练、真实 Tamarin 实验或生产工作流切换。本机环境配置的新增记录如下。

## 在现有 Windows 虚拟环境中配置 CPU 工具链

本机为 Windows x86-64、Python 3.12、约 32 GiB 内存，显卡为 AMD RX 5700 XT。
历史 CUDA/BF16 执行配置不能据此宣称可用。[bitsandbytes 0.49.2 安装说明](https://huggingface.co/docs/bitsandbytes/v0.49.2/en/installation)
列出 Windows CPU 支持，且明确其 ROCm 后端不支持 Windows。CPU 包导入或小矩阵计算
不等于通过 V7 7B 完整推理验证，也不恢复原实验未记录的基座身份。

使用已有核心环境 `.venv`，不新建虚拟环境；保留 `.venv-vector` 的 RAG 锁定依赖。
V7 的 Transformers 4.57.6 要求 `huggingface-hub<1.0`、`tokenizers<=0.23.0`，
与当前 `constraints/vector.txt` 的 1.27.0 / 0.23.1 不同，不能混装两份锁定配置。
本机控制台仍按既有 `auto` 逻辑选择向量环境；执行以下命令时显式选择核心环境。

```powershell
Set-Location D:\sylph-tr
.\.venv\Scripts\python.exe -m pip install --only-binary=:all: --index-url https://pypi.org/simple -c constraints/core.txt -r constraints/lora-v7-cpu-windows.txt
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -c "import torch, transformers, peft, accelerate, bitsandbytes; print(torch.__version__); print('CUDA available:', torch.cuda.is_available()); print(torch.ones(2,2) @ torch.eye(2))"
.\.venv\Scripts\python.exe tools/training/run_v7_adapter.py environment
.\.venv\Scripts\python.exe tools/training/manage_v7_release.py verify --root .local/lora/v7
```

CPU 配置文件固定官方 PyTorch CPU wheel 的 URL/SHA256、历史模型库版本和 CPU 所需的
新增依赖。它仅适用于 Windows x86-64 / Python 3.12，不是训练环境的替代锁文件；核心
依赖仍由 `constraints/core.txt` 约束。不要用 CPU wheel 替换历史实验的 CUDA 身份。
`environment` 仍会正确报告 torch 与历史 CUDA 版本不匹配；不得通过改验收条件将其变绿。

部署记录存放在 Git 忽略的 `.local/lora-environment-20261017-01/`，包括安装前依赖、
pip 安装计划和回执、离线 CPU 检查脚本、检查结果与回归输出。小型随机 Qwen2/LoRA
前向计算只验证库兼容性；真实 Adapter 的 CPU 张量读取只验证权重可读取，二者均不能
记为将 V7 Adapter 接入 7B 基座后的模型推理。历史候选 worker 保留 CUDA/BF16 门槛。

完整基座权重、不可变版本绑定和符合该门槛的 GPU 执行环境仍需单独准备。Release 中
只有基座元数据，不能把它当作完整 7B 基座。此安装不下载基座、不重新训练、不调用
外部模型、不运行真实 Tamarin，也不启用生产提供方或自动确认需求。
