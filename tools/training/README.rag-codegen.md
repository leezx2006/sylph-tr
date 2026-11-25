# 带 RAG 的 Tamarin 代码生成数据集

本工具仅准备代码生成位置的 SFT 数据。与宿主本地 LoRA 首次生成入口共用 `code_prompt.py`，不训练需求解译、动作规划、修复或检索模型。历史 V7 独立命令保持历史提示词；新的宿主首次生成会构造受来源规则约束的 `HostCodeContext`。本轮未运行 7B 模型生成或训练，接线由回归测试验证。

## 构建和核对

从仓库根目录运行。每次输出必须是新目录；不覆盖历史数据。当前生成器只覆盖一个公开 SignedChallenge 来源家族，最多 300 个开发变体，不能靠修改 `--count` 得到独立的 1,250 条数据。

```powershell
.\.venv\Scripts\python.exe -X utf8 tools/training/build_rag_codegen_dataset.py build --output artifacts/NEW-COHORT/dataset --count 300 --lean-limit 300 --check-workers 4 --tamarin D:\sylph-tr\tools\environment\tamarin-wsl.cmd --wall-seconds 7200
.\.venv\Scripts\python.exe -X utf8 tools/training/build_rag_codegen_dataset.py verify --dataset artifacts/NEW-COHORT/dataset
```

默认 tokenizer 是 `.local/lora/base/Qwen2.5-Coder-7B-Instruct-c03e6d3`；默认公开语料是 `.local/rag-remediation-20261017/public-snapshot-v9`。可通过 `--tokenizer`、`--snapshot` 指定本地路径。离线运行需要仓库 Python 环境、公开快照对应的原始来源、Lean 工具链及编译好的 formal 工程。迁移到 Linux 时指定真正的 `tamarin-prover` 路径，并先完成原有运行环境预检；不绕过资源限制。

`--wall-seconds` 限制继续收集新样本；已启动的检查按仓库自身超时结束，整体运行时间可以多出最后一个检查批次。`--lean-limit` 是显式资源上限，未执行项不会算作通过。最多 4 个检查线程，不并发修改同一案例。

## 文件与准入

| 文件 | 用途 |
| --- | --- |
| train.jsonl / validation.jsonl / test.jsonl | 仅收录通过准入的三轮 messages；空文件表示没有合格数据 |
| candidates.jsonl | 带审计 id 的待核验消息，不可冒充合格训练集 |
| source_manifest.jsonl / candidate-source-inventory.json | 项目种子、历史候选与论文来源、许可限制及实际字节检查 |
| split_manifest.json / structure_manifest.json / deduplication.json | 来源祖先分组、粗结构近重复分组、精确计划对去重及排除依据 |
| retrieval-config.json / rag-snapshot/ | 冻结检索配置、公开语料、宿主来源策略和验证结果 |
| retrieval_traces.jsonl / cases/*/retrieval.json | 计划查询、候选排名、过滤、原始检索包、实际送入模型的完整上下文 |
| label_checks.jsonl / cases/*/lean.json | 独立源/目标检查、实际 Lean 执行、Tamarin 及逐性质记录 |
| pending_samples.jsonl | 未准入样本和候选来源的具体阻断；来源行不计作样本 |
| evaluation_inputs.jsonl | 每例有／无 RAG 的两个输入及消息摘要，不含答案 |
| source-identity.json / source-snapshot/ | 构建代码、编译器与 formal 源码的冻结身份和副本 |
| tokenizer-identity.json / build-invocation.json | tokenizer、Python/包版本、实际构建参数 |
| artifact_manifest.json | 产物字节校验，不是安全性或人工审核证明 |

输入 `user.content` 只包含 `requirement_semantic_plan`、`semantic_action_plan` 和 `rag_context`。原始需求、分区、家族、答案路径、检查结果、标签来源都在审计文件。输出 assistant 是完整代码。检索查询只由两份计划构造；编译器产生目标不参与查询。

宿主检索先按原有来源、家族排除、适用条件和字符预算过滤；之后用实际基座 tokenizer，在总长 16,384、输出预留 4,096 的共同合同下逐个移除末尾完整参考。被移除参考的摘要与原检索包共同保留。计划、目标和答案均不截断。70/20/10 分别表示正常实际检索、复制已准入完整参考的受控冗余、人工清空上下文；不将受控条件称为自然检索。

复现本轮推理长度需将宿主 `candidate_generation.max_new_tokens` 设为 4096。既有宿主默认值 2048 保留，独立历史命令默认值也不改动；它们使用不同的输出预留，不能声称与本轮上下文逐字相同。共享函数保证相同配置得到相同序列化与参考裁减结果。

准入要求 schema/引用/类型/状态支持、独立源/目标一致性、真实 Lean 检查、真实 Tamarin 解析与良构、覆盖全部接受步骤的可执行性、全部目标的确定结果，以及绑定样本的语义复核。安全性质可以为有实际攻击轨迹的 falsified；完整可执行性必须 verified。Lean 当前有限源/目标与局部对应检查不等于全局 MSR trace refinement 或安全性证明。

当前变体仅覆盖双角色签名挑战响应、单安全目标、线性状态和受控语义变化。所有粗结构组均保守留在同一开发／训练家族。无独立验证或测试家族，不能声称泛化效果。论文代码和旧 V7 的来源清点不构成 v3 计划对应验证。

## 冻结数据的服务器复核

```powershell
.\.venv\Scripts\python.exe -X utf8 tools/training/build_rag_codegen_dataset.py recheck --dataset artifacts/NEW-COHORT/dataset --output artifacts/NEW-RECHECK --tamarin /path/to/tamarin-prover
```

复核会核对冻结代码身份和旧产物摘要；目标代码必须与冻结版本逐字一致。已有 Lean 记录只有独立绑定校验通过才复用，并明确注明来源；Tamarin 重新运行。输出在新目录，旧数据保持不动。复核目录通过 `replay.json` 依赖原数据目录，不是独立迁移包。

`recheck` 是同一冻结实现和检查器身份下的复核。跨主机迁移、改变 Lean 工具链或重新构建 formal 后，旧检查器绑定可能失效，命令会拒绝继续；此时使用 `build` 在新目录重新执行 Lean 与 Tamarin，不修改旧凭据。

语义复核完成后可用 `--reviews reviews.jsonl` 导入真实记录。每行要求：`id`、`plans_sha256`、`target_sha256`、`status: "human_reviewed"`、`conclusion: "faithful_to_plans"`、`reviewer`、`reviewed_utc`、`basis`。`basis` 应说明对角色、密钥、消息、状态、事件、攻击者、目标和高风险差异的核验依据。工具只校验记录绑定，不认证审核者身份。本工具不会生成假的审核记录；缺少复核继续待处理。

## 有／无 RAG 的后续评测

把 `evaluation_inputs.jsonl` 中同一 id 的两个 prompt 交给相同基座、适配器和生成配置。审计 id、condition、messages_sha256 不进入模型。只发送 messages；不得发送目标代码或检查结果。此文件是开发回归入口，不是独立测试集。

实际输出文件每行字段：`id`、`condition`（with_rag / without_rag）、`candidate_origin`（model / compiler_reference）、`candidate`（完整输出）、`provider_identity`（包含基座和适配器身份的字符串）、`generation_config`、`messages_sha256`、`hit_token_limit`。model 行要求消息摘要匹配输入，且配对的模型身份和生成配置相同。调用日志应另外保留；此入口不伪造调用或认证外部提供方。

```powershell
.\.venv\Scripts\python.exe -X utf8 tools/training/build_rag_codegen_dataset.py evaluate --dataset artifacts/NEW-COHORT/dataset --predictions actual_outputs.jsonl --output artifacts/NEW-EVALUATION --tamarin /path/to/tamarin-prover --lean-limit 20
```

输出分别统计完整生成、有限独立检查意义上的计划一致性与目标覆盖、真实完整可执行性。未知证明单独报告且不计成功。完整生成的初步指标检查完整 theory 边界和未触及 token 上限，不能替代 Tamarin 解析。compiler_reference 单列，不能替换模型失败输出。缺少一侧或配置不同的样本列为 unpaired。受控空上下文样本的两个评测输入相同，分析时须按原 RAG 条件分层。

## 4090 配置建议

以实际长度报告为准；本轮常见样本已超过 8K，总长度上限为 16K。先使用最长完整样本实测 forward/backward 显存。初始候选配置在 `training-suggestion.json`：7B、4-bit NF4 QLoRA、micro-batch 1、梯度检查点、rank 16、梯度累积 16、仅 assistant 损失。4-bit 方法见 [PEFT 官方量化文档](https://huggingface.co/docs/peft/developer_guides/quantization)。这不是已验证能装入 4090 的配置；16K 放不下时应另建缩小完整参考预算的数据版本或更换显存更大的设备。不能截断计划或代码。

不得对空的正式分区启动训练。取得合格数据和独立验证集后先跑 1 epoch，根据验证指标决定训练轮数；本轮没有足够证据固定为 3 epoch。
# 多角色组合扩容（2026-10-21）

构建入口增加 `--cohort composition`，例如 `--count 240 --lean-limit 240 --check-workers 4`。
该配置生成 2–4 角色、2–3 个一致性目标的显式组合计划，包括分别注册/共享签名密钥和接受后的线性状态依赖。
它们都是 SignedChallenge 共同祖先下的开发变体，不是独立论文协议，也不进入未见家族测试。
严格准入、宿主 RAG、实际 tokenizer 和 assistant-only 边界沿用原流程。
网络来源、独立检查和剩余缺口见 `artifacts/rag-codegen-expansion-20261021/`，候选与合格样本务必分开统计。

## 助手筛选的探索训练材料（2026-10-21 用户变更）

用户已明确允许助手判断有用的完整配对样本进入微调材料，不再等待人工审核或完整形式证明。新增整理版本可按该标准记录 `assistant_curated=true`、`human_reviewed=false`、`eligible_for_exploratory_training=true`，并明确其资格仅为探索训练用途。前文 `build/recheck` 的严格工具准入和生产验收仍独立存在，收集动作不改写这些结果。

筛选保留英文 v3 需求、完整动作计划、实际允许的 RAG、完整目标代码、来源和真实检查状态。编译器参考答案明确标注；未运行 Lean/Tamarin、未关闭的 refinement、开发暴露和家族范围均如实登记，不伪造人工或工具审核。程序必须按选定整理版本的清单读取数据，不能将目录中所有候选自动混入训练。

本轮派生 AEAD 与 DH 加密信封控制例分别标为开发练习；它们可用于学习派生值可获得性和实际目标构造，不抵扣完整 SIGMA-I、TLS、IKE 等标准协议数量，也不构成独立测试集。数据完整性、去重、tokenizer 容量和目标重放仍需核对；这类工程检查不能当作协议安全证明。收集与筛选不自动授权启动训练。

后续 encrypted sign-and-MAC DH 开发数据采用实际三消息密文布局与显式 DH share 定位值，区别于仍明文发送原签名记录的旧信封练习。固定角色、credential 登记、状态策略、签名及 MAC 输入范围必须按各例实际需求保存；潜在重放风险和未运行的工具结果单列。它们是协议家族相关的开发输入，不能因消息加密或编译通过而宣称完整标准复现、身份隐藏或协议安全已经成立。



探索数据支持补充：当前 v3 公钥声明与联合接受主链已接入需求审核及实际编译。携带公钥仍需显式计算、传送和登记公钥 pin；不能用其代替 token-bound JWK/cnf 或 PKI 信任语义。助手可筛选其完整配对作为探索训练材料，并如实保留 `human_reviewed=false`、实际检查状态和 profile 边界；生产严格准入不因收集或编译成功而改变。家族标签、完整标准符合性和独立评测资格分别记录，不能由变体数量推出。


## 新副本的回归准备

在新副本中运行包含真实 Lean 探针的 API 分组之前，先准备 formal 编译缓存；只有 `lake build` 的默认目标并不保证 `CanonicalV4Audit.lean` 的全部导入已经编译。在 `formal/` 中执行已有本地工具：

```powershell
..\tools\environment\lake-wsl.cmd build
..\tools\environment\lake-wsl.cmd build SylphTRFormal.CanonicalBridgeV1 SylphTRFormal.RepairCarryV1 SylphTRFormal.CanonicalRefinementV2 SylphTRFormal.CanonicalTraceV3 SylphTRFormal.RegistrationPolicyV4 SylphTRFormal.SharedRegistrationV4 SylphTRFormal.RuleSchedulingV4 SylphTRFormal.PropertySemanticsV4
```

API 中的前端认证代理回归还需要 `apps/benchmark-web` 已安装其锁定的 TypeScript 依赖。本轮隔离验证使用本机既有 TypeScript 5.9.3 的副本，没有下载或修改前端源码。缺依赖/缓存是工具环境失败，不是协议反例；应准备环境后重跑，不能用 skip 或成功状态掩盖。
