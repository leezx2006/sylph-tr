# Sylph-TR 阶段一：调用级证据链与稳定评测框架报告

生成日期：2026-08-16（Asia/Shanghai）

工作区：`D:\sylph-tr`
结论：**实现与确定性验证通过；真实 DeepSeek→Tamarin 端到端验收未通过，原因是供应商 HTTP 402 Insufficient Balance。不得将本阶段标记为完全通过。**

## 1. 基线与部署

| 项目 | 结果 |
|---|---|
| Git HEAD | `62f1cc8f5428070355ff7c9d8b981c6dac61600e` |
| 用户工作树 | 原有修改保留；未 reset、checkout、提交或推送 |
| 生产 release | `/home/leezx/sylph-tr-releases/20260816-stage1-001` |
| Build ID | `sylph-829e9b65287ccd5d` |
| source tree SHA-256 | `829e9b65287ccd5d6d818a3d30fa58dade1f2660adbe34561be4854536e81b06` |
| manifest SHA-256 | `128995900773e1077bf9b87f6beddc52ca8337b27468c838fb38909869f8b358` |
| release verification | `verified=true`，blockers 为空 |
| Tamarin | `tamarin-prover 1.12.0` |
| Tamarin binary SHA-256 | `9d3fcbaa65aeea244cff5b8074338d129427161cc8b02e5aee72d30ee072acc9` |
| RAG corpus SHA-256 | `c815794a75f279b418cb048c4c876a0fea6edb5c53c25b6759e201bf41c57c92` |
| 前端代理 | `http://localhost:3000/api/sylph` 返回同一 Build ID |

阶段开始时生产版本为 `sylph-7e6a4c9c24409595`，Tamarin、RAG、DeepSeek 配置检查均显示 ready。部署时 VM 磁盘一度为 100%；只删除了本次新建且未切流的失败 release 目录，未删除旧 release、知识库或评测产物。最终通过硬链接快照发布，旧 release 仍可回滚。

## 2. 修改文件

- `src/sylph_tr/benchmark/call_evidence.py`：调用证据契约、持久化、哈希根、独立重算与检索上下文绑定检查。
- `src/sylph_tr/benchmark/server.py`：真实 DeepSeek 请求路径写入证据包，LangGraph 调用上下文、round、检索输入和 evidence root 接线，并向 API 暴露证据字段。
- `src/sylph_tr/obligations/workflow.py`：把调用证据根和 Tamarin 报告哈希写入 obligation evidence、artifact bindings 与最终 certificate chain。
- `src/sylph_tr/benchmark/workflow_projection.py`：新 certificate 的 fail-closed 重算；无新 schema 的旧 artifact 保持兼容读取。
- `benchmarks/effectiveness/call-evidence-dev-v1.json`：版本化、固定哈希的 10 项开发任务 schema。
- `tools/evidence/verify_call_evidence.py`：与服务端分离的持久化证据重算器。
- `tools/evidence/run_call_evidence_dev.py`：有限预算的 10 项生产实验 runner，保留所有失败分母。
- `tools/evidence/capture_core_baseline.py`：生成 B001–B144 的机器可读基线映射。
- `tools/reproducibility/seal_release_from_manifest.py`：无 `.git` 部署快照的显式 allow-list 封装器。
- `tests/test_call_evidence.py`、`tests/test_workflow_projection.py`：精确检索注入、五类绑定内容篡改和 certificate 篡改测试。
- `tools/testing/run_test_group.py`：把调用证据测试纳入 core 基线。
- `apps/benchmark-web/app/types.ts`：前端类型与新增 API 字段对齐；未整体重构页面。

## 3. 数据结构变化

新调用记录 schema 为 `sylph-tr.model-call-evidence/2.0`。每次真实供应商调用持久化：

- `model_call_id` / 兼容字段 `call_id`
- `workflow_id`
- `round`
- `langgraph_node` / 兼容字段 `node`
- `purpose`
- `model`
- `provider_attempt`、`provider_called`、`success`
- `prompt_sha256`
- `request_sha256`
- `context_sha256`
- `retrieval_sha256`
- `response_sha256`
- `source_sha256`
- `prompt_context_binding_sha256`
- `evidence_chain_sha256`
- `prompt_tokens`、`completion_tokens`、`total_tokens`、`cached_tokens`、`usage_missing`
- `context_in_prompt`、`context_hash_in_prompt`、`retrieval_context_bound`
- `specific_retrieval_in_prompt`、`selected_retrieval_ids`
- `artifact_directory`

每次调用目录包含 `request.json`、`context.json`、`retrieval.json`、`response.json`、`source.json` 和 `evidence.json`。HTTP Authorization header 和 API Key 从未进入请求 artifact。

workflow 新增：

- `model_call_evidence_schema_version`
- `model_call_evidence_root_sha256`
- `artifact_bindings_sha256`
- `certificate_evidence_chain`
- `certificate_evidence_chain_sha256`

旧 workflow 没有新 schema 标志时仍按原三项 `source/IR/model` 绑定读取；新 schema 一旦出现，则缺记录、记录哈希漂移、root 漂移或 certificate chain 漂移均拒绝接受。

## 4. 生产执行路径与证明关系

生产路径为：

`RAG retriever → LangGraph generate 输入 → 精确 retrieval context 选择 → DeepSeek messages → 调用证据目录 → 调用 evidence root → obligation audit → Tamarin report hash → artifact bindings → certificate evidence chain → workflow_acceptance`

“检索内容确实进入具体 prompt”的判定不是字符串包含测试，而是同时满足：

1. `context.json` 与 exact `messages[*].content` 解码后的 `retrieval_context` 结构相等；
2. prompt 中的 `retrieval_context_sha256` 等于 `context_sha256`；
3. `context.design_context` 的 ID、文本和来源哈希能在该次 `retrieval.json` 中逐条回溯；
4. `prompt/context/retrieval/source` 四哈希再组成 `prompt_context_binding_sha256`；
5. 调用 record 进入有序 Merkle 风格 evidence root；
6. root 与真实 Tamarin report hash 同时进入 obligation evidence 和最终 certificate chain。

因此修改 prompt、context、retrieval、response、source、生成的 `.spthy` 或 Tamarin report 中任一绑定内容，都会使重算或 certificate acceptance 失败。

## 5. 测试结果

| 层 | 结果 | 说明 |
|---|---:|---|
| Windows core 基线 | **144/144** | B001–B144 全部通过；0 skip |
| VM release core | 141/141 | release 自带集合；全部通过 |
| API | **50/50** | 真实 HTTP 桥、预算、恢复、RAG、工作流测试通过 |
| Search/repair | **74/74** | 通过 |
| 调用证据专项 | **2/2** | 精确注入与五类 artifact 篡改通过 |
| obligation/workflow/projection 专项 | **20/20** | 部署前 VM 通过 |
| 前端 | **3/3 + build** | rendered HTML、代理密钥隔离和生产 build 通过 |
| 真实 Tamarin 集成 | **1/1** | 7 个 reference/variant case 的四层检查通过，耗时 87.488 s |
| VM RAG/vector | 部分通过 | 26 项通过；固定 encoder probe hash 期望 `f9b611...`、实测 `934ec2...`，1 项失败；后续 GraphRAG 3/3 通过，Hybrid 2 项因 release 内旧测试仍期待 v1 名称而失败，生产返回 v2 |

144 项的逐项编号与 fully-qualified test ID 见 `artifacts/call-evidence-dev-20260815T182224Z/baseline-144.json`：

- 文件 SHA-256：`f791f6b8e2d140f0014629cb2f5858f06aec5361e7a37302c8fc3484a405364d`
- runner output SHA-256：`5981bf147ad610afbf68044658bc2fa66f98694898962b339b1f3b8e39daa720`
- 关闭范围：`B001–B144` 全部 passed。

仓库中未发现另一份“外部问题清单 1–144”的权威映射，因此本报告不虚构外部缺陷编号；这里的 B001–B144 明确定义为本次重新核对的 144 项回归基线。

## 6. DeepSeek 真实实验

固定 schema 中 10 个任务已全部提交生产 API，覆盖 symmetric transport、signature auth、challenge-response、public-key transport、stateful ticket、compromise boundary、Diffie-Hellman 和 three-party 家族。

- workflow：10/10 已运行
- 真实 DeepSeek provider 请求：10 次
- 成功响应：0
- provider 返回：10/10 为 HTTP 402 `Insufficient Balance`
- token usage：prompt 0、completion 0、total 0（供应商未提供 usage）
- 进入 Tamarin 的开发任务：0/10
- accepted certificate：0/10
- 失败分母：10/10 全部保留
- 实验报告：`artifacts/call-evidence-dev-20260815T182224Z/report.json`
- 报告文件 SHA-256：`0165ec4a41a51157d6582fda9edb342e559acf494590ac7b1de5fac147ab33af`

虽然调用失败，10 个供应商调用证据目录仍经独立重算 **10/10 通过**。evidence chain hashes：

`7c067c30…9860`, `b7efc180…92a8`, `59a1eeb1…45a5`, `c7e1657d…821a`, `53199ec7…cd7e`, `689342e3…67b`, `265bbe2d…3b74`, `c082b8a4…a4d7`, `26457d72…29ef`, `7541173b…e66b`。

由于模型在 requirement-analysis 节点即被 402 拒绝，真实调用未到达带 RAG context 的 generate 节点。因此，自动化测试能证明具体检索结果进入具体 prompt 的机制正确，但本轮**不能提供成功线上 DeepSeek 调用的检索注入证据**。依据任务验收规则，本项未通过。

## 7. Tamarin 真实任务

- task/run ID：`7d03889267d0461d`
- state：`succeeded`
- Tamarin version：`1.12.0`
- return code：`0`
- source SHA-256：`c51c02efd2f0091b5f428128513d9c0882e408b6f918a76517e6f1467c91aee9`
- prepared project SHA-256：`f72ea38571a439bb716af5263319af5ad3a9905e6e1070395b56b4fc030179e1`
- API task canonical SHA-256：`8f528b9f55855cda36217e94a6279d889e888217eeb53848c4fd1074b159f508`
- syntax/wellformed：passed

这证明 VM 的真实 Tamarin 执行链可用，但不是由本轮成功 DeepSeek 输出触发，不能替代缺失的线上端到端证据。

## 8. 篡改测试

确定性 certificate fixture 先满足 acceptance，再分别修改：

- `prompt_sha256`
- `context_sha256`
- `retrieval_sha256`
- `response_sha256`
- `source_sha256`
- `.spthy` source
- Tamarin result

每一项修改后 `workflow_acceptance` 均为 false。持久化目录测试还直接修改五个 JSON artifact，独立 verifier 均返回 false。真实 accepted certificate 的同类篡改测试仍待 DeepSeek 余额恢复后执行。

## 9. 关键文件哈希

| 文件 | SHA-256 |
|---|---|
| `call_evidence.py` | `b4e01cb0bb107c531044224218f66f63c0bf119063a545f611e3ca1ddd98a142` |
| `server.py` | `083181695a4bf1e799866ea58c7a0abd3abaaf4ee27d2332346f359c5dcb13fe` |
| `workflow.py` | `145ee016a3831a6fde58cdb0dcf2f29a9859a78fea77d7a729a4b15dc93c4c22` |
| `workflow_projection.py` | `917aec31812aaf908c54f1928351bc736bce47f54947cda25c844f913e0438d5` |
| 10 项 benchmark schema | `1d6475a64ead6af0557623ba162f4c7bf12c5838894b907a2818ac2023145d7a` |

## 10. 目标状态

已通过：

- 调用级 immutable artifact 与必需字段；
- prompt/context/retrieval/response/source 哈希绑定；
- evidence root、Tamarin report 与 certificate 的生产代码接线；
- 独立重算和五类篡改检测；
- 旧 artifact 兼容读取；
- 版本化 10 项 benchmark schema；
- 144 项稳定 core 基线；
- VM 真实 Tamarin；
- API、search 和前端回归。

部分通过：

- 10 项实验已运行并保留失败，但未获得成功模型响应；
- RAG 机制级注入证明通过，线上成功调用级注入证明缺失；
- certificate 篡改的确定性验证通过，线上 accepted certificate 验证缺失；
- RAG 生产查询可用，但 encoder probe hash 存在既有漂移。

未通过：

- 至少一个成功的真实 DeepSeek→RAG→DSL→Tamarin→accepted certificate 端到端任务；
- 10 项开发任务的 Tamarin 最终结果。

## 11. 下一阶段准确输入条件

继续验收不需要改 schema、测试集或预算，只需要：

1. 当前 VM 后端使用的 DeepSeek 账户恢复可用余额，或在 VM 私有 `backend.env` 中换成有余额的有效 Key；不得把 Key 写入仓库或报告。
2. 保持 Build ID 对应本阶段实现，重新运行：
   `python tools/evidence/run_call_evidence_dev.py --base-url http://localhost:3000/api/sylph --max-workflows 10 --max-paid-calls 30 --deadline 900`
3. 要求至少一个 workflow accepted，随后运行独立 verifier，并对该真实 accepted workflow 执行七类篡改矩阵。
4. 另开缺陷处理 encoder probe hash 漂移；本阶段没有重建向量库或更改 GraphRAG。

在上述第 1–3 条完成前，本阶段状态应保持“部分通过/外部余额阻断”，不能声称完全验收。
