# 本地 V7 候选工作流

V7 是可选的 Tamarin 代码候选提供方，默认仍为确定性编译器。接入提供方不等于
证明可用、推理已验证或严格验收通过。历史六例和 CUDA 结果见
[V7 并入记录](lora-v7-integration.md)，不能继承为当前 v3 输入或 CPU 部署的成绩。

## 调用链与权限

`/api/generation-workflows` → 来源/模式/需求/动作 checkpoint 校验 → 有界调度器 →
`runtime_proof_control._run_bound_semantic_pipeline` →
`local_lora_provider.run_bound_lora_pipeline` → 现有虚拟环境内的拥有子进程 →
`local_lora_worker` → 实际候选 → `semantic_action_pipeline` → 独立源/目标义务、
完整理论表面、Lean 内核、工具、refinement、独立保真及最终验收门槛。

模型只接收两份绑定计划；修复时加入真实失败代码及诊断。没有编译器或外部模型回退。
RAG 可影响上游计划，但本版 V7 prompt 不直接包含检索块，调用证据记录这个边界。
不向模型发送编译器参考代码、历史答案或保真证书。

新增请求项示例：

```json
{"candidate_generation":{"provider":"v7_lora","max_new_tokens":2048,"timeout_seconds":900,"max_repairs":1}}
```

提供方为 `compiler` 或 `v7_lora`；未知字段、非法类型及范围均拒绝。
输出预算 1–8192、单次超时 1–900 秒、修复 0–1 次，另受工作流及外层实验的共享调用/墙钟预算限制，缺失 token 统计不计作精确零消耗。
V7 要求与环境完全一致的 v3 `candidate_requirement_plan`，以及已校验的动作
checkpoint 或显式确定性计划路径，并要求 `operator_cegis_enabled=false`。
固定模型和闭合签名 Goal 模式暂不支持 V7，不允许它改变冻结需求或设计。
V7 路径禁止 JSON 模型调用；缺少上游计划必须先完成原有需求审核。

修复仅响应候选编译/内核/静态错误，并绑定原计划。unknown、工具异常、取消、超时、
预算、保真或支持范围失败均不能记为成功。调用、tokenizer 计数、上下文、原始输出与
候选哈希进入现有账本。每个候选有独立证明 run ID；恢复使用同一候选和 run ID。

仅可去掉一层完整无歧义的代码围栏。独立完整理论解析器比较所有规则、restriction
和 lemma 与实际计划义务，只容许表示差异，不能删目标、增 restriction 或改变身份、
公钥、状态语义。默认编译器路径保留原字节级断言。Python 解析/编码/比较属于 TCB；
解析成功不是轨迹定理，未完成的 refinement 义务继续阻断。

## 部署

本机项目、已有 `.venv` / `.venv-vector`、模型和证据位于 `D:\sylph-tr`。
Node 等通用工具仍可使用原系统缓存，无需复制进仓库。
API/RAG 继续用 `.venv-vector`，模型子进程用 `.venv`，不混装两套 hub/tokenizers 版本。

将 `configs/training/local-lora-runtime.example.json` 复制到忽略目录
`.local/lora/runtime.json` 并修改为本机绝对路径，也可设置 `SYLPH_TR_LORA_CONFIG`。
HTTP 输入不能指定解释器和权重路径。未配置时 V7 请求拒绝，默认编译器不变。
`cpu_nf4` 使用 torch 2.9.1+cpu、NF4 双重量化与 float32 计算，CPU 线程 1–32、默认 8。
它不是历史 `cuda_nf4_bf16` 配置；CUDA 默认路径仍保留原 CUDA/BF16 门槛。
CPU 锁 `constraints/lora-v7-cpu-windows.txt` 适用 Windows x86-64 / Python 3.12。

本轮基座为官方固定 revision `c03e6d358207e414f1eca0bb1891e29f1db0e242`，
位于 `.local/lora/base/Qwen2.5-Coder-7B-Instruct-c03e6d3`，
13 文件共 15,242,805,878 字节，下载回执保存官方 LFS 权重 SHA256 及实算值。
`base-identity.json` 绑定实际文件。历史训练未记录完整 revision，不能声称历史字节复现。
推理前后校验权重、计划与源码身份；仅用本地 safetensors，禁用远程代码和下载。
新运行在调用前保存实际 `request.json`、`prepared-input.json` 和 `worker-request.json`，
超时也保留输入和预算；不为之前未保存完整输入的运行补签证据。

`GET /api/lora/v7` 只作廉价版本/文件清单检查，不加载 7B。
`available_for_attempt` 仅表示允许尝试，清单可用不授予 `inference_verified`、
`adapter_loaded` 或 `accepted`。实际逐次结果在具体工作流 `lora_generation`。
前端可选择来源、导入显式 v3 计划、设置预算并查看结果，不替代用户确认。

## 复现

在仓库根运行，输出目录必须选新名字，不能覆盖证据。

```powershell
.\.venv\Scripts\python.exe tools/training/run_v7_adapter.py environment --profile cpu_nf4
.\.venv\Scripts\python.exe tools/training/manage_v7_release.py verify --root .local/lora/v7
.\.venv\Scripts\python.exe tools/training/run_v7_adapter.py generate --request examples/lora-v7/request.json --base-model .local/lora/base/Qwen2.5-Coder-7B-Instruct-c03e6d3 --base-manifest .local/lora/base/base-identity.json --artifacts .local/lora/v7 --profile cpu_nf4 --cpu-threads 8 --max-new-tokens 2048 --timeout 900 --lean --output .local/v7-new-inference
.\.venv\Scripts\python.exe tools/training/prepare_local_lora_workflow.py --request examples/lora-v7/request.json --task-mode model_existing --output .local/v7-new-workflow
```

最后一条默认仅准备，零模型/HTTP 调用，不确认需求。显式 `--run` 才向已启动的本机
鉴权接口提交并保存响应；执行用量从工作流读取，提交成功不等于验收。示例为公开开发
草案，不是隐藏评测或已确认的受信任务。

```powershell
.\.venv\Scripts\python.exe -m pytest tests/unit/test_local_lora_workflow.py tests/integration/test_local_lora_workflow_http.py tests/unit/test_v7_release.py tests/integration/test_v7_release_http.py -q
.\.venv\Scripts\python.exe tools/testing/run_test_group.py check
.\.venv\Scripts\python.exe tools/testing/run_test_group.py core
.\.venv\Scripts\python.exe tools/testing/run_test_group.py api
.\.venv\Scripts\python.exe tools/testing/run_test_group.py search
.\.venv\Scripts\python.exe tools/reproducibility/reproduce.py formal --lake D:\sylph-tr\tools\environment\lake-wsl.cmd --output .local/v7-new-formal
```

前端执行 `pnpm typecheck` 和 `pnpm test`（含构建）。新增单元/实际 HTTP 调度回归已登记
Core/API。离线替身只验证控制流、实际 compiler/lowering 和取消，不获得真实推理或验收资格。

## 本机验证边界

### 可选 CPU 驻留模式（2026-10-18）

宿主配置缺省仍为 `one_shot`。需要复用时，在原配置的必填路径和固定资源身份
保留不变的前提下显式添加以下字段；数值是配置示例，必须按主机预算决定：

```json
{"worker_mode":"resident","resident_worker":{"memory_limit_mb":24576,"idle_seconds":60,"max_pending":1,"max_requests":16}}
```

仅支持 `cpu_nf4` 驻留。内存范围 1024–65536 MiB、空闲 1–900 秒、等待者 0–8、
每进程请求 1–1024；非法类型/字段拒绝。Windows 限制 Job Object 提交内存，POSIX
限制进程虚拟地址空间；这不是 RSS 或 GPU 显存预算。CUDA 驻留明确报不支持，
原一次性 CUDA/BF16 路径保留。既有本机配置本轮未改写、未启用驻留或加载权重。

完整基座、Adapter、配置或 worker 源码身份改变时回收进程；Adapter 切换也重新
加载基座。同一身份可复用权重，但每次重新创建输入和 dynamic KV cache。等待与
执行共享剩余时限，等待取消不会杀死别人的活动请求；活动取消、超时、异常退出、
错误回执及运行时关闭会回收拥有的进程。失败保存退出码、受限 stdout 和 64 KiB
stderr 尾部，并明确标记截断；日志和哈希不具有证明权限。

相关回归见 `test_resident_worker.py`、`test_resident_lora_generation.py` 和
`test_resident_lora_http.py`，均已登记正式 Core/API。真实轻量进程及库/权重替身
不代表真实 7B 推理、输出等价或性能结果。当前部署清单、原始日志和严格边界见
[架构整改](../architecture/architecture-remediation-20261018.md)。

2026-10-17 运行的逐项结果在 `.local/lora-workflow-20261017-01`，以该次报告为准，不用环境清单、
小模型或替身代替真实 7B 结果。源码变化会使旧准备身份失效；已加载后台不匹配时
health 返回 503 `runtime_restart_required`，应受控重启，不能关闭来源检查。

当前 Ubuntu-24.04 是 WSL1，只读证明预检返回 `proof.runtime_unsupported`：未证明
guest hard address-space limit。模型可独立执行，严格证明继续阻断。此前启用组件
授权不包含自动重启/WSL 转换；这些主机准备完成后须复查限制。另需受信任务注册、
本人需求确认和独立保真审核资源。本轮不调用付费模型、不训练、不跑批量 Tamarin。
真实模型失败或受硬件时限影响时保留原始证据，不能替换为编译器答案。

2026-10-17 本机工程验证：新接线及 Release 专项分别 30/40 项通过；前端类型检查、
167 项测试及构建通过；真实 Lean 构建与 211 个声明的公理审计通过。首次真实候选内核
回归曾失败，单独控制检查和重跑通过，尚不能把间歇失败原因认定为已修复。
控制检查使用编译器参考候选，明确不作为真实模型生成结果。
真实 HTTP V7 清单和 BM25 检索返回 200；实际工作流因上述内存限制返回 503。
首轮真实 7B + V7 CPU 运行的加载阶段记录约 205 秒，随后在 900 秒预算内未完成生成，
按 timeout 保留。第二轮 128 token / 600 秒上限也超时，加载约 324 秒，未取得完整输出。
这两次均不构成完整推理成功或有效协议候选，不继续自动扩大预算。
当时完整 Core/API/Search 尝试及跨模块验证仍有失败，未取得该版本的完整
工程验收或研究实证资格；逐项失败、额外运行和来源绑定以该次 `delivery.json` 为准。

2026-10-18 审计修订将公开草案 `examples/lora-v7/request.json` 明确重写为需求计划 3.0，新增来源原子分组和本地载荷比较声明；这是公开示例修订，不是历史工件自动升级。运行边界及本轮复核入口见 [代码审计说明](code-audit-boundaries.md)。上述 2026-10-17 统计保留原版本和分母。
