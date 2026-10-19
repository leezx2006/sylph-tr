# 离线工程验收与实验入口边界

当前正式测试入口为 `python tools/testing/run_test_group.py`。

第二轮新增范围见 [Canonical 局部 refinement v2](development/canonical-refinement-v2.md)。
本页以下 v1 数字属于上一轮；不能代替本轮源码冻结后的运行结果。v2 正式入口新增了
运输/回执边界、局部 refinement、开发依赖失效和真实 Lean 生命周期回归。
17 项旧路径跳过的 Lean 用例改用共享工具发现；唯一真实 Tamarin opt-in 用例仍不自动执行。
CI 另构建 `CanonicalRefinementV2`，运行 `CanonicalV2Audit.lean` 和原有审计。
本机 WSL 内标准库监督器测试与 Windows Python → WSL Lean 验证分开记录；
完整原生 Linux Python 路径尚须 CI 或具备依赖的 Linux 环境验证。
`check` 要求每个当前分类测试模块恰好登记一次；`core`、`api`、`search` 和
`vector` 分层执行。Vector 即使某个模块失败，也会继续检查剩余模块并汇总非零结果。

`historical-resources` 独立保存需要不可得历史输入或退役资料的回放断言。
先运行 `python tools/testing/check_historical_resources.py --output historical-resource-preflight.json`。
缺少任何必要原始资料时预检返回非零，不下载、不猜造输入，也不把空跑或跳过当作通过。
资源版本、分发依据及精确路径见 `tools/testing/historical-resources.json`。
该分层不表示当前功能失败可以移出普通测试。

CI 的普通任务安装固定依赖并运行同一正式入口。新 checkout 缺少派生 SQLite 文件，
因此普通任务和 Vector 任务都先构建 property-template 与 semantic-vector 数据库。
语义库通过已有 `build_semantic_vector_index` 函数只生成数据库，不覆盖冻结
`hybrid_retrieval/manifest.json`。本机在临时目录实测得到 10 条模板、2668 条语义记录，
两个原有 manifest 的 SHA-256 均未改变。

Canonical 内核接入 v1 将已安装的真实 Lean 检查纳入普通 Core/API 入口。
CI 显式安装 `formal/lean-toolchain` 指定版本，构建共享内核与两个新版本模块，
执行 `CanonicalV1Audit.lean` 后再运行这些分组。标记为 `real_lean` 的用例缺少工具
必须失败，不能靠 skip 完成形式内核验收；本机此次使用已有工具链，没有下载。

Vector 任务单独准备固定 MiniLM 模型，检查来源分发与模型 SHA-256，构建本地派生
向量库后再验证数据库与来源映射。它不代表已加载协议生成 LoRA。
真实 Tamarin 与历史回放任务只接受手动 workflow dispatch；历史预检在原始资料缺失时
明确失败并上传诊断。新云端 checkout 不会因此自动取得另行分发的历史资料。
本轮只修改和检查 CI 配置，没有推送或实际运行 GitHub Actions。

前端正式入口为 `pnpm run typecheck`、`pnpm run lint`、`pnpm test`。
本轮通过固定 Node 直接执行等价的已安装工具，在独立源码副本中得到 153 项直接测试、
4 项构建渲染测试、类型检查、零警告 lint 和构建通过；源码文件随后逐 hash 复核
一致。前轮的 156 项结果属于前一版本。仅以读取方式使用已有依赖 junction，没有运行会重排共享依赖的包管理器，也未覆盖运行
服务的构建输出。未执行浏览器引擎端到端交互，不能把渲染测试描述为浏览器操作测试。

`tools/generation/evaluate_current_small.py` 仍使用旧的
`generation-requests`/`deepseek-run` 兼容路径和五个历史案例。它的 CLI、Markdown 报告和
JSON design 元数据明确标识兼容实验，不声称覆盖当前结构化需求审核链。
已终态取消的评测任务会立即停止轮询并保持失败分母，不会作为成功。

当前 canonical 离线全链测试为
`tests/integration/test_canonical_offline_chain.py`。它使用公开手写提取和动作响应、
真实 HTTP/runtime/持久化/检索、真实 Lean 静态内核及受有界监督的 Python 假证明器；模型提供方、Tamarin 和审核者均为明确的 synthetic 夹具。它核对用户确认、host 冻结、
检索实际交付、候选和证明字节绑定及独立审核签名。其通过只能证明这些离线接口合同组成
正确。其正例保留 typed-key refinement 阻断；篡改实际 lowering 的负例必须被真实 Lean
拒绝，并且不得触及 Tamarin/证明队列。它不能证明真实模型质量、Tamarin 定理或全量
基准效果；真实验证仍需单独提供工具、信任、数据和授权预算。

普通控制流回归会在测试目录中替换工具传输和严格执行权威边界，保持实际源/目标、
见证、证明与审核的其他检查不变；这些结果不构成形式化证据。生产严格验收拒绝
`test_double` 报告，不能因为宿主签发了回执就获得真实 Lean 权威。真实内核和权威
边界用例不应用这些测试替换。本轮结果、支持范围和具体命令见
[Canonical 内核接入 v1](development/canonical-kernel-v1.md)。
