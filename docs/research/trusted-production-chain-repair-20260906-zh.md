# 受信生产链与语义边界修复报告

日期：2026-09-06。范围：本轮受信任务入口、重试、证明队列控制、认证妥协例外、执行 occurrence 与本地认证代理。不是全项目认证或 LLM 能力实验。

## 结论与验收状态

| 项目 | 状态 | 证据及边界 |
|---|---|---|
| 已注册任务自然语言入口 | 已修复且真实验证 | HTTP 入口由主机解析需求，固定合同后生成；隐藏材料未进入固定响应提供器的实际请求 |
| 普通任务重试、失败恢复、证据绑定 | 已修复且真实验证 | 攻击模型经重试和恢复仍不获得成功；父 workflow/合同摘要保留 |
| benchmark 重试与冻结 RAG 策略 | 已修复但仅完成局部验证 | 注册合同、隔离策略继承与恢复测试通过；未运行真实 benchmark LLM 实验 |
| 暂停、取消及并发恢复 | 已修复且真实验证（有限场景） | 确定性交错、独立 OS 进程租约/崩溃测试通过；真实 Tamarin 在引理边界暂停并恢复 |
| 认证妥协例外 | 已修复且真实验证（受限语义） | 仅明确支持具体长期密钥所有者、相关参与者、before_commit；其他无法解释的输入明确拒绝 |
| 重复执行见证 | 已修复且真实验证（受限输入） | occurrence 区分执行次数；同次多事件共享时间；缺失或错配 occurrence 拒绝 |
| 认证代理、审核、严格验收与下载 | 已修复且真实验证 | 真实前端代理→后端→Tamarin→隔离测试审核者→验收→下载；17 个链路检查通过 |
| 22 项旧 Web 适配失败迁移 | 尚未修复 | 仍为 22 失败、30 通过；没有修改其断言、批量放宽预期或声称全绿 |
| 日常服务上线 | 尚未完成 | 测试服务加载了新代码，结束后已停止；没有将测试任务、审核密钥导入日常信任根 |

因此，本轮建立的是一条经过真实验证的、需要受信审核的有限生产入口基线；并非所有旧入口已统一，也不是无人审核的自动认证系统。

## 根因与最小修改

### 1. 主机需求与不可变合同

原入口在解析主机注册需求前，可能拿空客户端 RequirementEnvironment 与冻结合同比较。`host_contracts.py` 新增受信输入解析与合同继承；`server.py` 在生成前解析注册任务并校验原文、协议身份、版本和显式需求差异。用户可以只提交自然语言和任务引用，不需要上传隐藏验收材料。

重试不再依赖客户端重建合同：继承认证过的父合同，记录父 workflow 和父合同摘要，benchmark 的主机隔离 manifest 随合同冻结。新候选不能因此继承不匹配的旧证明或审核。这里的父链以 workflow/合同身份表示，没有声称已统一项目中所有子候选谱系。

关闭文档 RAG 时只保留代码所有的原子元数据，不再间接加载旧协议目录。未注册任务仍可走草案路径，但不自动取得严格成功资格。注册表与审核根的正确维护仍是主机信任假设，不等于自然语言到模型的形式化 refinement。

### 2. 证明队列并发控制

原子替换不能防止旧快照覆盖新的控制请求。`resumable_proofs.py` 引入短时跨进程状态锁、控制版本合并，配合已有执行租约阻止同队列重复 worker。worker 进度写回保留后来到达的 pause/cancel；启动下一引理前再次检查控制状态。

暂停请求与已暂停、取消请求与已取消明确分开。崩溃 worker 留下 cancelling 时，由取得独占租约的恢复流程确认执行权后收敛到 cancelled，不启动新证明。有效结果和原预算不因控制操作被清空或提高。

覆盖的是本机 OS 文件锁语义；不是分布式共享文件系统的一致性证明。真实验证是引理边界暂停/恢复，不等于所有时刻强制中止 Tamarin 子进程都已经真实测试。

### 3. DSL 语义

`protocol_dsl.py` 将受支持的认证例外通过 Formula AST 编入公式：必须是明确关联参与者的指定密钥 Reveal，且发生在 Commit 之前。无关第三方或事后泄露不能免责；没有例外的性质不改变。共享密钥所有者、动态角色或不明确时间语义等输入明确拒绝，不静默忽略。此处采用的事件/时间建模方式可对照 [Tamarin 官方示例](https://tamarin-prover.com/manual/master/book/003_example.html)，并不表示所有协议都应采用同一种妥协政策。

执行见证引入 occurrence 身份；同一规则的不同执行不再因规则名相同被合并。同次规则多个事件共享时间点；消息与会话变量由显式 AST 绑定，用户指定的跨事件相等关系仍保留。重复轨迹必须覆盖完整、有序的 occurrence，不能用 occurrence 0 重复两次冒充两次执行。更一般的动态次数、旧 host marker 重复表达没有被宣称完整支持。

### 4. 前端认证

前端代理使用独立本地会话 token，校验后写入 HttpOnly、SameSite=Strict cookie；后端 Bearer 仅在服务端转发。移除 anonymous 绕过，平台身份头仅在显式 platform 模式接受。增加本地登录组件并更新启动脚本传递独立凭据。

本轮没有启动使用历史日常目录的启动脚本；完整验证运行器使用全新的注册表、队列、缓存和临时审核公钥配置。测试审核者独立于候选提供器，但不等于独立人类专家审查。

## 测试先行与回归

全部产物位于 `artifacts/trusted-workflow-repair-20260906/`，没有覆盖历史审计材料。

| 证据 | 结果 |
|---|---|
| before.xml | 25 失败、33 通过，含 3 个新入口复现及 22 个已有适配失败 |
| queue-before.xml | 4 个控制竞争复现失败 |
| semantic-before.xml | 8 失败、1 通过 |
| disabled-rag-before.xml | 关闭 RAG 仍触及旧目录的复现失败 |
| occurrence-coverage-before.xml | 重复 occurrence 覆盖复现失败 |
| cancel-crash-before.xml | 崩溃后取消终态复现失败 |
| final-regression.xml | 434 通过，另有 48 个子测试通过；无失败 |
| frontend-verification.json | 构建退出码 0；17 个前端测试通过 |
| adapter-after.xml | 22 失败、30 通过，失败名称与原基线相同 |

最终关键回归包含 Property AST、公式卫生、密钥一致性、DSL、证明身份/缓存、唯一结果解析、严格权限、旧记录显示、benchmark 隔离、动作与需求编译管线。不同 XML 文件之间有重叠，不能累加为独立测试数。

22 个旧适配失败逐项名称及错误保存在 baseline-manifest.json。分类为：18 个默认文档 RAG/目录契约前置阻断，2 个旧客户端 benchmark 排除规则契约，1 个旧审核重跑期待，1 个历史 checkpoint 落盘迁移期待。前置阻断不能证明后面的修复行为正确；这些 fixture 的迁移及其下游重验仍未完成。没有将这 22 项从结果中剔除后宣称全套通过。

## 真实 Tamarin 结果

使用已有 Tamarin 1.12.0 / Maude 3.2.1，独立测试单引理 60 秒、内存 4 GiB。没有变更任何冻结实验预算。原始命令、模型/公式、stdout/stderr、退出码和工具链摘要均在报告或对应独立队列中。

| 模型场景 | 编译公式 | 独立手写参考 |
|---|---|---|
| 未妥协时伪造 | falsified | falsified |
| 仅无关第三方 Reveal | falsified | falsified |
| 指定目标在 Commit 前 Reveal | verified | verified |
| 指定目标在 Commit 后 Reveal | falsified | falsified |
| 只允许一次执行：双次见证 | falsified | falsified |
| 可重复执行：双次有序见证 | verified | verified |
| 同次规则多个事件 | verified | verified |

四个认证场景的执行见证均 verified；不带例外的伪造性质均 falsified。一次执行模型的单次见证 verified。一次执行 fixture 用显式 InitOnce 基数约束定义“一次”的测试前提，不是给被测安全模型增加限制以排除攻击。

最终证据集分别统计：

- `real-semantics-03/report.json`：26 次公式对照证明调用及 2 次真实队列证明，共 28 次；预期结果全部匹配，0 缓存命中、0 旧输出重解析。
- `real-queue-final/report.json`：最后取消终态修复后，重新执行 2 次真实证明，暂停/恢复通过；不把上一次队列运行当作当前运行。
- `web-chain-final/report.json`：正例 2 次新证明；攻击负例 2 次；重试 1 次新证明加 1 次有效缓存复用；恢复 2 个结果保留、0 次新证明；0 旧输出重解析。

上述 35 次是所列验收运行的调用数，不是 35 个独立协议，也不是整个开发过程中所有尝试的总数。负例 falsified 表示检测到预期攻击，不计作协议成功。最终这些运行没有 timeout/unknown/tool_error。

早期 `real-semantics-01` 中一次执行手写 fixture 的时间等式语法错误造成 5 个 tool_error，已保留，未算成功；修正 fixture 后重跑到 02/03。`web-chain-01` 使用错误的 model_existing 测试前提，被入口正确拒绝，未作为成功证据。独立进程测试曾因测试 harness 在强制终止后访问共享 Event 而挂起；修复测试清理路径后重跑通过，没有因此放宽生产并发条件。

## 前后端完整链与运行状态

最终 HTTP 验证在 3000/8788 上完成以下真实入口链：未登录拒绝→本地登录→注册自然语言提交→候选提供器接口→真实 Tamarin→awaiting_fidelity→测试审核签名→严格接受→下载字节哈希一致。另有真实攻击→重试→恢复，攻击没有被状态恢复抹掉。

提供器使用 1 次固定响应替身，真实/付费 LLM 调用均为 0。因此这验证接口与证据衔接，不证明任何模型生成成功率提升。审核前禁止下载；审核签名针对精确候选。临时审核密钥不进入日常信任根。

最终报告 `passed=true`、17 个链路检查通过、`services_stopped=true`。本次收尾检查 3000/8788 无监听；日常服务没有被宣称已上线新代码。不存在仍在后台运行的本轮验证任务。

## 可复现入口与版本

Git HEAD：`40542017b67da64916caa342f77213570c0f45e4`。工作区开始时已有修改，本轮没有提交、重置、归档或清理无关文件。HEAD 不能单独复现脏工作区；需保留 baseline-manifest.json 对应的精确源码。该清单记录当前 Git 状态、源码 SHA-256 和报告 SHA-256。

以下命令在项目根目录运行，输出必须选择不存在的新目录。需要当前 Python 依赖和已构建前端；Web 运行器要求两个端口空闲，拒绝占用时抢占。

```powershell
$python = 'C:\Users\Leezx\AppData\Local\Programs\Python\Python312\python.exe'
$node = 'C:\Users\Leezx\.cache\codex-runtimes\codex-primary-runtime\dependencies\node\bin\node.exe'
& $python tools/evaluation/run_trusted_repair_tests.py tests/test_trusted_task_continuity.py tests/test_proof_queue_control.py tests/test_proof_queue_process_control.py tests/test_dsl_semantic_boundaries.py tests/test_session_key_consistency.py tests/test_property_ast.py tests/test_resumable_proofs.py tests/test_workflow_projection.py tests/test_proof_summary_uniqueness.py -q
& $python tools/evaluation/verify_trusted_frontend.py --node $node --output artifacts/trusted-workflow-repair-20260906/frontend-reproduction.json
& $python tools/evaluation/verify_trusted_semantic_repairs.py --output artifacts/trusted-workflow-repair-20260906/real-reproduction
& $python tools/evaluation/verify_trusted_web_chain.py --node $node --output artifacts/trusted-workflow-repair-20260906/web-reproduction
```

完整 434 项回归的测试模块集合保存在 final-regression.xml，以上是精简复现入口，不冒称同一测试规模。验证脚本有 oracle 读取拒绝钩子，并限定使用本轮独立目录；未扫描隐藏答案或历史目录。

## 剩余义务与停止条件

仍需受信任务注册、独立保真审核、旧适配 fixture 迁移和日常服务配置验收。未完成任意自然语言的语义保真证明、完整 Python→Tamarin/Lean refinement、分布式队列证明或所有妥协模型支持。符号模型的结果不等于标准合规、计算安全或实现安全认证。

小规模消融的前置条件仅部分满足：有可复现的隔离接口基线，但真实任务/审核根、待迁移适配测试及实际 LLM 接入验证仍需落实。不能据此直接开展并声称具备严格有效的自动生成能力比较。本轮停止于这份明确边界的交付，不启动实验、训练或扩库。
