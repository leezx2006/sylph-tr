# 领域依赖、候选证据与受控执行整改

本次工程改进保留当前 canonical 主链、冻结需求、攻击者、安全目标、用户确认与严格验收。它没有完成通用自然语言到官方 Tamarin 的 refinement，也没有运行真实 LoRA 或真实 Tamarin 协议实验。

## 模块职责

| 职责 | 实际实现 | 兼容方式 |
| --- | --- | --- |
| 语义类型、版本、错误和签名 profile | `domain/semantic_types.py`、`domain/signature_profile.py` | 原生成层路径指向同一模块对象 |
| MSR 类型、状态和纯合同覆盖谓词 | `domain/msr_types.py`、`domain/msr_state.py` | 保留旧类和异常导入身份 |
| schema 与失败分类 | `domain/json_schema.py`、`domain/failure_taxonomy.py` | 保留原公共导出及同一分类对象 |
| 确定性动作编译 | `compiler/semantic_action_compilation.py` | 原动作计划 facade 重导出同一函数 |
| 共用预算、取消和进程资源 | `execution/` | 原预算模块及取消异常仍可导入 |
| 稳定证书、调用证据和候选投影 | `verification/static_certificates.py`、`model_call_evidence.py`、`candidate_projection.py` | 保留原模块别名或工作流重导出 |
| 保真凭据 | `acceptance/semantic_fidelity.py` | 工作流保留兼容重导出 |

需求层和编译层不再导入生成层、运行时或评测层；验收层不再导入运行时。正式架构测试检查这些静态边界，并检查新源码对运行身份的影响。独立检查器仍从实际源计划和实际目标构建义务，没有调用生成器获取预期答案。

此边界不是全系统单向依赖证明。生成层仍组织 schema、搜索和修复公共接口；部分旧验收辅助仍依赖评测模块。HTTP facade 与义务编排仍较大。本轮未直接提高共享任务执行器的并行度；锁、存储、预算及证明资源继续由既有运行时拥有。

## 候选与证据

`candidate_evidence_manifest` 记录实际原文、环境、计划、IR、模型、语义和检查器依赖，以及逐项工件摘要。证明队列的完整引用绑定工具与调用身份；其真实性仍由原队列和严格验收核验。

清单具有 `proof_authority=none`。其中任何引用均不自行授权接受。主链生成新清单，严格验收会重新构建并比较；补交保真时清单随新审核引用更新。旧格式缺少清单不能授权复用，也不会绕过其原有独立验收。缺失证明、unknown、timeout、取消和工具异常继续阻断。

当前依赖策略保守地要求完整重验。修复报告另给出实际修改步骤、操作位置、修改前后摘要及新旧消息/状态依赖并集；该图只解释这些显式静态依赖，不证明未列步骤在全局或跨会话语义上独立。既有证明、保真和执行回执仍全部失效。

## 搜索

实际物化候选可携带仅在内存中存在、读取时复制的编译提案，避免证书入口再次编译。输入发生变化时拒绝旧提案；目标仍重新经过独立 lowering、当前证书检查及最终候选内核。显式宿主编译器替换入口继续执行，不被复用绕过。

这不缓存已通过或可剪枝标志。无效、超时、未知或未获真实内核资格的证书不能剪枝。知识图谱部分枚举上的证书剪枝仍未实现，不宣称搜索完备性。局部成本对照使用真实编译/lowering 和不授权剪枝的轻量端口，不能作为真实模型或整体搜索的效果实验。

## LoRA 资源生命周期

未提供新配置时继续使用 `one_shot`。宿主可显式选择 CPU `resident`，并提供进程内存上限、空闲秒数、排队容量和每进程最多请求数；不接受 HTTP 指定解释器、权重、资源上限或 worker 路径。

同一完整资源身份的请求复用模型；基座、Adapter、运行配置或 worker 源码身份改变时更换进程。Adapter 切换目前也重新加载基座，这是保守边界。每次生成重新构造输入，并显式请求新的 dynamic KV cache，不复用上次 prompt、输出或 KV 状态。

Windows 使用拥有的 Job Object 限制整个 job 的提交内存并回收后代；POSIX 在 worker 执行前设置 `RLIMIT_AS`，限制虚拟地址空间。二者均不是 RSS 精确预算或 GPU 显存限制；CUDA 驻留因未实现显存预算而明确拒绝，一次性 CUDA 入口保留。

队列等待和执行共享剩余时限。等待者取消不会终止其他活跃请求；活跃取消、超时、异常退出、错误 nonce/身份及超量输出会回收拥有的进程。空闲超时、请求数上限和运行时关闭也会回收。状态清单不加载模型，不授予真实推理或验收资格。

失败回执保留实际退出码、受限 stdout 与 64 KiB stderr 尾部，并标记截断。异常退出即使有后代持有管道也立即回收进程组，不能依靠等待管道 EOF 才发现失败。

离线回归包括真实轻量子进程的复用、更换、排队、取消、内存拒绝、异常后代回收，以及 HTTP 到实际 provider/compiler/lowering/严格门槛；模型权重和包检查在这些 HTTP 用例中明确使用替身。

## 形式化连接

新增 `encoded_fact_injective`、`eventAt_encode`、`eventAt_corresponds`、`event_argument_at`。对编码核心的有限轨迹，观察对应保持批次、批内位置、完整事件签名及有序参数，并可反射同位置的源观察。这些是观察引理，不是完整源 DSL 或官方 Tamarin 的轨迹 refinement。

实际实例导出器为公开 Running/Commit 观察输出闭合源/目标证明项和公理打印，并保存观察位置与工件摘要。公开样例保留非空核心执行证据。原有轨迹模拟、登记不变式和条件性质转移均保留；以下义务没有被关闭：

- 完整源 DSL 到执行投影；
- 官方 Tamarin 等式、内置和转移语义；
- 具体认证公式对应；
- 实际 Tamarin 可执行性与安全；
- 独立自然语言保真。

Lean 内核检查的证明项、`#eval` 执行、过程回执与内容摘要分别解释。审核者语义判断、Python 编码/解析及工具执行继续属于明确的可信计算基。

## 复现

从仓库根目录按 `REPRODUCING.md` 配置已安装的依赖和 Lean，再运行：

```powershell
.venv/Scripts/python.exe tools/testing/run_test_group.py check
.venv/Scripts/python.exe tools/testing/run_test_group.py core
.venv/Scripts/python.exe tools/testing/run_test_group.py api
.venv/Scripts/python.exe tools/testing/run_test_group.py search
.venv/Scripts/python.exe tools/reproducibility/reproduce.py formal --lake D:\sylph-tr\tools\environment\lake-wsl.cmd --output .local/reproduce/architecture-formal-NEW
```

每次使用新输出目录。源码、输入及原始日志的本轮身份和结果见对应 `artifacts/architecture-remediation-*/` 报告。历史通过数、历史 LoRA 六例和旧工具结果均不继承到新源码。

本次具体交付及逐项失败/重验见[交付报告](../../artifacts/architecture-remediation-20261018-175501/交付报告.md)和[机器汇总](../../artifacts/architecture-remediation-20261018-175501/验证汇总.json)。统计以这些实际运行记录为准，不将观察引理或离线替身转为真实协议实验成绩。
