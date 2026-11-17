# 候选步骤改名的冻结合同误拒绝修复

日期：2026-09-08。范围：修复已复现的 `step_id` 改名误拒绝，不启动配对 LLM 实验。

## 结论与边界

**步骤标识一一改名误拒绝：已修复且经过真实 Tamarin 验证。**

这不是任务合同与候选结构的完整解耦。当前只允许保持目标、事件参数、公式结构、来源对应、执行顺序和覆盖范围的标识一一改名。步骤拆分、合并、不同覆盖结构仍会被拒绝；不能据此宣布五任务自由结构生成实验的所有前置条件已经满足。

本轮没有改写认证公式、降低目标、移除步骤覆盖、建立另一条成功判定路径，也没有给历史证据补签。原始任务性质及其哈希不变，候选自己的性质、模型和证明队列分别绑定。

## 根因与最小修改

旧入口直接比较整个性质列表；旧严格验收直接比较整个 Property AST 文档。候选步骤名同时出现在 `producer_transition`、`HostStepReached_<step_id>` 和自动覆盖引理中，因此单纯改名也被误判为改动任务。

本轮生产修改仅涉及三个模块：

- `src/sylph_tr/benchmark/candidate_property_binding.py`：新增有界比较器。从完整覆盖见证中推导步骤和主机标记的一一映射；只对 Formula AST 的覆盖标记事实节点重命名，不替换字符串、变量或业务事实名。所有剩余内容精确比较。完整文档还必须分别通过 schema、摘要、事件签名和事实映射校验。
- `src/sylph_tr/benchmark/semantic_action_pipeline.py`：证明前验证上述关系，保存 `candidate_property_binding`；证明队列使用**当前候选编译出的性质**，不使用旧名字的冻结公式。`frozen_property_ast_sha256` 仍绑定原任务列表。
- `src/sylph_tr/benchmark/strict_verdict.py`：从两个文档重新计算关系，不能信任自报关系。证明身份、实际模型中的引理、Rule Seal、完整良构、目标集合、受信保真审核及隔离要求继续检查。

映射示例：

```json
{
  "Issue": "ChallengePhase",
  "Authorize": "SigningPhase",
  "Accept": "CompletionPhase"
}
```

关系报告同时保存冻结列表和候选列表的不同 SHA-256，包含确定性的映射和报告摘要。摘要是完整性检查，不是签名权限或正确性证明。

这里比较的是受限的标记符号与来源标识改名关系，不是任意协议轨迹等价，也不是通用 Python→Tamarin refinement。不同模型的安全性仍分别重新证明。

## 修复前后测试证据

所有目录均为本轮新建，测试入口禁止 oracle 文件访问。

| 检查 | 修复前 | 修复后 |
|---|---|---|
| 原诊断回归 | 1 通过、1 失败，`contract.property_mismatch` | 两项通过 |
| 严格验收改名回归 | `needs_revalidation`，未到审核关口 | 单元边界到达 `awaiting_fidelity`，不能直接接受 |
| 最终核心回归 | 不作为整个项目旧版本基线 | 160 个测试、45 个子测试通过，0 失败、0 跳过 |
| 扩展编译器及 Web 回归 | Web 对照：30 通过、22 失败 | 192 通过、3 子测试通过、22 失败 |

最终核心回归覆盖新增绑定测试、原误拒绝测试、canonical pipeline、严格验收、独立入口、配对入口、任务连续性、workflow 投影、证明恢复、Property AST 和证明目标唯一性。

扩展回归中的 22 个失败均来自 `test_semantic_action_server_adapter.py`。用本轮修改前保存的两个入口模块覆盖执行后，**相同的 22 个测试仍然失败，记录的 workflow_error 也一致**。没有修改这些测试的断言。本轮不将它们一概判定为过时测试，也不声称已修复整个 Web 生产链。

新增对抗性检查包括：目标删除、空目标、认证强度或量词变化、公式弱化、事件参数改变、未知生产者、生产者合并、覆盖次序改变、标记伪造、事实映射或类型签名改变、未知 schema、错误摘要、额外字段、业务事件改名、步骤名互换、伪造映射报告、旧队列、旧模型和自报成功。

## 真实 Tamarin

使用现有 WSL 环境：Tamarin **1.12.0**、Maude **3.2.1**，未重新部署。单项外层门限 60 秒，单引理最多一次尝试；可推导性检查有效门限 59 秒，沿用主链配置。

协议是设备对网关的一次性上传授权：挑战与线性待处理状态，签名绑定双方身份、资源、操作、挑战；网关验签并消费状态后完成。输入由研究者编写，**不是 LLM 输出**。

最终独立运行 `artifacts/cfv2-0908/`：

| 模型 | 步骤覆盖可执行性 | 注入认证 OneUseUploadAgreement | 新证明 / 缓存复用 | 严格接受 |
|---|---|---|---|---|
| 原名 | verified | verified | 2 / 0 | false |
| 改名，同一冻结性质 | verified | verified | 2 / 0 | false |

四条引理均退出码 0；共 14 次分析调用：8 次 Rule Seal、2 次完整良构、4 次新证明。队列使用同一个**本轮新建**存储，但模型不同，没有跨模型缓存命中。保留旧证明、旧输出重解析均为 0。

模型实际字节哈希：

- 原名：`ae129b425ad5bb598fa9e448a6399e47aa75f96ed900ce0100aeb903c30d660d`
- 改名：`c400cb73a2668ab980f5eee3ec71a28e6c7c7da7df8fef5a53a41584140de5bf`

将原模型的真实队列放到改名候选上，严格关口返回 `needs_revalidation`，原因是证明报告属于其他任务或模型，两个机器证明端点均不能继承。

这项严格关口对照显式假定测试侧 receipt authority，只检验关口与真实队列的衔接；**不是 HTTP→受信任务注册→独立审核→下载的生产端到端实验**。没有创建任务注册信任根或保真审核者。当前候选仍有签名密钥身份和密钥初始化 concrete refinement 阻碍，且没有独立保真审核，因此严格接受保持 false。

### 第一轮复核失败完整保留

`artifacts/cfv-0908/` 同样完成了 14 次真实分析和四条 verified 引理，但验证脚本复建队列时遗漏主链的 `--derivcheck-timeout=59` 参数，严格证据复核拒绝，汇总 `validation_passed=false`。

只修正新验证脚本的配置传递，没有修改生产检查器。随后使用全新目录和队列执行最终验证。第一轮原始结果没有改写，原脚本版本另存且与该次记录的源码哈希完全一致。

所以**本轮实际累计 28 次 Tamarin 分析调用，8 次新引理证明；不是 28 次 LLM 调用**。LLM 调用为 0。工具版本探测不计入分析调用。第一次失败不能算完整复核成功，也不进入任何生成成功率统计。

## 产物与复现

项目根：`C:\Users\Leezx\Documents\ChatGPT\论文B\sylph-tr-paper-b`。

- `artifacts/cfix-0908/red/`、`red-strict/`：修复前失败证据。
- `artifacts/cfix-0908/baseline/`：本轮修改前的两个现有入口模块。
- `artifacts/cfix-0908/final-core/`：最终 160 个测试及 45 个子测试的回归日志、实际源码哈希、Git 状态。
- `artifacts/cfix-0908/green2/`、`web-baseline/`：扩展回归和历史 Web 失败对照。
- `artifacts/cfix-0908/driver-v1/`：第一轮验证脚本的精确源码存档。
- `artifacts/cfv-0908/`、`artifacts/cfv2-0908/`：两轮独立模型、输入、队列、工具身份、命令、输出、退出码、哈希及结果。
- `artifacts/cfix-0908/audit.json`：模型和结果摘要、原始输出摘要、源码/工具链稳定性、28 次调用计数和历史失败集合核对，审计通过。

复现时使用新的短路径输出目录，不覆盖上述产物：

```powershell
python -B tools/evaluation/run_sketch_guidance_checks.py --output artifacts/cf-new-tests tests/test_candidate_property_binding.py tests/test_semantic_action_pipeline.py tests/test_canonical_strict_authority.py
python -B -u tools/evaluation/verify_candidate_property_binding.py --output artifacts/cf-new-real
```

## 剩余工作与停止状态

1. **尚未完成**：与候选步骤分组无关的任务级业务可执行性目标，以及独立的候选辅助覆盖层。当前改名修复不能代替这项合同设计工作。
2. **尚未完成**：22 项 Web 适配失败的逐项归因与修复。
3. **仍需**：受信保真审核；现有 concrete refinement 证明义务没有因本轮而消失。
4. **未测量**：LLM 生成能力或成功率提升。未启动 26 次调用实验，未修改原实验状态及预算。
5. 本轮检查时 3000、8788 均未监听；未启动或切换服务。因此不能声称日常服务已加载新代码。

Git HEAD：`40542017b67da64916caa342f77213570c0f45e4`。既有 42 个 tracked 修改及 untracked 工作保留，未清理、提交或归档。实际源码身份见运行清单；脏工作区的 HEAD 不能单独复现当前结果。

依照系统性诊断、测试先行、完成前验证流程，先保存两个失败，再修复两个关口，最后以新证明及对抗性证据检查验收。本轮停止于这个有界修复，不扩大为协议库重构或自动实验。
