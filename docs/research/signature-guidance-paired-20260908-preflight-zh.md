# 五任务配对测试：采样前阻碍报告

日期：2026-09-08。

## 当前结论

**实验停在正式 LLM 采样前，尚未得到 A/B 生成或修复结果。**

执行附件中的预检时，确认当前冻结合同与“LLM 自主选择步骤”的要求冲突：只改步骤 ID、保持角色与所有操作不变，仍会改变编译性质中的辅助事件名称和来源元数据，继而被统一管线拒绝为 `contract.property_mismatch`。

按照附件“发现必须修改生产代码才能继续的问题，保存证据并暂停”的要求，本轮没有修改生产代码、固定参考步骤名、放宽合同或继续采样。

- 定义范围：5 个生成任务 × 2 组；3 个固定故障 × 2 组。
- 实际 LLM 调用：**0**；付费 API 调用：**0**；26 次外层 LLM 上限未使用。
- T1 的独立锚点对照完成；T2–T5 及 M1–M3 尚未完成支持性预检。
- 不能把未测任务写成 unsupported，也不能报告 0/5 生成成功率。
- 不存在可报告的指导增益、修复成功率或统计显著性。

## 如何复现

新建一个与已跑通设备授权任务同类的人工诊断模型，协议 ID 为 `PairContractPreflight`。结构化需求与动作计划由研究者准备，没有模型参与。

两份计划只存在以下区别：

| 原步骤 ID | 改名后 ID |
| --- | --- |
| Issue | ChallengePhase |
| Authorize | SigningPhase |
| Accept | CompletionPhase |

所有角色、操作、密钥引用、消息、transcript 字段、状态创建/消费及安全事件相同。没有增加或删除协议行为。

两项回归得到 **1 通过、1 失败**：

1. 逐步骤去掉 ID 后内容相同，且注入认证 `formula_ast` 完全相同：通过。
2. 原任务冻结性质应允许候选自行命名步骤：失败，实际返回 `frozen_contract_rejected`，错误码 `contract.property_mismatch`。

失败测试没有被改成宽松断言或隐藏；它保存在独立产物目录，未加入或修改现有生产测试。

## 真实 Tamarin 对照

使用现有 Tamarin 1.12.0 / Maude 3.2.1；各候选独立证明队列，单项门限 60 秒，每条目标一次尝试，无旧缓存复用。

| 对照 | 冻结性质 | 结果 | 执行见证 | 注入认证 |
| --- | --- | --- | --- | --- |
| 原步骤名 | 原固定列表 | 机器证明通过、待保真 | verified | verified |
| 仅改步骤名 | 同一固定列表 | 合同拒绝，未启动 Tamarin | 未执行 | 未执行 |
| 仅改步骤名 | 不传固定列表，仅诊断 | 机器证明通过、待保真 | verified | verified |

第三行只用于定位差异是否来自合同比较，**不是绕过冻结合同后纳入实验**。它不获得严格认证，也不会成为 A/B 成功样本。第一行提供固定性质列表不等于注册了独立受信任务；三行的 `accepted` 均为 false。

两条实际证明目标：`HostDerivedExecutability`、`OneUseUploadAgreement`。短路径对照共 14 次真实分析调用：8 次 Rule Seal、2 次完整良构、4 次新性质证明；四条目标结果均 verified、退出码 0。缓存复用、旧证明保留、旧输出重解析均为 0。

模型 SHA-256：

- 原名：`ae129b425ad5bb598fa9e448a6399e47aa75f96ed900ce0100aeb903c30d660d`
- 改名：`c400cb73a2668ab980f5eee3ec71a28e6c7c7da7df8fef5a53a41584140de5bf`

这不是通用重命名正确性证明，只是一个明确的接口误拒绝反例及真实工具对照。

## 根因

当前链路把不同层次的信息混在同一个冻结性质对象中：

1. `semantic_action_plan.py:3708` 的 `property_event` 将 `producer_transition` 写入事件来源。
2. `semantic_action_plan.py:3757` 用步骤 ID 构造 `HostStepReached_<step_id>`。
3. `semantic_action_plan.py:3767` 用全部候选步骤的标记构造 `HostDerivedExecutability`。
4. 注入认证的逻辑公式虽未改变，其事件对象中的 `producer_transition` 已改变。
5. `semantic_action_pipeline.py:834` 比较整个固定性质列表与本候选编译列表是否完全相等；上述差别导致证明前拒绝。

因此，仅删除可执行性列表中的步骤名比较也不充分；认证事件的来源元数据同样与候选相关。只冻结参考计划的这份具体对象，会把参考实现结构间接变成验收要求。

需要后续单独修复的边界是：

- 固定任务层的业务安全性质和可执行性目标必须独立于候选步骤命名与分组。
- 每个候选的事件来源与模型哈希仍需严格绑定，不能因此丢弃来源证据。
- 自动生成的步骤覆盖引理可作为候选辅助检查，不能替代固定的业务可执行性目标。
- 不应直接删除 `frozen_properties` 比较或对所有来源字段盲目忽略；应在有明确语义的两层对象间进行检查。

该修复未在本轮实施，也没有为本轮小测加入新的成功判定。

## 第一轮诊断的路径失败同样保留

最初证据路径过长，缓存临时文件路径达到 272 个字符，实际发生 `FileNotFoundError`。两个模型当次的 canonical 结果为 `evidence_binding_rejected`，不能计为完整证明成功。

保留原失败目录，随后仅将新的诊断输出改为较短目录 `artifacts/pgpf-0908`。生产代码、计划、目标和单项证明门限未变，没有覆盖原报告。

长路径失败运行记录了 12 次真实分析调用：8 次 Rule Seal、2 次完整良构、2 次执行见证证明；两条见证的原始输出虽 verified，但随后缓存写入失败，原 canonical 成功端点保持 false。它们不能升级为有效认证证据。

原失败汇总只导出了 canonical 中的 10 个调用记录；审计另从两个本轮独立队列取回未进入公开 proof 列表的原始调用，去重后计为 12。**全程累计 26 次 Tamarin 分析调用，不是 26 次 LLM 调用**；工具版本探测不计入分析次数。审计文件保留这个计数口径差异，没有重写失败汇总。

## 调用器与严格验收边界

本轮只读取实际适配器的能力声明，没有调用生成器。`formal_readiness` 仍为 false：硬 token 上限、底层执行模型身份、内部采样上限、可核验公开材料隔离均未得到确认。没有更改该门控。

原方案允许已存在的探索入口，但探索性入口不能解决本次冻结合同误拒绝，所以没有消耗账户额度。

没有创建保真审核者、任务注册信任根或严格证书。诊断证明队列使用现有机制生成本地证据密钥，不是保真签发权限。签名密钥身份及密钥初始化的 concrete refinement 阻碍仍保留。

工具调用机制参考已检查的官方文档：[Codex 非交互模式](https://learn.chatgpt.com/docs/non-interactive-mode)。此引用只支持调用方式，不认证本地能力声明或实验公平性。

## 产物与复现

项目根：`C:\Users\Leezx\Documents\ChatGPT\论文B\sylph-tr-paper-b`。

- `artifacts/signature-guidance-paired-20260908-preflight/experiment-state.json`：待测范围、预算及暂停原因；不是已经冻结完毕的实验。
- 同目录 `test_frozen_step_identity.py`：两个仅步骤名不同的诊断计划及失败测试。
- 同目录 `regression-red/`：1 通过、1 失败的完整日志和源码身份。
- 同目录 `real-validation/`：长路径失败记录，不覆盖、不算成功。
- `artifacts/pgpf-0908/`：真实短路径对照，含输入、固定性质、模型、命令、stdout/stderr、退出码、哈希、源码和工具链身份。
- `artifacts/signature-guidance-paired-20260908-preflight/audit.json`：结果摘要、实际模型、工具输出和源码哈希核对；26 次调用的去重来源。

在项目根运行，输出目录必须新建：

```powershell
python -B tools/evaluation/run_sketch_guidance_checks.py --output artifacts/pg-red-new artifacts/signature-guidance-paired-20260908-preflight/test_frozen_step_identity.py

python -B -u artifacts/signature-guidance-paired-20260908-preflight/reproduce_with_tamarin.py --output artifacts/pg-real-new --codex-cli C:/Users/Leezx/AppData/Local/OpenAI/Codex/bin/8e5b6932251c2c1c/codex.exe
```

第一个命令在当前未修复版本预期退出 1。第二个命令只运行真实 Tamarin；退出 0 表示成功复现阻碍，**不表示配对实验成功**。长目录不适合作为该验证器的输出路径。

Git HEAD：`40542017b67da64916caa342f77213570c0f45e4`，工作区已有修改保留。实际运行源码清单前后一致；没有生产代码修改、Git 提交、清理或历史证据变更。不能仅凭脏工作区的 HEAD 独立复现。

## 停止状态

没有后台 LLM 实验、自动检查或新启动的 Web 服务。本轮完成的是阻碍复现和报告，不是五任务实验。需先获得修复合同层接口的授权，解决后再从未采样的状态准备、冻结并运行 A/B；不能把当前诊断结果混入下一轮生成成功率。
