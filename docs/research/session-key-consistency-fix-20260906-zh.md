# 会话密钥一致性编译修复与验证

状态：**密钥一致性缺陷已修复且完成真实 Tamarin 对照验证**。工作开始于 2026-09-05，报告整理于 2026-09-06。产物保留在 `artifacts/key-consistency-fix-20260905/`。

这不是全项目修复报告，也不是 LLM 生成能力实验。本轮不扩库、不调用 LLM、不读取 blind-oracle.json，不修改历史模型、实验结果、证明缓存或证书，不提交 Git。

## 根因与修正语义

旧的 `session_key_consistency` 在需求层漏过了 Running/Commit 和字段对应关系检查；底层按普通事件对应编译。两端事件分别携带 Ka、Kb 时，会生成下面的弱条件：

```text
All kb #j. Commit(kb)@j ==> Ex ka #i. Running(ka)@i & i<j
```

它不要求 `ka = kb`。上一轮审查已有真实反例：编译器引理 verified，独立加入密钥相等的参考引理 falsified。

本次复用唯一的事件对应 FormulaAST 构造器，以双方明确声明的字段映射生成同一组逻辑绑定变量。现在的语义是：

```text
All a b ctx k #j.
  Commit(a,b,ctx,k)@j
  ==> Ex #i. Running(a,b,ctx,k)@i & i<j
```

等价的独立参考形式在见证侧量化另一变量，再显式约束 `ka = kb`。字段顺序可以不同，但必须由明确的对应关系描述，不能按位置猜测。

**只改变性质模式的逻辑绑定，不改变生成规则的实际事件参数、密钥来源或状态。** 没有给协议插入密钥相等的 restriction，没有把独立密钥重命名为同一密钥，也没有删除负例中的攻击。

## 生产代码修改

1. `src/sylph_tr/generation/semantic_action_plan.py`
   - 将密钥一致性纳入 Running/Commit 事件校验。
   - 两个事件都必须携带 SessionKey 类型的观察值。
   - 不同本地字段必须显式给出 argument_correspondence。
   - 沿用类型一致、一对一、覆盖全部事件参数的映射检查，避免只配对密钥、漏掉已声明的身份/会话上下文。
   - 复用原有的性质 AST 绑定投影，保留真实规则中的 Ka/Kb。
2. `src/sylph_tr/generation/protocol_dsl.py`
   - 为该性质增加失败关闭校验，直接调用 DSL 编译也不能退回弱公式。
   - 必须恰好有两个事件模式，覆盖完整事件签名，并具有真正的 session_key 类型参数。
   - 所有密钥和上下文字段必须在两侧使用对应的逻辑绑定；检查模式类型与实际事件槽位类型。
   - 当前仅接受扁平变量/常量模式；嵌套模式和未实现的密钥一致性妥协例外明确拒绝，不静默忽略。
3. `src/sylph_tr/generation/requirement_semantic_plan.py`
   - 允许密钥一致性使用 received_agreement_fields，经同一需求校验器检查后形成显式本地观察值映射。

未修改其他性质的编译规则，未处理审查报告中的重试、自然语言入口、队列暂停和通用认证妥协例外缺陷。

## 测试先行与回归

新增 `tests/test_session_key_consistency.py`。按照先复现、后修复、完成前验证的流程执行：

| 阶段 | 结果 | 证据 |
| --- | --- | --- |
| 初始 20 项专项，修改前 | 15 失败、5 通过 | `red.xml` |
| 最小修复后 | 20 通过 | `green-first.xml` |
| 高层本地密钥映射支持，修改前 | 1 失败 | `red-requirement-plan.xml` |
| 最终专项 | 28 通过 | `green-final.xml` |
| 编译、需求、性质和流水线相关回归 | 235 通过，另 3 个 subtest 通过 | `compiler-pipeline-regression.xml` |

28 项专项已包含在 235 项回归中，不能相加当作独立测试。覆盖缺少事件、没有密钥、类型错误、映射缺失/重复、上下文漏配、底层 DSL 弱化、字段顺序不同，以及 a/a2、a2/a22、i/j 等名称边界；同时检查原始输入和实际规则参数不被改写、编译结果确定。

测试开发期间，一个正例最初使用了当前 IR 不允许的 fresh_value(SessionKey)，得到 `type.not_fresh`。已将夹具改为“使用初始化密钥，再通过签名上下文传递”的有效输入，未修改生产类型规则。保留 `green-expanded.xml` 中这两项夹具失败记录。

## 真实 Tamarin 对照

复现工具：`tools/evaluation/verify_session_key_consistency_tamarin.py`。

有效运行目录：

`artifacts/key-consistency-fix-20260905/real-20260905T145227Z-50c807e8/`

使用现有 Tamarin 1.12.0 / Maude 3.2.1；每次上限 60 秒，输出捕获上限 1,000,000；4 次完整良构检查、12 次逐引理证明，均为本轮新进程，无证明缓存复用。每次成功判定检查退出码、输出状态、未截断输出、目标结果及模型哈希稳定性。运行前后工具链和相关源码指纹一致。

| 独立测试模型 | 良构 | 可执行性 | 编译器密钥一致性 | 独立手写参考公式 |
| --- | --- | --- | --- | --- |
| 两端独立生成的 Ka/Kb | passed | verified | falsified | falsified |
| 同一密钥经签名上下文传递 | passed | verified | verified | verified |
| 完成事件记录错误对端 | passed | verified | falsified | falsified |
| 完成事件记录错误会话上下文 | passed | verified | falsified | falsified |

所有调用退出码为 0，没有 timeout 或 unknown。四个模型均有执行见证，排除了“不发生完成事件”导致的空洞正例。负例得到 falsified 表示测试符合预期，**不表示负例协议安全通过**。

独立参考公式直接手写，不调用被测编译器构造。每个变体保存输入、实际执行 DSL、编译结果、model.spthy、命令、stdout/stderr、输出哈希、退出码、运行身份和逐引理结果；总表为 `report.json`。

初次运行目录 `real-20260905T145128Z-49691208/` 保留了四项 tool_error：验证脚本误用了旧脚本的无限输出配置，被当前有界运行器拒绝，未启动 Tamarin。修正验证脚本后另建目录重跑；不将这四次失败算成真实证明或成功。

**正例只用于验证一致性公式。它明文传递密钥，不声称保密性、每会话新鲜性、完整密钥交换安全或标准合规。** 错误身份/上下文变体是对事件语义的单点变异，用于检验公式区分能力，不冒充完整协议漏洞 benchmark。

## 扩大回归发现的既有 Web 失败

加入整个 `test_semantic_action_server_adapter.py` 后，结果为 265 通过、22 失败，另有 3 个 subtest 通过，见 `regression-final.xml`。这些失败没有隐藏或修改预期。

为区分是否由本次改动引入，新增诊断工具 `tools/evaluation/compare_key_consistency_adapter_baseline.py`。它在独立测试进程内，精确撤回本轮三个编译文件的改动，保留此前用户的脏工作区修改；不替换磁盘文件、不修改生产进程，也不使用不相符的 Git HEAD 代替修改前基线。

对照目录：`artifacts/key-consistency-fix-20260905/adapter-baseline-5d43d5df/`。

- 修改前：22 项失败。
- 修改后：同样 22 项失败。
- 失败测试名称、错误信息逐项相同。
- 详见 `comparison.json`、`before.xml`、`after.xml` 和原始日志。

因此本轮未观察到新增的适配器回归；不能由此宣称 Web 链路已恢复。既有受信合同、工作流状态与恢复相关失败仍需单独修复。

## 边界与历史证据

- 只保证合同明确列出的密钥/身份/上下文字段被比较。缺少会话信息的合同不会被自动升级为会话唯一性。
- 当前性质是单向、非注入的密钥 agreement；不自动获得双向认证、注入性、密钥确认、前向安全或妥协后的安全保证。
- 新支持的显式字段对应仍沿用现有 refinement/认证阻断，不为得到通过而关闭严格验收。
- 旧的缺少密钥、缺少映射或不能表达明确对应的 session_key_consistency 输入现在会被拒绝。旧弱公式的 verified 不能替代新公式的证明。
- 历史证据保持原样供审计，本轮没有重新签发证书或把旧缓存升级为当前可信证明。
- 本轮未完成整个 Python→Tamarin refinement，也未运行 Lean。上述结论是实现修复及独立机器对照，不是对所有可能输入的全语义正确性定理。
- 未重启生产前后端。收尾时对现有 Web 运行身份的只读请求在 5 秒超时，不能声称现有服务进程已加载新代码；部署状态需要另行确认。

## 复现

在项目根目录使用已有 Python 环境：

```powershell
$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'
$env:PYTHONPATH = (Join-Path (Get-Location) 'src')
python -B -m pytest tests/test_session_key_consistency.py -q
python -B tools/evaluation/verify_session_key_consistency_tamarin.py
python -B tools/evaluation/compare_key_consistency_adapter_baseline.py
```

两个验证工具每次创建新目录，不覆盖旧结果。最后一个工具返回 0 仅表示前后失败集合与错误相同，不表示适配器测试全部通过。

Git HEAD：`40542017b67da64916caa342f77213570c0f45e4`。工作区本来已有大量修改，本轮未清理或提交。实际源码、工具链及输入/输出的哈希以真实运行的 `report.json` 为准。相关生产文件 `git diff --check` 无错误。
