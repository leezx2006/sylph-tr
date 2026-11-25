# V12 签名参考攻击者与受限执行连接

本轮代码从实际 SignedChallenge 的完整模型及 V11 参考语法继续连接攻击者推导。
新增结论是**独立签名参考推导到不变的自定义核心的单向覆盖**，以及带该参考输入前提的
自定义规则单步、有限运行覆盖。它没有证明官方 KU/KD 优化实现或官方 MSR 的充分性。
严格验收仍阻断，公开输入仍为未确认草案。

## 定义、方向与前提

`ReferenceIntruderV12.Message` 独立定义 ground signing/pairing 项：公共名、fresh 名、true、
pair、fst、snd、pk、sign、verify。变量及 MAC 不在此载体中。`representation_iff` 证明
其嵌入恰好对应现有核心中 ground 且 signing-only 的项；公共名与 fresh 名用不同构造器区分。
`reify` 的失败不能用默认值获得资格，执行见证检查每一次相关回译相等。

`Equation` 独立定义同余闭包、配对投影及正确消息/密钥下的签名等式。
`normalization_commutes` 与 `equation_iff` 分别证明归约交换和在该载体上与现有 normal-form
相等的双向对应。错误消息或密钥的验签不会归约为 true。该结论不包括 MAC、DH、加密、KDF。

`Derives` 包含已有知识、任意公共名、true、全部参考公开函数构造、等式闭包；配对拆分是
投影构造与等式的推论。它没有“猜测任意 fresh 名”的规则。攻击者自己的 fresh 分配通过
显式状态转移登记，与诚实规则共用 usedNames 账本。`deduction_sound` 对任意有限推导证明：

`Derives K m → DY sourceAlgebra (map embed K) (embed m)`。

`target_deduction_sound` 再连接原有编码核心。没有新增“私钥不可伪造”的假设来替代推导。
原核心含 MAC，因此不能宣称整个载体双向相同；`core_mac_counterexample` 给出可推导但没有
参考项表示的核心项。这不是协议攻击，也不反驳 signing-only 目标上的保守扩张；后者尚未证明。

`SortedSubstitutionV12` 的可执行前提覆盖规则内变量编号与 sort、一致命名映射，以及所有
前提、结论、事件、网络项和守卫中的变量引用。`profile_sorted`、`sorted_substitution`、
`sorted_encoding_commutes`、`normalized_substitution` 连接带类型 ground 替换、编码与归约。
同一个 binder 编号在不同规则可合法重复；它不是会话身份。实际 fresh 唯一性仍来自执行账本。
nat/time 变量不属于本轮协议项替换范围，未以 msg 代替。

## 单步、状态与非空性

`ReferenceExecutionV12.Step` 读取实际解码后的规则清单，要求完整知识可表示、规则实例满足
sort 前提、线性前提按重数匹配、持久前提存在、守卫满足参考等式、输入可由参考攻击者推导，
并检查 fresh 赋值、互异与未使用条件。结果保留实际事件批次、线性剩余、持久事实、输出和 fresh 账本。

`step_covered` 与 `run_covered` 保持同一状态和同一事件序列；`target_run_covered` 通过已有
编码同态连接实际 `probeV4Target`。这些结论对任意有限运行成立，未新增单会话、固定调度或
唯一登记限制。`Step` 的事实匹配、实例化、状态和 fresh 原语仍与自定义核心共享，不能称为
独立官方 MSR 语义。事件批次没有被改排；官方辅助步骤及 K/KU/KD 事件的隐藏尚需单独证明。

实际实例包含所有四条规则的 profile 证明、`actualIntruderRunCoverage`，以及
`actualReferenceInjectiveAgreement0`，后者对参考输入限定运行应用既有认证定理，保持实际公式。
另有 `actualReferenceRun`、`actualReferenceNonempty` 与
`actualReferenceOperationalExecutability`：四步见证检查真实规则、输入来源、状态消费和原执行性公式。
这个特定见证不限制全称定理的运行范围。它与全称认证分别检查，不能互相替代。

## 官方参照及仍未连接的部分

固定 Tamarin 1.12.0 commit `82780bbaf3328a45f624ddb41e51bf75425f851c`。
新增来源位于 `formal/references/tamarin-1.12.0/intruder-v12/manifest.json`，与 V11 引用同一 revision；
保留原许可证、下载 URL、文件字节和摘要。主要定位如下，行号属于该固定副本：

| 参照 | 本轮用途 | 未获得的保证 |
| --- | --- | --- |
| `Theory/Tools/IntruderRules.hs` 54–91、120–148、195–210 | KU/KD/coerce、public、fresh、发送接收、公开构造及析构规则清点 | 优化 KU/KD 系统与参考推导的完备性/可靠性、辅助步骤重排 |
| `Term/LTerm.hs` 155–185、243–274 | sort 层次及公共/fresh 名、不同 sort 变量的区分 | 官方类型解析与所有替换算法实现正确性 |
| `Term/Substitution/SubstVFree.hs` 98–118、144–154 | 同态替换与复合参照 | 官方 let 展开、遮蔽及复合替换到本项目的全连接 |
| `manual/src/005_protocol-specification-rules.md` | MSR、线性/持久事实与局部 let 的说明 | 官方运行对源行为的覆盖及官方公式解释 |

手工转录官方来源到参考数学系统仍属于可信边界，源码引用不是该转录的证明。
签名、配对方程沿用 V11 固定的签名声明与 rewrite 参照，新增来源不改变密码理论。

## 证据管理与兼容性

V6 导出版本升为 1.8，复核报告升为 1.7，清单升为 1.8；旧工件保留但需重建。
新增 `intruder_connection` 默认无证明权威，来源、映射、所有新 Lean/Python 文件进入身份绑定。
CLI `--require-intruder-reference` 要求完整 profile 和必需声明，重新从实际候选构造证明源，
执行真实 Lean、核对逐声明公理和运行回执后，才设置限定的 coverage 标志。
调用者重算摘要、保存 passed、删掉证明或替换参考文件均不能通过复核。

未修改生产攻击者、编译器规则、认证公式、最终保真审核或
`typed_signature_key_identity.concrete_refinement_unproved`。
HTTP/workflow 展示清单但不授予证明权威，篡改清单使来源绑定失败。
取消、timeout、unknown、工具失败与证明编译失败仍不等于成功。

## 可信计算基与后续最小命题

Lean 内核检查以上显式命题及实例，公理审计仅允许既有逻辑基础
`propext`、`Quot.sound`、`Classical.choice`，逐声明列出实际使用项。
未使用 `native_decide`、`#eval` 成功或进程退出码替代证明项。
原始 JSON/静态需求解释、UTF-8/文件到字面量、名称编号提取、Python 绑定与运行适配器、
操作系统/WSL/工具身份和官方源码转录仍受信；已证明表示后面的性质没有验证这些实现。

下一步最小命题：对固定 signing/pairing KU/KD 规则定义独立可达关系，证明 `KU(m)` 可达
能够投影为本轮 `Derives K m`，明确处理 KD→KU、Out→KD、KU→In、fresh、等式归约与辅助动作。
随后才可把官方规则触发连接到本轮 `Step`；必须处理初态、状态多重集、fresh 全局性和事件时间。
反向保守性、官方 restriction/公式解释、实际 Tamarin 结果、用户确认及独立保真仍分别开放。

## 复现

```powershell
$env:PYTHONPATH='src;tests;.local/test-deps'
.venv/Scripts/python.exe -m pytest tests/unit/test_intruder_reference.py tests/integration/test_input_semantics_pipeline.py -q
.venv/Scripts/python.exe tools/testing/run_test_group.py core
.venv/Scripts/python.exe tools/testing/run_test_group.py api
.venv/Scripts/python.exe tools/testing/run_test_group.py search
.venv/Scripts/python.exe tools/reproducibility/reproduce.py formal --lake D:/sylph-tr/tools/environment/lake-wsl.cmd --output <new-formal-report-directory>
.venv/Scripts/python.exe tools/evaluation/check_source_proof_bundle.py <actual-inputs.json> --bundle <bundle> --output <new-check-directory> --require-authentication --require-input-contract --require-full-theory --require-reference-syntax --require-intruder-reference
```

精确运行命令、失败日志、最终冻结和实际结果见本轮 `artifacts/intruder-execution-bridge-*`。
测试替身只用于工程拒绝路径。本轮未运行真实 Tamarin、模型、训练或服务器实验。
