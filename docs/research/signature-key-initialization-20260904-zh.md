# 签名链路：显式长期密钥注册策略

日期：2026-09-04。阶段性交付，完整改造目标仍进行中；不是协议安全认证或生成能力实验。

## 1. 修复了什么

旧上层密钥对象不支持注册次数；旧 DSL 校验还会静默接受、忽略额外的 initialization 字段。
每个 SetupLtk 规则只有 Fr 前提，可为同一固定角色、同一密钥声明多次产生不同密钥。
“固定身份”“长期使用”“只初始化一对密钥”并不是同一个条件。

新增贯通路径：Requirement Plan 的 authentications / encryptions 上可选 key_initialization
→ 私钥声明 initialization → 原有 DSL long_term_keys → 确定性 Tamarin restriction。

- `repeatable`：允许重复注册；省略字段保留原行为。显式 repeatable 与旧模型字节一致，有回归测试。
- `at_most_once`：同一私钥声明、固定 owner 最多发生一次注册。不是必须注册、不支持轮换或逐会话密钥。
- 公钥不独立选择生命周期，继承配对私钥。共享密钥的这个新字段暂不支持，显式拒绝，不能忽略。
- 复用同一 key_pair_id 的关系不能声明冲突策略，包括省略字段所保留的 repeatable 与显式 at_most_once 冲突。
- model_existing 的原有来源合同能检测策略变动；新 Sigfox 解释有独立 variant ID、父输入和新增建模假设，未改旧产物。

编译器只对明确选择生成每个 key ID 独立命名的 UniqueRegistration 限制：

```text
All owner #i #j.
  Registered_key(owner) @ i & Registered_key(owner) @ j ==> #i = #j
```

这属于建模假设，会删除多次注册轨迹，不能包装成系统自行证明的性质，也不能为消除攻击而默认加入。
方法依据为资料包 L5 的状态/轨迹建模边界、L6 的显式契约，以及
[Tamarin 官方 Unique / OnlyOnce 说明](https://tamarin-prover.com/manual/master/book/007_property-specification.html)。
网页是 master 参考，不等于 1.12.0 的形式规格；下面另有锁定实际二进制的对照验证。

## 2. 实际修改

- `src/sylph_tr/generation/requirement_semantic_plan.py`：模型可见字段、输入检查、共享 pair 策略冲突拒绝、私钥参数传递。
- `src/sylph_tr/generation/semantic_action_plan.py`：私钥策略校验、IR/DSL 投影、实验编译入口。
- `src/sylph_tr/generation/protocol_dsl.py`：schema、失败关闭检查、restriction 编译和实验功能报告。
- `src/sylph_tr/benchmark/semantic_action_pipeline.py`：由主机检测新策略，加入 refinement 认证阻断。
- `tests/test_key_initialization_policy.py`：16 个定向测试；另复用原有组件/主链测试。
- `tools/evaluation/run_key_initialization_development.py`：真实验证开发对照，每次建立新目录，不调用 LLM。
- `formal/experimental/KeyRegistration*.lean`：有限注册事件轨迹的具体检查器、证明及测试。

使用系统化排错、测试先行与完成前验证流程。初始 12 项测试按预期失败；新增共享密钥负例亦先确认失败。
实现中的一个公式 AST 字段错误由测试发现并改为现有 renderer 的 operands 接口，未修改公式渲染器。

## 3. 真实 Tamarin 结果

最终本轮运行目录：[key-init-4ovzp1e7](../../artifacts/key-init-4ovzp1e7/summary.json)。
开发脚本退出码 0。单规则 Seal 60 秒、完整静态检查 60 秒、每个引理 180 秒；内部 derivation 门限 59 秒。
无模型调用、无付费调用、无隐藏 oracle、无旧结果缓存替代本轮证明。

| 开发模型 | 可执行性 | 原安全目标 | 注册唯一性独立探针 | 注册可发生探针 |
|---|---|---|---|---|
| 签名挑战 repeatable | verified | 注入认证 verified | falsified | verified |
| 签名挑战 at_most_once | verified | 注入认证 verified | verified | verified |
| Sigfox public_key + 明确单次注册 | verified | 保密性、密文来源 verified；重复接收防护 falsified | 未新增 | 未新增 |
| Sigfox identity + 明确单次注册 | verified | 保密性、密文来源 verified；重复接收防护 falsified | 未新增 | 未新增 |

探针写入独立 registration-probes.spthy，不更改候选原安全目标。它们验证“声明的限制确实起作用且未禁止所有注册”，
不能独立验证自然语言是否允许该限制。两条 Sigfox 解释仍只有一条网络消息，未加入 replay cache、nonce 交互或确认轮次。
密文来源性质不等于完整应用交付身份/字段认证。

所有四个模型均未严格成功：签名挑战缺独立保真证据，新功能还有 refinement 阻断；Sigfox 另有真实安全反例。
四个模型各 4/4 Rule Seal 通过，完整静态检查均 passed、退出码 0；12 个原目标和 4 个独立探针均得到明确 verified/falsified，
退出码均 0，输出未截断，没有 timeout、unknown 或 tool_error。没有把 falsified 计入安全成功。
每个 result.json 保留目标、退出码、stdout/stderr、攻击信息和模型哈希；反例片段不冒充完整时间戳攻击图。
这里验证的是已有 canonical semantic-action 核心，不声称本轮重测了 HTTP/UI 或 LLM 抽取能力。

旧探索目录 key-init-m2soxhn_ 保留。最终目录是在补齐共享密钥拒绝后重新真实运行所得，没有覆盖历史结果。

## 4. Lean 范围与尚未证明的边界

`KeyRegistration.lean` 定义有限注册事件序列：slot 表示某个声明及其固定 owner，不是私钥内容或会话。
可执行 accepts 检查冻结策略；registrationRestriction 是独立 Pairwise 关系；事件位置是序列索引。

本轮 6 条定理：检查器与限制等价、空轨迹允许、单次策略拒绝重复、重复策略允许重复、受限注册的索引唯一性，
以及 accepts 与完整“同一受限 slot 的两个位置必须相等”条件的双向等价。
从具体定义归纳证明，不把编译模拟作为参数。依赖只有 Lean 的 propext / Quot.sound 或空集；无用户公理、sorry、admit。
运行记录：[axioms-and-tests.log](../../artifacts/key-init-lean-fd954d88/axioms-and-tests.log)。

未证明：Python schema/归一化/编译器与该 Lean 函数逐项对应；完整 Tamarin 事实多重集和所有事件到这个投影的对应；
密钥新鲜值、知识状态、会话、妥协和应用事件的完整组合模拟。新策略仍带
`key_initialization.concrete_refinement_unproved`，不能进入已认证路径；旧 Direct 路径默认拒绝该实验限制。
没有重签证书或把这些实验定理加入原正式证书清单。

## 5. 回归与复现

最终广域回归：**437 passed、5 subtests passed，182.41 秒，退出码 0**。
[最终 XML](../../artifacts/key-init-m2soxhn_/regression-final.xml)；该目录是最初开发运行目录，最终 Tamarin 证据在上节的新目录中。
保留先前失败记录 regression.xml：435 passed、5 subtests、1 failed。
失败为 Windows 临时 experiment-state.json 原子替换返回 WinError 5，不是密码学断言；单独原测试立即重跑通过。
原因尚未确定，未擅自改动无关恢复代码，也未把失败记录删除。最终重跑使用不同 XML 文件。

真实开发对照：

```powershell
$env:PYTHONPATH='src;tests'
$env:PYTHONIOENCODING='utf-8'
python tools/evaluation/run_key_initialization_development.py
```

运行前使用项目根目录及已有 Python 3.12.3 环境。脚本自动创建新输出目录。
定向测试：`python -m pytest tests/test_key_initialization_policy.py -q --tb=short`。
全组件命令（在全部代码修改后运行）：

```powershell
python -m pytest tests/test_key_initialization_policy.py tests/test_sigfox_document_branches.py tests/test_semantic_pair_fields.py tests/test_protocol_dsl.py tests/test_semantic_signature_key_identity.py tests/test_frozen_document_model_workflow.py tests/test_document_contract_runtime.py tests/test_protocol_document_contract.py tests/test_canonical_tamarin_resolution.py tests/test_signature_source_admission.py tests/test_semantic_action_server_adapter.py tests/test_signature_goal_llm_adapter.py tests/test_semantic_v3_server_adapter.py tests/test_proof_summary_uniqueness.py tests/test_semantic_action_pipeline.py tests/test_semantic_asymmetric_encryption.py tests/test_requirement_semantic_plan.py tests/test_semantic_action_plan.py tests/test_benchmark_server.py tests/test_signature_public_key.py -q --tb=short --junitxml=artifacts/key-init-m2soxhn_/regression-final.xml
```

Lean 可依照 experimental README 在新构建目录编译与审计。
本轮新模块/测试均退出码 0；不是重跑整个历史正式 Lean 包。`git diff --check` 通过。

## 6. 版本与哈希

Git HEAD `40542017b67da64916caa342f77213570c0f45e4`；工作区已有大量修改/未跟踪文件，本轮未清理或提交。
Tamarin 1.12.0，rev `82780bbaf3328a45f624ddb41e51bf75425f851c`（二进制自报 with uncommitted changes）；Maude 3.2.1。
Lean 4.33.0，rev `d8b18978322de05a8f3dba51ef03cf5461676c17`。版本和哈希本轮读取。

| 文件/工具 | SHA256 |
|---|---|
| semantic_action_plan.py | 7e1d6f283c36d60ef7696b099b173df9c2a7c8b1789fcca28622c3ba0243e4da |
| requirement_semantic_plan.py | 3ce53a5445b5a15dd18b7009abcff077356367955b0917bf12a408b936805d60 |
| protocol_dsl.py | 374112fea80c947ce2ca29e1bb420ca694e5e25d7d96d0320ecc2ac5f48d84ab |
| semantic_action_pipeline.py | 250ee0e6e47dda0c8ac8cbd9edace26c1071909c59a8e869b0f16751e6e27f37 |
| test_key_initialization_policy.py | ce657aa455bfb3a03f59c176aa6e5c9d56346de4117367cfc9f778fbb8aa47a4 |
| run_key_initialization_development.py | ce62ee6eea1981b3828e1e1dcb00d83cf42a747ad0ec2c908ec807a545d91f56 |
| KeyRegistration.lean | f02aed25891bbacc95c4b0ea1f48ae1670c710a30fea78cefe68bd5e4c8ab863 |
| KeyRegistrationTests.lean | f0f6669d98a6c6532cab5232a2f9f4c175617acb181c251fdb134b47eb27616a |
| Tamarin | 9d3fcbaa65aeea244cff5b8074338d129427161cc8b02e5aee72d30ee072acc9 |
| Maude | 9eded3b48756c9a38c130fdf9616d193a4e28e1f118e066f32908353adef7698 |
| Lean | dd86e9b24990b1da425ea4af910f016e4db8f9a25c9ddad27bc6bee3690e677f |

最终模型 SHA256：

| 模型 | SHA256 |
|---|---|
| challenge-repeatable | 42060f833a6edf01a74871911977dafbaa7f0436f63e99a9488bb5faf060fba4 |
| challenge-at_most_once | 5a0293e63dab839eb80bc7eb04ba3e8248de5ec1f5022a3eaab76a57a26ff3c4 |
| sigfox-public_key | a6a36f4b4ffaafb96d6ee0b5e6ec1f26ca3bb032a3bca105ee0ab9f703f926c2 |
| sigfox-identity | d34758704d8f86a48b385a630c672d26af41b2f4fa722739f71d8266fc83dd98 |

## 7. 下一步与不能声称的结论

继续补齐应用交付字段与认证事件的精确对应、独立保真审核、具体源/目标轨迹模拟，随后才推进显式 holes 的受约束组合搜索与隔离 RAG。
本轮只完成一个真实断点，不缩减完整目标。不支持的轮换、共享密钥生命周期、完整标准及计算安全仍不能宣称通过。
没有开展公平的新 LLM 生成实验：**生成成功率或陌生协议泛化提升尚未验证**。
