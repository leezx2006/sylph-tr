# Verified 状态证据伪造：复现、修复与实际验证

日期：2026-09-05。完整目标仍进行中。本轮修复真实生成主链的证据来源漏洞，而非仅扩充离线形式片段。

## 发现的漏洞

原语义动作检查器对 create_state 仅要求字段值在作用域内，但 consume_state／read_persistent_state 会把所有 Verified 类型字段提升为 verified 能力。因此可把未验证的值先写入内部状态，再读取为“已验证证据”。初始化状态也可直接包含未经历验证的 Verified 字段。

三条已复现路径：

1. network：发送角色持有一个未验证的初始值，将它发送给接收者；接收者未经验签就存入 VerifiedPending，下一规则读取后发射 Commit。
2. public：将 verified_auth 声明为公开值，未经验签直接写入状态，读取后提升为验证证据。
3. initial_state：将含 Verified 字段的状态直接声明为 initial，读取即获得验证权限。

三项失败测试都确认旧 elaborator 没有拒绝；修复前还实际编译出了三份模型。不能把“字段类型叫 Verified”“来自内部状态”或“值在作用域内”当作该值确实经过密码学验证的证据。

## 实际修复

`src/sylph_tr/generation/semantic_action_plan.py`：

- 状态写入的每个 Verified 字段必须已在当前 verified 集合中，否则报 capability.unverified_state_write。
- 初始化状态不允许制造 Verified 字段，报 requirement.initial_verified_state；若协议确需外部预验证状态，必须以后建立显式来源机制，当前不静默接受。
- 普通网络接收／公开值／初始知识仍不授予验证能力；真正验签或 MAC 校验后写入、随后恢复状态的路径保留。

`src/sylph_tr/benchmark/semantic_action_pipeline.py`：

- 从真实需求状态字段识别 verified_state_transfer；附加 verified_state_transfer.concrete_refinement_unproved 认证阻断。
- 即使正常模型的 Tamarin 安全与可执行性都通过，也不能绕过尚未完成的实际状态 refinement。

`tests/test_verified_state_provenance.py`：9 项专项测试覆盖三种伪造、两种真实验证、canonical 主链在启动验证器前拒绝，以及未证传递的认证阻断。未修改冻结协议、隐藏 oracle 或实验设计。

该修改对应目标第三至六节的失败关闭、状态生命周期、验证证据与认证边界。沿用本地资料包的显式语义／可追溯编译方法，不以类型标注替代语义证明。

## 真实 Tamarin 对照

修复前的输入、模型与旧检查器快照保存在 [verified-state-dg8jdv8r](../../artifacts/verified-state-dg8jdv8r/summary.json)。旧检查器 SHA256 为 `b9f2570880cde71185a67ee719ebbaa2ca38419ec7b1a7dc33afbd6d1dbd31a5`。

最终实际验证：[verified-state-_smvtsgg](../../artifacts/verified-state-_smvtsgg/summary.json)。

| 模型 | 完整可执行性 | InjectiveAgreement | 解释 |
|---|---|---|---|
| 旧 network 漏洞模型 | verified | falsified | 能运行，但网络形状不能作为验证证据 |
| 旧 public 漏洞模型 | verified | falsified | 能运行，公开标记经状态被错误提升 |
| 旧 initial_state 漏洞模型 | falsified | falsified | 初始化直接触发未认证 Commit；完整指定路径不成立 |
| 正常 signature 状态模型 | verified | verified | 真正验签后保存／读取验证证据 |
| 正常 mac 状态模型 | verified | verified | 真正 MAC 校验后保存／读取验证证据 |

共 10 次目标引理调用：6 verified、4 falsified，无 timeout／unknown／tool_error 被当作成功。两项正常模型经过原 canonical pipeline 的规则 Seal、完整静态检查和性质证明，合计 10 条 Rule Seal。原漏洞模型仅用于反例对照，不计为接受的生成结果。

各目标引理均核对进程退出码 0、唯一目标摘要与实际状态。三项认证反例包含 Tamarin 的 `trace found` 推导输出；未据此声称完成攻击图解析或根因证明。

正常模型 accepted=false、semantic_fidelity_passed=false；专门的 refinement 阻断均已记录。其引理证明只对这些开发模型及固定威胁假设成立，不是独立自然语言保真、计算安全或标准合规认证。

中间运行 verified-state-l_2n2rxt 保留；最终引用的是加入认证阻断后重新运行的 _smvtsgg。新验证器在本轮复核时拒绝全部三份原始漏洞输入，不通过加载旧源码绕过校验。

实际工具：Tamarin 1.12.0、Maude 3.2.1。Tamarin 自报提交 `82780bbaf3328a45f624ddb41e51bf75425f851c`，含未提交修改；不能声称工具树完全干净。

- Tamarin 二进制 SHA256：`9d3fcbaa65aeea244cff5b8074338d129427161cc8b02e5aee72d30ee072acc9`。
- Maude 二进制 SHA256：`9eded3b48756c9a38c130fdf9616d193a4e28e1f118e066f32908353adef7698`。

## 有限来源策略的 Lean 证明

新增 `formal/experimental/VerifiedStateFlow.lean` 与 `VerifiedStateFlowTests.lean`。

模型显式区分：真正验证成功的动作、普通接收、状态保存、状态恢复、进入新规则及受保护事件。初始没有验证能力或已保存帧；只有已验证能力能被保存；普通接收不能增加权限。

四条定理：empty_valid、step_preserves_provenance、run_preserves_provenance、observations_have_origin。最后一条从空状态的完整成功执行推出：每个受保护观察使用的标记都有先前验证动作来源。没有把编译模拟或该不变量作为未经证明的全程假设。7 个正反例包含伪造、错误帧、混入未验证标记及两次状态转存。

实际隔离构建与完整输出：[verified-state-htf12obs](../../artifacts/verified-state-htf12obs/summary.json)。4 条定理和 7 个例子通过，公理仅 propext、Quot.sound，无 sorry／admit／用户公理。Lean 二进制 SHA256 为 `dd86e9b24990b1da425ea4af910f016e4db8f9a25c9ddad27bc6bee3690e677f`。

严格边界：verify 在该模型中代表真正成功的密码检查，不代表任意调用名为 verify 的操作；这个解释与 Python／Tamarin 的完整对应仍待证明。该策略模型没有证明密钥身份、状态 owner/access_roles、线性消费、并发会话或完整 MSR 轨迹。不能将这四条定理解释为整个实现已完成 refinement。它是现有生成链的形式规范，不是另一个生成后端。

## 回归、复现与源码

14 个相关测试文件共 **256 passed、0 failed、0 skipped，55.98 秒**，见 [最终 JUnit](../../artifacts/verified-state-final-regression-20260905.xml)。覆盖动作、主链、需求计划、文档合同、签名身份、Sigfox、初始化、Lean 桥接、事件和加密；不是全仓库实验。

复现（仓库根目录）：

```powershell
$env:PYTHONPATH='src;tests'
$env:PYTHONIOENCODING='utf-8'
& 'C:/Users/Leezx/AppData/Local/Programs/Python/Python312/python.exe' -m pytest tests/test_verified_state_provenance.py tests/test_semantic_action_plan.py tests/test_semantic_action_pipeline.py tests/test_requirement_semantic_plan.py tests/test_protocol_document_contract.py tests/test_document_contract_runtime.py tests/test_semantic_signature_key_identity.py tests/test_sigfox_document_branches.py tests/test_key_initialization_policy.py tests/test_lean_block_export.py tests/test_event_compilation_check.py tests/test_mac_comparison_compilation.py tests/test_event_argument_correspondence.py tests/test_semantic_asymmetric_encryption.py -q
& 'C:/Users/Leezx/AppData/Local/Programs/Python/Python312/python.exe' tools/evaluation/run_verified_state_development.py --formal-only
& 'C:/Users/Leezx/AppData/Local/Programs/Python/Python312/python.exe' tools/evaluation/run_verified_state_development.py --vulnerable-dir artifacts/verified-state-dg8jdv8r
```

修复后的 --capture-only 应当拒绝漏洞输入，不可为重现旧模型而关闭校验。读取既有漏洞快照验证时，脚本会先核对模型哈希并复制到新的独立目录。

Git HEAD `40542017b67da64916caa342f77213570c0f45e4`，保留既有脏工作区，未提交／清理。源码 SHA256：

| 文件 | SHA256 |
|---|---|
| semantic_action_plan.py | `c585aa077580166d04cbd7fef4a4bb7dd07e4f3d4dd2921cf186d226b84aacbb` |
| semantic_action_pipeline.py | `258273e2677f680297771103ae34ba39fcaa065daa8801b9abb3feeca60515f5` |
| test_verified_state_provenance.py | `238234165174a1ea97e71335818acacb3c6260cc784c15f3f1234a93ee50010b` |
| VerifiedStateFlow.lean | `1a81ec3d5f89d9431647bf8c291816ee2a045d1e1ad5c0798f2e2f8314289713` |
| VerifiedStateFlowTests.lean | `cf227f5516b392316bd3563f6abeca753e56e09d63c6d27fcdce4810b168474f` |
| run_verified_state_development.py | `bb3c156d9f0628ca76861b36a0537a10ac98d4df8ae90ab081db6a98bbd33fdb` |

## 未完成与下一步

本轮修复了三条已复现的证据伪造路径，不等于排除了整个仓库的全部保真漏洞。下一步仍须核对实际状态事实的 owner、字段位置、持久性、生产／消费关系，并将有限来源策略连接到具体编译与 MSR 语义。完整规则／轨迹 refinement、自然语言保真、受约束搜索／隔离 RAG 修复及公平生成实验都未完成。

没有调用 LLM、扩大付费预算、修改冻结盲测或宣称成功率提高。**生成泛化提升尚未验证。**
