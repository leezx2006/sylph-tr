# 独立 MAC／显式比较核对与历史证据审计

日期：2026-09-04。完整签名链路改造仍进行中；本轮是编译校验回归，不是新协议生成实验。

## 主链修改

上一轮已修复所有实际 Eq 事件触发 Equality restriction 的后端条件。本轮继续检查其覆盖面：
独立产物检查此前只覆盖签名、加解密、元组和公钥操作；纯 MAC 与显式字段比较不会进入该检查。

现在由**源计划的操作种类**决定启用检查，不依赖编译器附带的实验功能标签。
`CHECKED_OPERATION_KINDS` 由同一个检查模块提供给主链，避免两份白名单不同步。
没有新增并行生成器，没有改变源协议的比较内容，也没有给 MAC 源协议添加签名。

新增核对：

- compute_mac 的实际消息输入与精确共享密钥；
- verify_mac 重新计算的 MAC、收到的 MAC 与重算结果的 Eq 校验；
- 验证成功标记的真实 let-binding；
- 共享密钥事实携带的全部 owner、持久性和密钥变量；
- compare_bound_field 的真实左右操作数及其 Eq 事件。

检查报告版本 1.2。所有检查产物继续保存完整输入与模型，检查失败发生在 Tamarin 调用之前。
这是现有操作的防御性核对，不是新增的形式认证权力；checker 的 refinement_proved 仍为 false。

## 测试与真实 Tamarin

按测试先行增加 7 个测试，最初全部失败：2 个正例暴露“没有实际检查任何操作”，
5 个主链故障负例暴露篡改 MAC 输入、删除 MAC 校验、变更共享密钥 owner、伪造成功标记、删除显式比较均未被新 gate 覆盖。
修复后专项及主链相关测试 38 passed。最终 23 个组件测试文件共 477 passed、5 subtests passed，190.40 秒。
JUnit 共 482 个 testcase，0 failures、0 errors、0 skipped：
[mac-comparison-regression-20260904.xml](../../artifacts/mac-comparison-regression-20260904.xml)。未声称运行了全仓库全部测试。

真实输出：[mac-compare-o_5hzuqc](../../artifacts/mac-compare-o_5hzuqc/summary.json)。

| 开发模型 | 可执行性 | 原安全目标 | 限制保留时的非法输入探针 | 仅删除 Equality 后 |
|---|---|---|---|---|
| 共享密钥 MAC 挑战响应 | verified | 注入认证 verified | 拒绝公开非法 MAC：verified | falsified |
| 相同公开身份比较 | verified | 公开发送的秘密：falsified | 未添加探针 | 未添加故障模型 |
| 不同公开身份比较 | falsified | 公开发送的秘密：falsified | 不等比较不可发生：verified | falsified |

比较样例故意公开发送被标记为秘密的值，因此其保密性失败是预期负控；不是一个被认证的安全协议。
不等常量比较会阻止接收步骤，故其完整可执行性失败也必须保留。
MAC 样例复用既有挑战响应结构，手工将签名操作替换为共享密钥 MAC；它不计作 LLM 自主生成成果。

三个主链模型完成 8 个非缓存 Rule Seal 和全部完整静态检查。
六个原引理加四个独立探针，共 10 项调用：5 verified、5 falsified；均退出码 0、证明输出未截断。
已重新从 stdout/stderr 按唯一目标引理分类，核对模型哈希，直接用保存的输入重放三个 checker 报告。
每对探针模型确认只相差删除同一条 Equality restriction，没有其他文字修改。
accepted 和 semantic_fidelity_passed 均为 false，没有独立保真审阅或新增签证。
本轮没有 LLM 调用、没有读 blind-oracle、没有变更冻结实验或历史输出。

## 旧证据审计：不能混同完整模型与 Rule Seal

仅检查已用于开发、且旧阶段报告明确引用的两个输出目录，不扫描隐藏参考库。
`p2-final-_vhdndks` 中两个纯加密完整模型缺少 Equality；`fm2-vdsd50zz` 中四份完整模型／复审副本也缺少它。
共六份完整模型副本，只有两个不同哈希：

| 历史完整模型 | SHA256 | 受影响含义 |
|---|---|---|
| encrypted_only／正确固定模型 | bf37dff40366363a4ccfcf8f80184116e8ef543ba1ce3d48fd9812b01b8831b9 | Eq 事件未作为成功解密检查生效 |
| plaintext_leak／泄漏固定模型及两次复审 | e2038fca4804757fcd2a22c3a78fe5e2bca1db2aec58554160b7ee8fc6fad24d | 同一缺陷；旧泄漏攻击仍是旧模型上的实际结果 |

扫描也命中部分 Rule Seal 前缀文件，但它们用于规则良构检查，不是完整安全模型，
因此**不把前缀缺少全局限制直接算成完整模型的安全漏洞**。
P2 两个签名加密嵌套完整模型已有 Equality，没有据此判为同一缺陷。

本轮不覆盖历史结果，不把新模型的证明倒填到旧哈希。纯加密修复后的新证据参见
[上一阶段真实对照](signature-crypto-compilation-check-20260904-zh.md)。
本次是定向审计，不声称已经清查所有历史矩阵、认证样本或协议族；其他可能受影响的历史产物仍待审查。

## 理论边界和复现

依据既有资料包技术路线 §5、§6 的独立检查器和源操作保持要求。
未新增 Lean 定理，不把有限密码项／事件编码的已证结论解释为本轮 Python 代码的完整 refinement。
仍需证明实际源／目标状态、等式理论、额外绑定／限制、事件时间与完整轨迹的对应。
只保留必要 guard 不能证明不存在擅加的 guard；完整规则对应和诚实行为保持仍是后续义务。
**生成成功率及陌生协议泛化提升尚未验证。**

```powershell
$env:PYTHONPATH='src;tests'
$env:PYTHONIOENCODING='utf-8'
python -m pytest tests/test_mac_comparison_compilation.py tests/test_event_compilation_check.py tests/test_semantic_action_pipeline.py -q --tb=short
python tools/evaluation/run_mac_comparison_development.py
```

现有 Tamarin 1.12.0、Maude 3.2.1、Python 3.12.3；规则／静态时限 60 秒、单引理 180 秒、derivation 59 秒。
工具二进制与上一阶段同路径；本轮未安装或改动工具。Tamarin 仍自报包含未提交修改，不能称为干净发布构建。
Git HEAD 40542017b67da64916caa342f77213570c0f45e4，工作区有用户原有未提交修改，未提交或清理。

| 本轮实现 | SHA256 |
|---|---|
| src/sylph_tr/verification/event_compilation.py | 2dee1c1add530f17d781218f1c7c2f328ba67c1ec7a819fd2864109aeb720cd7 |
| src/sylph_tr/benchmark/semantic_action_pipeline.py | d1af726704f3ac809c9313aff706aa4b6aaf440946fdb4f1e4902b954c1d7de4 |
| tests/test_mac_comparison_compilation.py | c7f696ec79a80598024e1cdc9820f366f7c6de41fa05f329a172fd099ff4bc7c |
| tools/evaluation/run_mac_comparison_development.py | 449e0e6a7d273dc4df6cd80845ca9407a363a57eaa1fda97193083ab99df2050 |

下一步仍须向具体源／目标规则语义与证明推进，不能用继续累加检查器测试替代完整 refinement。
显式 holes、隔离 RAG 修复和公平 LLM 生成实验仍在完整目标内，尚未全部完成。
