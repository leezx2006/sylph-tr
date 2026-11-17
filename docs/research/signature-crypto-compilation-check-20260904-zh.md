# 密码计算对应核对与解密 Equality 缺陷修复

日期：2026-09-04。状态：完整改造仍进行中；本轮不是完整编译 refinement 或生成能力实验。

## 发现与修复

上阶段事件检查核对了运行时参数名，却没有核对这些名字对应的实际计算。
故障注入发现：只改签名输入、解密密钥、字段投影或元组顺序，再更新真实模型及哈希，旧检查仍通过。
新检查现已核对七类源操作的实际 let-binding：build_pair、project_pair、derive_public_key、
encrypt_registered、decrypt_owned、sign_registered、verify_registered_signature；另核对所用持久密钥事实的精确身份、owner、
验签／解密／投影的必要 Eq 校验，以及 Eq 对应的唯一规范 Equality 限制。
显式提供的网络公钥还必须有与注册公钥相等的校验，不能仅有 verify 表达式。

此检查仍在原 canonical pipeline 中，不调用 lowering 或 Property AST 生成器。
启用范围扩到 typed_asymmetric_encryption、typed_pair_fields、typed_signature_key_identity 和显式事件字段对应，
不要求协议额外添加认证事件才能获得编译检查。报告版本为 1.1，记录具体已检查的源操作索引和输出引用。
继续保存完整输入、编译产物及失败候选，保留全部实验功能认证阻断。

扩大组件回归后，新检查发现了一个真实后端缺陷：

> 纯加密协议生成 Eq(ciphertext, aenc(recovered, pk(key)))，但未生成 Equality restriction。

原因是旧后端仅在 let-binding 含 signature_verify 或 checked_pair_projection 时生成 Equality。
没有 restriction 的 Eq 只是可观察事件，不会执行相等检查。
现改为检查**最终规则是否实际发射 Eq**，只要存在就生成规范限制。这也涵盖显式比较和 MAC 校验产生的 Eq，
但本轮真实 Tamarin 专项实验针对纯加密和既有 Sigfox 开发模型，没有声称穷尽所有 MAC 协议。
这是恢复原源操作声明的成功校验语义，不是给已有协议另加 nonce、身份字段或安全轮次。

影响边界：旧版“含 Eq 但不含 Equality”的纯加密产物不能继续作为正确解密校验的证据。
其历史 Tamarin 结果仍是对当时模型的结果，不因本次修复自动升级为新模型的证明。
历史文件不覆盖；本轮只重跑下述开发模型，其他受影响旧产物仍需筛查和重跑。

## 测试先行与失败定位

- 先新增 8 个编译故障负例及 1 个无显式事件对应的主链负例：9 failed、10 passed。
- 加入检查后相关 91 项测试通过；较大回归得到 8 failed、460 passed、5 subtests passed，
  失败均来自纯加密固定模型及其恢复／复审路径，新检查拦住缺失 Equality 的真实编译输出。
- 为纯加密与显式泄漏两个源样例增加专门测试：均先因缺失 Equality 失败。
- 修复实际后端触发条件后，专项与固定模型入口 34 passed；完整最终回归结果在下方记录。

中间失败证据保留于 `artifacts/crypto-compilation-regression-20260904.xml`，不删失败、不修改原有成功断言来适配错误模型。

## 真实 Tamarin 实验

纯加密专项：[decrypt-guard-ju5fbqog](../../artifacts/decrypt-guard-ju5fbqog/summary.json)。

| 源模型 | 可执行性 | 保密性 | 拒绝公开非密文输入 | 只删除 Equality 后的同一探针 |
|---|---|---|---|---|
| 仅发送密文 | verified | verified | verified | falsified |
| 显式同时泄漏明文 | verified | falsified | verified | falsified |

探针公式为 `not (Ex y #i. Eq('not_a_ciphertext',y) @ i)`。
每个源模型经原主链 3/3 Rule Seal、完整静态检查和两个原目标验证。
随后分别生成带探针模型、仅删除 Equality 的后端故障模型；保存原模型哈希、故障说明、模型和完整证明输出。
两者文本差异已核对：除删除同一条 restriction 外无其他差异。
故障模型是明确的编译器负控，不是源协议变体的认证样本，也不是修复生成器的输入。

原有四个 Sigfox 观察／错误交付分支也按最终代码重跑：
[event-binding-a_732jii](../../artifacts/event-binding-a_732jii/summary.json)。
每个 4/4 Seal，通过完整静态检查，保持 16 verified、6 falsified 的 22 项引理结果。
正常字段对应成立，错误 nonce 交付失败，弱存在性探针仍成立，原重放攻击保留。
不要把这些引理计数当作独立协议数量。

两个实验合计六个主链模型、22 个非缓存规则 Seal、30 项实际引理调用：21 verified、9 falsified。
全部退出码为 0、证明输出未截断；从 stdout/stderr 重新按唯一目标引理分类，与记录一致。
六份保存的 1.1 编译检查报告已直接用保存输入重放一致；模型实际字节、报告与结果哈希匹配。
所有 accepted 与 semantic_fidelity_passed 均为 false，没有清除具体 refinement 阻断或签发保真证书。

没有 LLM／付费模型调用，没有读 blind-oracle，没有改冻结预算或旧实验设计。
本轮规则与静态预算 60 秒，单引理 180 秒，derivation 门限 59 秒。

## 理论与证据边界

依据资料包技术路线 §5、§6 的独立编译产物核对、操作来源保持及具体语义证明义务；
对应 L2/L6 的方法启发，不把外部论文定理归属于项目。

本轮未新增 Lean 定理，亦未声称之前的有限密码项和事件编码定理证明了新增 Python checker。
当前是对选定操作的结构化 translation validation，不是完整执行语义 refinement。
仍未证明：任意 let 依赖与额外绑定、其他操作、任意额外 restriction、完整状态／妥协规则、
Tamarin 等式理论下的所有轨迹、共享 renderer 和 Python 实现本身的可靠性。
逐条校验必要 Eq 不代表所有额外 Eq 都获准；完整源／目标规则对应仍需继续补齐。
旧抽象定理的模拟关系前提没有被这次检查自动消除。

因此本轮可声称“独立检查捕获了真实缺陷，真实验证确认了修复效果”，
不能声称“完整标准保真、完整 refinement、任意签名协议生成或泛化提升”。
**LLM 生成成功率提升尚未验证。**

## 复现与版本

```powershell
$env:PYTHONPATH='src;tests'
$env:PYTHONIOENCODING='utf-8'
python -m pytest tests/test_event_compilation_check.py tests/test_frozen_document_model_workflow.py -q --tb=short
python tools/evaluation/run_decryption_guard_development.py
python tools/evaluation/run_event_correspondence_development.py
```

完整组件回归沿用上阶段 22 个组件文件：470 passed、5 subtests passed，193.90 秒。
JUnit 记录 475 个 testcase，0 failures、0 errors、0 skipped：
[crypto-compilation-final-regression-20260904.xml](../../artifacts/crypto-compilation-final-regression-20260904.xml)。
不宣称整个仓库测试已全部执行。
Python 3.12.3，现有 WSL Tamarin 1.12.0 / Maude 3.2.1，无重新部署。
Tamarin 自报 revision 82780bbaf3328a45f624ddb41e51bf75425f851c、with uncommitted changes，不能当作干净发布二进制。
本轮重新读取二进制 SHA256：

- Tamarin：9d3fcbaa65aeea244cff5b8074338d129427161cc8b02e5aee72d30ee072acc9
- Maude：9eded3b48756c9a38c130fdf9616d193a4e28e1f118e066f32908353adef7698

Git HEAD 40542017b67da64916caa342f77213570c0f45e4；工作区已有大量未提交修改，本轮未清理、提交或覆盖无关文件。

| 本轮修改 | SHA256 |
|---|---|
| src/sylph_tr/verification/event_compilation.py | b5486ca5e13bd332387da16182751b0c77516b810a93422e8519efb8a332424a |
| src/sylph_tr/benchmark/semantic_action_pipeline.py | b8698c9cf6541879591997ac0b9ccac5b65e45b6ab7604e828317c6b5604d35f |
| src/sylph_tr/generation/protocol_dsl.py | 1efe0e74a7e74449fd57d6f9c107c5ec320ea5fb1f5c595eecf13011aa6556cd |
| tests/test_event_compilation_check.py | b90f0576f769c6a96f88784d0cd17d1502ec0b02514c31baaeeac1a4838338f3 |
| tools/evaluation/run_decryption_guard_development.py | e015c2e55a69c20ef5c706b59627efa76b3a4c1aaa501d913520dc346ff74be8 |

下一步：审计其余显式 Eq 路径及历史受影响产物，继续建立实际项、规则状态与 Lean 有限语义的对应；
受约束搜索、隔离 RAG 修复、独立保真与公平生成实验仍属于完整目标，尚未完成。
