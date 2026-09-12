# 实际状态事实的独立编译检查

日期：2026-09-05。完整目标继续进行中；不解锁认证。

## 修正的缺口

上一阶段修复了源计划中的 Verified 状态证据伪造，但独立编译检查尚未核对真实目标状态。实验性篡改表明：只要重写模型文本并更新哈希，状态 owner、字段顺序、持久性、验证标记、生产／消费规则的改变仍可通过原检查。

本轮在原 `event_compilation.py` 中增加独立状态检查，而不是再建一条生成管线：

- 从源状态声明和 create_state／consume_state／read_persistent_state 构造期望状态事实。
- owner 使用状态声明中的稳定 owner，不使用当前执行角色替代。
- 保留字段位置、公有常量、当前规则新鲜变量及持久性。
- 全部实际规则的 State_* 前提、动作和结论与源清单进行多重集比较；额外生产者、额外消费者、缺失事实、重复事实及未知 State_* 都会被发现。
- 对初始化状态核对完整 SetupState 规则，包括 owner、字段、初始化事件，以及字段来自 Initial 事实、公有常量还是 Fr。
- 期望值不从编译器提供的状态／transition 元数据抄回；仍使用共享渲染器检查实际文本，因此渲染器继续属于可信计算基。

检查报告升为 `sylph-tr.event-compilation-check/1.3`，新增 checked_state_operations 和 checked_initial_states。refinement_proved 继续为 false。

主链即使只含状态操作、没有密码操作或显式字段认证，也会启用这一个检查门。拒绝发生在 Tamarin 调用之前。

实际修改：

1. `src/sylph_tr/verification/event_compilation.py`。
2. `src/sylph_tr/benchmark/semantic_action_pipeline.py`。
3. `tests/test_state_compilation_check.py`。

对应原目标的状态生命周期、owner／会话字段忠实传递、失败关闭与具体编译核对要求。方法延续本地文献包的显式语义／确定性编译路线；未把外部定理直接归于本代码。

## 测试与实际验证

13 项专项测试先失败，随后实现并通过：8 类实际状态篡改，3 种初始化来源，正确状态通路报告以及纯状态主链检查门。修改后的模型均重新渲染并绑定新哈希，不用陈旧哈希制造假拒绝。

最终 15 个相关组件测试文件：**269 passed、0 failed、0 skipped，55.67 秒**。见 [JUnit 报告](../../artifacts/state-compilation-regression-20260905.xml)。不是全仓库测试或 LLM 实验。

真实 canonical workflow 回归：[verified-state-8_m6m6ai](../../artifacts/verified-state-8_m6m6ai/summary.json)。

| 正常开发模型 | 独立核对的状态操作 | 新 Rule Seal | 可执行性 | 认证 |
|---|---:|---:|---|---|
| signature | 4 | 5 | verified | verified |
| mac | 4 | 5 | verified | verified |

10 条 Seal 均 cache_hit=false、accepted=true、退出码 0；两模型完整静态检查通过，4 项目标引理真实 verified。保存输入重新运行独立检查后，与主链检查报告逐项相同；模型文件字节哈希与上一阶段完全一致，没有修改协议来换取通过。

同一工具还重新验证了此前三份漏洞快照：network／public 的完整可执行性通过、认证被反驳；initial_state 的完整可执行性和认证均被反驳。合计该次运行 10 项引理，6 verified、4 falsified。它们用于保持漏洞回归证据，不是本轮新生成的协议，也不计入成功率。

正常模型 accepted=false，保留独立语义保真要求和 verified_state_transfer.concrete_refinement_unproved 阻断。实际 Tamarin 输出为 1.12.0、Maude 3.2.1；工具报告的 Tamarin 工作树含未提交修改，未将其称为干净工具快照。

本轮没有新增 Lean 定理。现有有限状态来源策略证明不等于此 Python 状态提取／比较器或 Tamarin MSR 的完整 refinement，不能由上述单元测试或模型证明替代这项义务。

## 复现与版本

在仓库根目录：

```powershell
$env:PYTHONPATH='src;tests'
$env:PYTHONIOENCODING='utf-8'
& 'C:/Users/Leezx/AppData/Local/Programs/Python/Python312/python.exe' -m pytest tests/test_state_compilation_check.py tests/test_verified_state_provenance.py tests/test_semantic_action_plan.py tests/test_semantic_action_pipeline.py tests/test_requirement_semantic_plan.py tests/test_protocol_document_contract.py tests/test_document_contract_runtime.py tests/test_semantic_signature_key_identity.py tests/test_sigfox_document_branches.py tests/test_key_initialization_policy.py tests/test_lean_block_export.py tests/test_event_compilation_check.py tests/test_mac_comparison_compilation.py tests/test_event_argument_correspondence.py tests/test_semantic_asymmetric_encryption.py -q
& 'C:/Users/Leezx/AppData/Local/Programs/Python/Python312/python.exe' tools/evaluation/run_verified_state_development.py --vulnerable-dir artifacts/verified-state-dg8jdv8r
```

Git HEAD `40542017b67da64916caa342f77213570c0f45e4`，保留用户既有修改，未提交、清理或覆盖历史实验。

| 文件 | SHA256 |
|---|---|
| event_compilation.py | `867b5d15dcba1aaa65c4116aee2e345686fc089d4bb9553eedc989c9998bb3a2` |
| semantic_action_pipeline.py | `da55b1b4f741324c8c55eca4e9de54abf16ddea25d67c71be7302c3622e66dde` |
| test_state_compilation_check.py | `1f71261df620fd68e52e1ad872ca0deea6a4cc217971de06774b8d04d15c0ab1` |

## 未完成义务

这是候选产物的结构化翻译验证，不是所有 Python 执行的普遍正确性证明。还需证明状态字段编码、owner／会话隔离、权限、并发下的线性消费及初始知识来源到实际 MSR 语义的对应。

State_* 清单封闭不代表任意其他事实、额外限制、消息泄漏或任意初始假设都已核对。现有多个局部证明之间的组合、完整轨迹性质传递、自然语言保真、受约束搜索与隔离 RAG 修复仍在原目标范围内，不能以本轮检查替代。

下一步连接状态字段表示与有限状态语义的机器检查，再推进具体规则级对应。未调用 LLM，未读取 blind-oracle，未改变冻结预算或实验。**生成成功率提升尚未验证。**
