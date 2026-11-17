# 局部密码块之间的类型化状态帧对应

日期：2026-09-05。完整目标继续进行；这是有限语义证明进展，不是完整 refinement 或新认证。

## 本轮实现

沿用 `SignatureBlock` 已有的 Message／Target、局部消息槽位、verified 槽位、assign、markVerified 和具体块执行语义，新增状态帧保存与恢复，不创建另一条生产生成链。

- Field 区分 message(slot) 与 verified(slot)。
- capture 从实际局部消息槽位读取消息；只有 verified(slot)=true 才允许保存验证标记。
- restore 检查字段位置、类型和长度；恢复普通消息会清除该槽位旧验证标记，恢复验证标记会清除消息槽位。
- Frame 保存稳定的 stateId、owner、persistent 和字段布局；restoreFrame 必须匹配这些声明，不能用调用者角色替换 owner，也不能重解释布局。
- encodeCell 对消息应用已有密码项编码，对内部标记保留类型；encodeFrame 保留头部与布局。

这里的 owner 匹配不是访问授权证明；persistent 匹配不是线性资源消费证明。Header 还没有独立 session 字段，会话值只可能作为消息字段携带，尚未证明会话隔离。

对应原目标阶段二的状态和字段保留、阶段四的具体编译／执行对应；方法延续本地技术路线中的显式语义和确定性编译。没有引用外部论文定理来替代本项目证明。

## 九条已检查定理

1. encodeCell_injective：编码不混同消息与内部验证单元。
2. capture_compilation：保存字段与消息编码交换。
3. restore_compilation：恢复字段与局部状态编码交换。
4. captureFrame_compilation：包含头部／布局的保存对应。
5. restoreFrame_compilation：包含头部／布局检查的恢复对应。
6. capture_failure_iff：编码前后保存失败等价。
7. restore_failure_iff：编码前后恢复失败等价。
8. unverified_capture_rejected：未验证槽位不能作为 verified 字段保存。
9. two_blocks_frame_compilation：任意两段有限的已支持密码指令块，中间经 captureFrame／restoreFrame 传递后，目标结果等于源结果的编码，包括失败结果。

第九条直接使用既有具体块编译定理和本轮状态帧定理，不把待证编译模拟关系作为假设传入。它不假设两个块一定成功，也不要求消息字段已知；缺失数据或失败校验仍会失败。

全部定理的依赖审计只出现 Lean 基础公理 propext、Quot.sound；没有 sorry、admit、自定义公理或 sorryAx。

## 新证据与测试

正式保存的本轮构建证据：[verified-state-0x_2lyo2/summary.json](../../artifacts/verified-state-0x_2lyo2/summary.json)。

- 从源码新建隔离依赖目录；8 个 Lean 编译／测试调用均退出 0，无警告或错误。
- 新模块 16 个 example 通过，涵盖消息伪装验证字段、反向类型混用、长度不匹配、覆盖清除、错误 owner／stateId／持久性／布局，以及“真实验签→保存→新局部状态恢复→检查证据并发射事件”的源／目标两侧例子。
- 故意错误的负控命题声称公开消息能被保存为验证证据；Lean 明确判定命题为假，退出 1。不是用导入、语法或工具错误冒充拒绝。
- 9 份保存的 Lean 源码副本哈希已逐一复核，与报告一致。早期失败构建及带证明脚本警告的中间目录保留，不作为最终构建证据。
- 新增 Python 集成测试先观察到正式检查缺少状态帧义务的断言失败，随后接入真实 Lean 运行与负控检查。

最终 16 个组件测试文件：**270 passed、0 failed、0 skipped，62.96 秒**，见 [JUnit](../../artifacts/state-frames-regression-20260905.xml)。没有将单个 Python 集成测试误计为 16 次独立协议实验；这也不是全仓库测试。

本轮未改生产编译器、主链或独立状态检查器，三者源码哈希与上轮相同；未新调用 Tamarin。上一轮真实模型结果保持为历史证据，不能称为本轮重新证明。没有 LLM 调用，也没有新的成功率估计。

## 修改文件与复现

- `formal/experimental/SignatureStateFrames.lean`
- `formal/experimental/SignatureStateFramesTests.lean`
- `formal/experimental/SignatureStateFramesNegative.lean`：故意失败的负控，不能当作待通过的模块批量编译。
- `tools/evaluation/run_verified_state_development.py`：扩展现有 --formal-only 模式，重建依赖、保存检查输出及负控；正式 Tamarin 执行模式未改。
- `tests/test_signature_state_frames.py`
- 本报告及总状态文档。

仓库根目录执行：

```powershell
$env:PYTHONPATH='src;tests'
$env:PYTHONIOENCODING='utf-8'
& 'C:/Users/Leezx/AppData/Local/Programs/Python/Python312/python.exe' tools/evaluation/run_verified_state_development.py --formal-only
& 'C:/Users/Leezx/AppData/Local/Programs/Python/Python312/python.exe' -m pytest tests/test_signature_state_frames.py tests/test_state_compilation_check.py tests/test_verified_state_provenance.py tests/test_semantic_action_plan.py tests/test_semantic_action_pipeline.py tests/test_requirement_semantic_plan.py tests/test_protocol_document_contract.py tests/test_document_contract_runtime.py tests/test_semantic_signature_key_identity.py tests/test_sigfox_document_branches.py tests/test_key_initialization_policy.py tests/test_lean_block_export.py tests/test_event_compilation_check.py tests/test_mac_comparison_compilation.py tests/test_event_argument_correspondence.py tests/test_semantic_asymmetric_encryption.py -q
```

Lean 4.33.0，revision `d8b18978322de05a8f3dba51ef03cf5461676c17`。Git HEAD `40542017b67da64916caa342f77213570c0f45e4`；保留既有脏工作区，未提交、清理或覆盖旧实验。

| 文件 | SHA256 |
|---|---|
| SignatureStateFrames.lean | `94fde8961d35a1a9a6b4578ca645098faebf248f0fa3e8de412ff8827d14b69b` |
| SignatureStateFramesTests.lean | `ba036c9af4e4ed454ceae52e6cc7f984096ad292272211d22d885f8974c3e80d` |
| SignatureStateFramesNegative.lean | `32495094d39bba1fcc0b59510d0abf17b010f412d139c038e9bf3684b1701d01` |
| run_verified_state_development.py | `073fef17347dbcb735320b76db8201f0f7c514b2d01fc897cf80282bf3bbda79` |
| test_signature_state_frames.py | `7d5576eda9e006d9c5bc585200f08769622d009bcd70a184819555a8af62646a` |
| lean.exe | `dd86e9b24990b1da425ea4af910f016e4db8f9a25c9ddad27bc6bee3690e677f` |

## 仍未完成：不能偷换的语义边界

Cell.verified 是类型化内部单元，不是已经证明不可伪造的 Tamarin 原始 true 或 MAC 标记。capture 检查已有局部标记，但不会独立证明任意初始状态的标记来源；restore 接受正确类型的 Frame，也不自动认证该 Frame 的生产者。若允许外部任意提供带 verified 单元的 Frame，仍可恢复出验证标记。因此不得把本轮定理称为完整状态证据不可伪造证明。

后续必须连接真实 State_* 事实／字段提取、验证表达式及 Equality、合法生产者、初始化策略和资源消费语义；再将来源不变量与本轮类型化传递定理组合。实际 Python 提取器、MSR 变量替换、并发／线性消费、访问权限和完整轨迹性质传递仍未证明。

有限块里的事件列表也不等于 Tamarin 同一规则内多个时间点。完整自然语言保真、受约束搜索、隔离 RAG 和修复回归仍属于原目标，不能用本轮九条定理替代。

主链认证门未解除；full_refinement_proved=false、certification_unlocked=false。未读取 blind-oracle，未改变冻结设计或预算。**LLM 生成成功率是否提升：尚未验证。**
