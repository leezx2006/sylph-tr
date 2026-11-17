# 实际状态声明到 Lean 的可重放核对

日期：2026-09-05。完整目标继续进行，未解锁认证。

## 连接了什么

上一轮的 SignatureStateFrames 证明覆盖类型化帧，但没有读取实际生成的 State_* 事实。本轮扩展原 `lean_block_export.py` 和原重放工具，不创建另一条生成管线：

1. 源侧从需求状态声明、源动作与每条规则的新鲜值声明提取 owner、stateId、persistent、字段类型／位置和引用类别。
2. 目标侧直接读取实际 codegen_units 中状态前提／结论的事实参数，不从编译器的状态元数据或源侧期望事实抄回。
3. 公开常量、~fresh 变量和普通 bound 变量分别表示为 publicAtom、freshVariable、boundVariable；不再把它们全部压成同一种槽位引用。
4. 输出实际事实的精确路径、原始参数和源／目标两侧声明，保持逐位置审计。初始化状态也记录公开／已有初始化值／Fr 来源的区别。
5. 每条声明生成三项具体等式核对：头部、类型布局、引用形式；另生成基于现有定理的两项类型化保存／恢复对应实例。

类型化保存／恢复实例只针对已提取的布局和任意编码局部状态。它们没有把公开常量实际装入局部槽位，也没有证明实际规则中的变量替换、初始分配、标记生产、权限或状态消费。StateReference 是见证文件中的语法分类，不是新的运行时协议语言。

导出报告版本变为 `sylph-tr.lean-block-export/1.4`。新增 state_declarations、state_declaration_count、state_slots、owner_slots；每条记录的 execution_refinement_proved=false。

状态声明单独计数，不能加入 covered_operation_count。原 create_state／consume_state／read_persistent_state 操作仍在 boundary_operations 中；带状态来源的事件不会借本轮声明核对绕过原有未证明边界。lean_executed 也不会由导出器自行设为 true。

## 测试方法与真实结果

先加入缺少状态声明及重放字段的失败测试，再实现；期间纠正了测试中未先规范化环境及误记 PendingChallenge 字段数量的问题，没有削弱产品要求。

新增专项测试覆盖：

- 正常状态通路、Verified 与普通消息字段，以及生产处 fresh／消费处 bound 的区别。
- 三种初始化来源：公开常量、已有初始化值、新鲜分配。
- 故意让上游检查器返回旧结果，单独篡改实际 owner、布局、引用类别和验证字段；导出器仍读取真实目标变化，而不是将目标重写成源。此 mock 只用于测试，不是生产绕过接口。
- 四种输入的真实 Lean 构建：签名状态传递及三种初始化来源；每条声明分别篡改 owner、字段布局、引用类别，并检查 Lean 因具体等式失配而拒绝，不能把导入或工具异常算成负控成功。

保存模型的重放证据：[lean-bridge-qr_icct2/summary.json](../../artifacts/lean-bridge-qr_icct2/summary.json)。输入来自此前真实 canonical 运行 `verified-state-8_m6m6ai`，未重编译或修改那些历史模型。

| 保存产物 | 局部块 | 已覆盖源操作 | 未证边界操作 | 状态声明 | 状态负控 |
|---|---:|---:|---:|---:|---:|
| signature | 2 | 3 | 13 | 4 | 12/12 拒绝 |
| mac | 1 | 1 | 15 | 4 | 12/12 拒绝 |

两份见证均退出 0；依赖重新构建，无警告、错误或 sorryAx。8 条声明的 24 项具体等式和 16 项类型化传递实例通过，原 3 个局部块的编译／执行核对通过；3 个原操作数负控也被拒绝。本组无导出事件验证守卫，不能把 guard_negative_controls=0 解读为已验证跨规则守卫。

所有见证文件字节哈希与导出报告一致，8 条 actual_fact_path 逐一回查保存输入的原始参数一致。保存模型 SHA256：

- signature：`77088dfe159156fdf1a169b53d2d1d173506a4a4a3a7e17669c16b590737d45a`。
- mac：`cabe9054fa6572d56b156c6a8173dec1befdb6663b766c5cabbd6de77784b4be`。

本轮未新增通用 Lean 定理；使用上轮九条状态帧定理生成具体声明／布局实例。打印的依赖只包含 propext、Quot.sound。MAC 状态字段声明通过不代表 MAC 原语已进入 SignatureBlock 的已证明片段。

最终 17 个相关组件测试文件：**282 passed、0 failed、0 skipped，126.58 秒**，见 [JUnit](../../artifacts/lean-state-routes-regression-20260905.xml)。其中本轮新增 12 项测试。这是组件回归和开发证据重放，不是全仓库测试或公平 LLM 生成实验。

## 修改与复现

- `src/sylph_tr/verification/lean_block_export.py`：独立源／目标声明提取及具体 Lean 见证。
- `tools/evaluation/run_lean_block_bridge.py`：新建状态帧依赖、执行其测试、记录声明检查与逐声明三类负控。
- `tests/test_lean_state_routes.py`。
- 本报告及总状态文档。

对应完整目标的状态 owner／初始化来源保留、类型化编译核对和具体证明证据要求。方法依照本地优化路线中“保留现有 IR、显式语义及具体编译对应”的原则；没有把文献定理直接归于本项目。

仓库根目录执行：

```powershell
$env:PYTHONPATH='src;tests'
$env:PYTHONIOENCODING='utf-8'
& 'C:/Users/Leezx/AppData/Local/Programs/Python/Python312/python.exe' tools/evaluation/run_lean_block_bridge.py --evidence artifacts/verified-state-8_m6m6ai/signature/event-compilation-input.json --evidence artifacts/verified-state-8_m6m6ai/mac/event-compilation-input.json --negative-control
& 'C:/Users/Leezx/AppData/Local/Programs/Python/Python312/python.exe' -m pytest tests/test_lean_state_routes.py tests/test_signature_state_frames.py tests/test_state_compilation_check.py tests/test_verified_state_provenance.py tests/test_semantic_action_plan.py tests/test_semantic_action_pipeline.py tests/test_requirement_semantic_plan.py tests/test_protocol_document_contract.py tests/test_document_contract_runtime.py tests/test_semantic_signature_key_identity.py tests/test_sigfox_document_branches.py tests/test_key_initialization_policy.py tests/test_lean_block_export.py tests/test_event_compilation_check.py tests/test_mac_comparison_compilation.py tests/test_event_argument_correspondence.py tests/test_semantic_asymmetric_encryption.py -q
```

Lean 4.33.0；二进制、Lean 依赖与重放源码哈希保存于 summary。Git HEAD `40542017b67da64916caa342f77213570c0f45e4`，保留既有修改，未清理或提交。

| 源码 | SHA256 |
|---|---|
| lean_block_export.py | `a675070f15d586a6e09136585328966a6a3e67d0698bee8d8b89107e48f3bc19` |
| run_lean_block_bridge.py | `457ff9c46f915b57969758c65fa8727e9f3d49a5d5f18c88c5140e306c7896d2` |
| test_lean_state_routes.py | `0cf9de354ae8447f1d2f0f83321f0e549960ad5692fa2c9ba92f8afa59411113` |

## 尚未完成的核心义务

声明一致不等于执行对应；类型表说一个槽位是 Verified，也不等于实际 Tamarin 中该槽位绑定的原始项具有合法来源。Python 提取器的普遍可靠性、变量和公开常量到运行时值的关系、true／MAC 标记规范化、合法状态生产者、初始化策略、owner/session 隔离、访问权限、并发线性消费和完整 MSR 轨迹仍需证明。

下一步应把合法验证守卫与状态事实生产／消费连接成具体源—目标关系，组合已有来源不变量与状态帧证明，而不是继续把结构等式数量当作完整 refinement。

未改生产成功判定或认证门。未调用 Tamarin／LLM；旧模型证明只作为输入来源，不冒充本轮重新运行。未读取 blind-oracle，未更改冻结实验或预算。**生成成功率提升仍然尚未验证。**
