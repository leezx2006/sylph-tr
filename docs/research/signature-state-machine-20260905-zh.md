# 有限密码块与状态池的具体执行对应

日期：2026-09-05。开发形式化证据；不是完整 Python→Tamarin refinement，也不是新协议安全认证。

## 本轮进展

在现有 SignatureBlock 和 SignatureStateFrames 上增加有限状态机，而非另建生产管线。
程序可交替执行密码块、进入角色步骤、保存类型化帧和读取指定状态实例。
成功读取线性帧移除一个实例；成功读取持久帧保留整个池；访问权限由固定策略显式给出。
进入新步骤清空本地 verified 标记，保存历史事件，只有后续合法验签或帧恢复才可重新提供标记。

对应目标文件第六节的具体执行模拟、状态生命周期义务。方法关联资料包 L5 的状态／帧对应研究方向，
但本轮定理来自下述本项目定义与 Lean 证明，不继承 Tamgram 的 MSR soundness 定理。

## 实际文件

- `formal/experimental/SignatureStateMachine.lean`：复用已有密码项、块和帧定义的有限机器及 11 条定理。
- `formal/experimental/SignatureStateMachineTests.lean`：17 个具体执行例子、2 个通用资源定理使用例、11 项公理审计。
- `formal/experimental/SignatureStateMachineNegative.lean`：故意错误的线性实例重复消费命题，须由内核判假。
- `tools/evaluation/run_verified_state_development.py`：原 formal-only 入口增加机器模块及负控，仍关闭认证。
- `tests/test_signature_state_frames.py`：实际调用 Lean、检查执行结果和源码快照哈希，并要求两个负控真正被判假。

生产生成器、编译器、Property AST、认证门及既有实验均未修改。

## 具体语义及已证结论

机器状态包含当前角色、局部密码块状态与帧实例列表。帧头保留 stateId、owner、persistent，
字段布局和单元种类来自已有 Frames 定义。选择以列表下标标识一个实例，不隐含实例唯一性。

| 定理 | 精确范围 |
|---|---|
| selectFrame_map | 映射元素编码与选择指定实例可交换 |
| selectFrame_length | 成功选出一个实例后，剩余长度加一等于原长度 |
| load_linear_length | 任意类型、策略、下标、布局下，成功线性读取恰好减少一个池元素 |
| load_persistent_pool | 任意类型、策略、下标、布局下，成功持久读取保持整个状态池 |
| save_compilation | 编码与保存类型化帧对应，包括失败 |
| load_compilation | 编码与恢复／保留或消耗类型化帧对应，包括失败 |
| step_machine_compilation | 具体 compileOp 翻译的一步执行与编码对应 |
| run_machine_compilation | 任意有限源程序及其编译程序，从对应初态执行，Option 结果精确对应 |
| machine_failure_iff | 上述编码初态及编译程序下，两个执行器失败等价 |
| machine_target_reflected | 上述编译目标执行成功时，存在对应源终态 |
| enterRule_clears_verification | 进入新步骤后任意本地 verified 槽位为 false |

执行对应的核心等式是：

```text
runTargetMachine policy contexts (program.map compileOp) (encodeMachine initial)
  = (runSourceMachine policy contexts program initial).map encodeMachine
```

这由具体函数递归和已有具体块／帧对应证明，不把 desired simulation 当作假设。
成功仍要求实际输入可用、密钥条件和密码检查通过、权限允许、实例存在且帧头／布局匹配。
theorem 中的 success 前提用于刻画成功操作的资源变化，不是未经证明的编译模拟假设。

## 正反例与构建证据

最终独立构建目录：`artifacts/verified-state-cd_5sk22/`，完整命令、stdout、stderr、返回码在 `summary.json`。

- 10 次正向 Lean 调用全部返回 0，无 warning；其中新机器定理 11 条，例子 19 个。
- 公理打印只出现 Lean 标准的 propext、Quot.sound 或无公理依赖；没有 sorryAx 或用户公理。
- 12 份 Lean 源码快照的 SHA-256 全部核对一致；每轮使用新目录构建依赖，不重用旧 olean 作为新证明。
- 新负控：一个线性帧连续读取两次却声称成功，返回 1，明确 `decide` 判命题为 false。
- 原负控：普通公开消息能充当 Verified 单元，返回 1，明确判假。
- 负控不能仅凭任意非零返回码通过，必须包含预期判假诊断。

例子覆盖：两角色验签后保存→换角色→恢复→事件；线性／持久读取；重复读取；不存在的下标；
未授权读写；owner 错位；持久性伪装；布局交换；新步骤清理验证标记；普通消息不能保存为验证单元；
重复值列表仍只消耗选中的一个实例。

测试先行记录：上一阶段新增机器检查先报缺失模块；本轮通用资源使用例先报两条定理缺失；
新增负控结果检查先因 runner 尚未运行它而失败（1 failed，15.08 秒），再补齐执行入口。
中间构建 `verified-state-u1955z3a` 的失败是证明中的 Option bind 尚未展开，使恢复对应重写无法匹配；
最终通过显式展开 bind 修复，未改函数语义、未弱化命题。失败产物保留。

相关 Python 回归：319 passed，0 failed，0 skipped，228.96 秒，进程返回 0。
结果见 `artifacts/state-machine-regression-20260905.xml`；包含实际 Lean 构建与负控集成检查，
不是把 319 个 Python 测试当作 319 个协议成功样本。

## 复现

在项目根目录，使用 PowerShell：

```powershell
$env:PYTHONPATH='src;tests'
$env:PYTHONIOENCODING='utf-8'
& 'C:\Users\Leezx\AppData\Local\Programs\Python\Python312\python.exe' tools/evaluation/run_verified_state_development.py --formal-only
& 'C:\Users\Leezx\AppData\Local\Programs\Python\Python312\python.exe' -m pytest tests/test_signature_state_frames.py -q
```

更广的本轮回归为 20 个文件：test_lean_transcript_blocks、test_transcript_compilation_check、
test_signature_staged_binding、test_lean_state_routes、test_signature_state_frames、test_state_compilation_check、
test_verified_state_provenance、test_semantic_action_plan、test_semantic_action_pipeline、test_requirement_semantic_plan、
test_protocol_document_contract、test_document_contract_runtime、test_semantic_signature_key_identity、
test_sigfox_document_branches、test_key_initialization_policy、test_lean_block_export、test_event_compilation_check、
test_mac_comparison_compilation、test_event_argument_correspondence、test_semantic_asymmetric_encryption。
均位于 tests，后缀 .py；使用 pytest -q，JUnit 输出到上述 XML。

## 版本和哈希

Git HEAD：`40542017b67da64916caa342f77213570c0f45e4`，工作区原有多处修改，未清理、未提交。
Lean 4.33.0，revision `d8b18978322de05a8f3dba51ef03cf5461676c17`。
二进制 SHA-256：`dd86e9b24990b1da425ea4af910f016e4db8f9a25c9ddad27bc6bee3690e677f`。

| 文件 | SHA-256 |
|---|---|
| SignatureStateMachine.lean | 03cdfb614b91de9312df5e2a62b31ab664eebe985e2f81b993dc3425281d6ef8 |
| SignatureStateMachineTests.lean | fe6aac648426a9c611a90497302a0b390283cdb364e3bfefa9f994522c70740c |
| SignatureStateMachineNegative.lean | 92cf5777794ee26d971b730a7e456d8be7631f3cc63a2f6816f0478b14ee6dff |
| run_verified_state_development.py | a1d2f5439ac9dec8562d12c5cd1f5a76a5aff85658348f7a4c6b66c215728065 |
| test_signature_state_frames.py | 119912fa8e2aca84c50cbb67aabbe7f3d37bff42575f48a19763fc3dd781dbb6 |

## 不能据此声称的结论及下一步

1. 这不是完整 Tamarin 多重集重写语义。程序顺序和输入快照显式给定，没有证明攻击者调度、
   网络可推导性、fresh 唯一性、变量替换、同规则原子执行或事件时间点与真实 Tamarin 对应。
2. 状态池允许多个相同帧；线性结论针对一个被选中的实例，不禁止另一条 save 产生新实例，
   不保证同一逻辑会话只能创建一次状态。Header 也没有单独的 session 参数；会话绑定尚需具体字段映射证明。
3. 权限表及 header 是固定程序参数；本轮没有证明其提取忠实于需求，也未证明 stateId→owner 的全局合法表。
   load 校验保存头与请求头完全一致，不代表允许任意 save 头就能认证完整状态协议。
4. 初态可人为带验证标记，类型化帧仍抽象了实际 Tamarin 原始 marker。
   尚未把合法初态、全局产生历史、真实验签／MAC 守卫与状态恢复连成完整来源证明。
5. 实际 Python 编译产物到这些操作序列的完整 refinement 尚未完成。已有离线导出器的状态动作仍是未证边界，
   不因本轮有限机器定理而计入已覆盖操作或解锁 verified_state_transfer。
6. 本轮没有调用 Tamarin 或 LLM，没有新增协议安全结果；生成成功率提升仍是“尚未验证”。

下一步连接实际生成块与状态生产／消费的执行见证，显式处理上述初态、来源、会话和规则原子性义务。
继续复用 canonical workflow；未完成这些义务前，保持 full_refinement_proved=false、certification_unlocked=false。
原完整目标仍在进行中，不能以本报告的有限子集作为项目完成标准。
