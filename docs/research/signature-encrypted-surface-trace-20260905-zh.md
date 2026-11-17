# 签名与加密嵌套：实际编译轨迹的有限检查

日期：2026-09-05。开发回归；完整目标仍未完成，认证未解锁。

## 本轮定位与修复

上一阶段仅纯签名共享轨迹得到检查。本轮对已有 `sign_then_encrypt` 和
`encrypt_then_sign` 手写开发输入直接运行实际编译器和 Lean 导出器，首先复现
`finite surface variable ... is not grounded`：发送方的接收公钥变量没有从先前
`SetupLtk` 规则产生的持久公钥事实中绑定。不能用任意公钥常量绕过该缺口。

- `src/sylph_tr/verification/lean_block_export.py`：按规则顺序收集已落地的持久结论，
  对后续持久前提进行构造项匹配；只有候选替换一致才绑定，保留 owner、实际 `pk`
  构造及密钥原子，并输出 `persistent_grounding` 来源位置。最终是否可执行仍由
  Lean 实际 fact-pool 运行检查，而非由 Python 自报成功。
- `formal/experimental/TamarinSurfaceTrace.lean`：为既有窄化等式检查器增加可选
  `aenc/adec` 符号。匹配私钥可解密，错误密钥保留未化简项；签名构造不能冒充解密。
- `formal/experimental/TamarinSurfaceTraceTests.lean`：检查两种嵌套、错误密钥、
  普通签名不可解密、密文签名不可被当成明文签名。
- `formal/experimental/TamarinSurfaceStateBridgeTests.lean`：策略初始化改为命名字段，
  保留旧签名测试语义。
- `tests/test_encrypted_surface_trace.py`：核对实际密文树和注册密钥来源，并调用
  真实 Lean 编译产物验证完整有限轨迹；修改实际接收规则的解密密钥后，检查运行结果为 `none`。

按照测试驱动流程，首次两项导出测试因公钥未绑定失败；增加解密字段前，Lean 正例也失败。
第一次集成测试另遇 Windows stdout 编码问题：子进程输出中文路径使用本地编码，而父进程按
UTF-8 解码。此次只显式设置子进程 `PYTHONIOENCODING=utf-8`，没有吞掉解码错误或放松断言。

## 新鲜验证结果

最终专项命令（项目根目录，`PYTHONPATH=src`）：

```powershell
python -m pytest tests/test_encrypted_surface_trace.py -q --junitxml=artifacts/encrypted-surface-trace-20260905-utf8.xml
```

结果：**4 passed，72.75 秒**，无跳过、失败或警告。它们是两个开发样例各自的导出检查和
Lean 集成检查，不是四个独立协议生成任务。

| 输入 | 本轮证据目录 | 实际共享轨迹 | 错误解密密钥 |
|---|---|---|---|
| sign_then_encrypt | `artifacts/lean-bridge-vor4fmh7/` | 5 条规则、9 步，Witness 返回 0 | 修改接收规则后运行得到 none，Lean 返回 0 |
| encrypt_then_sign | `artifacts/lean-bridge-64edxw0_/` | 5 条规则、9 步，Witness 返回 0 | 修改接收规则后运行得到 none，Lean 返回 0 |

两个目录各自重新构建 13 个模块、运行 12 组 Lean 测试，返回码均为 0；不是复用旧缓存输出。
`WrongDecryptionKey.lean` 保留在各自 `0/` 目录，退出码断言记录在上述 JUnit 测试结果中。
本专项未启用 runner 的全部既有结构 mutation 控制；不能把旧的 46 项计数归给这两个目录。
第一次编码故障的 JUnit 保留为 `artifacts/encrypted-surface-trace-20260905.xml`（2 passed、2 failed），
未覆盖为成功结果。

旧加密、状态和机器段回归命令（同样设置 `PYTHONPATH=src`）：

```powershell
python -m pytest tests/test_semantic_asymmetric_encryption.py tests/test_surface_state_bridge_export.py tests/test_lean_machine_segments.py -q --junitxml=artifacts/encrypted-surface-regression-20260905.xml
```

结果：**40 passed，225.15 秒**，无失败或跳过。本回归与上述 4 项专项为两次独立命令；
没有据此宣称 44 个独立协议或生成成功率。`git diff --check` 通过，新改的 Trace 与测试文件
未发现 `sorry`、`admit` 或自定义 `axiom`，`formal/experimental` 未留下 `.olean`。

新增定理 `normalize_matching_decryption` 和 `normalize_wrong_decryption_stuck` 的
`#print axioms` 均仅列 `propext`。前提包含指定加解密符号、加解密符号不同、解密符号非签名符号，
错误密钥定理额外要求密钥不同。这是本项目有限构造项解释器的定理，不是引用 Tamarin 的定理。

## 未完成义务（不得省略）

1. 两个输出的 `surface_signature_bridge.status` 仍是 `unsupported`，诊断为
   `finite signature bridge requires exactly one canonical signature output`。
   `candidate_surface_signature_bridge_checked=false`、
   `candidate_surface_state_bridge_checked=false`。原始表层轨迹能执行，不代表加密项已经进入
   类型化签名/状态投影对应证明；下一步应扩展带逆向还原检查的加密项投影与实际嵌套数据依赖。
2. 本轮没有调用 Tamarin 或 LLM（两项计数均为 0）。这些 Lean 运行不是官方 Tamarin 攻击轨迹，
   也没有重新执行 Rule Seal、可执行性或安全引理搜索。旧 Tamarin 结果只对其原模型哈希负责。
3. Python 的持久事实匹配和导出器未获得通用 refinement 证明；当前 Lean 对实际导出项作有限检查。
   全局新鲜性、完整等式合一、无界攻击者、官方 MSR 语义和源需求保真仍未闭合。
4. `full_refinement_proved=false`、`certification_unlocked=false`。未签发证书、未读取盲测答案、
   未修改冻结预算，未开展新协议公平生成实验。生成成功率提升：**尚未验证**。

方法依据延续本地资料包 L2 的候选检查、L5 的状态与轨迹关系、L6 的来源合同、L7 的密码语义边界；
这些文献只提供方法参考，其前提和定理不自动转移至本实现。

## 身份与复现边界

Git HEAD：`40542017b67da64916caa342f77213570c0f45e4`；工作区有既存修改和未跟踪文件，未提交或清理。
实际 Lean 为 `D:/Lean4/lean/bin/lean.exe`；版本、二进制和复制源码 SHA256 记录在各目录 `summary.json`。

本轮 SHA256：

| 文件 | SHA256 |
|---|---|
| TamarinSurfaceTrace.lean | `7a8b82910733c570d47445cdd20d42d7423718fcd9b6b3ef511b8ae8f9aacc68` |
| TamarinSurfaceTraceTests.lean | `b520d813f53b943a755d5097e3284abb91cc9882564856fe13d48a6378dd24ac` |
| lean_block_export.py | `18b67a42b527a5ae3d384dfeff39f5e799b4b5114da4c45cc44f4f561f1bc59d` |
| test_encrypted_surface_trace.py | `759627771f1f0b1dfee3dc1532e4fbcceaaf686653b099e179e5c3e39cc57233` |
| 专项最终 JUnit | `836bd3caea5d85b39fa89135edbf4f42df4a2031d5abc25d21d5ec8f11d3a600` |

这些条目绑定列出的开发证据，不等于完整已发布 artifact 清单。
