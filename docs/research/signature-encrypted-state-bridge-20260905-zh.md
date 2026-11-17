# 加密协议的跨规则状态证据桥

日期：2026-09-05。实验性有限检查；完整目标仍未完成。

## 修复范围

以前的 `markerMatches` 只接受直接签名，实际状态中出现 `verify(adec(...),...)` 时会拒绝。
状态渲染也仅能选择旧签名桥，因此上一轮自动 crypto guard 通过后，状态证据仍未接上。

本轮沿用现有管线修改：

- `TamarinSurfaceStateBridge.lean`：保留 marker 的原始 verify 形状、精确状态消息及指定验证密钥
  检查，再调用已证明可靠的逐规则 guard；消息字段经有限归一化后作精确还原投影。
  裸 `true` 仍不能作为状态里的验签来源，错消息、错密钥、错 owner、错持久性仍拒绝。
- `verified_marker_sound` 已重证：被接受的 marker 仍是针对该状态字段、该密钥的真实原始验签表达式，
  且原有限表层 guard 成立。不是把整个 marker 归一化为 true 后丢弃来源。
  `project_state_header_sound` 仍成立；依赖分别为 `[propext, Quot.sound]` 和 `[propext]`。
- `surface_state_bridge_export.py`：允许选择已知的签名或 crypto guard 标识，拒绝其他标识。
  无 Verified link 时不再生成未使用的 `slot` 绑定。
- `lean_block_export.py`：选择实际已导出的 guard 桥，自动生成状态 checkpoint，并在报告中记录
  `surface_state_bridge.guard_bridge`。
- `run_lean_block_bridge.py`：有可用 guard 与状态声明时，状态桥成为必需检查；失败或缺少检查输出
  不能被 crypto guard 成功掩盖。

## 开发用例与测试驱动证据

两个新 fixture 基于现有 sign-then-encrypt / encrypt-then-sign 开发输入，显式改为：
Bob 验签→保存 VerifiedEncrypted 线性状态→另一条规则消费该状态→Commit。
这是研究者定义的新开发变体，不是自动修复、未知协议或对原协议静默增加步骤。
ETS 状态同时携带被签名的密文；STE 状态携带对应 transcript。它们都保留实际解密和签名字段。

修改前两个 Lean 正例在 marker/解密状态字段投影处被判 false；两个 Python 集成用例因缺少 guard
选择字段失败。实现后第一轮正向集成为 2 passed、71.81 秒（`encrypted-state-bridge-20260905.xml`）。
随后追加真实状态篡改和二次消费负例，最终回归记录另列，不用第一轮覆盖后续改动。

`tests/test_encrypted_state_bridge.py` 从实际编译产物导出，要求主 Witness 证明：

- 两个保存状态 checkpoint 均能投影；Verified 字段绑定源类型化 verifyBind 的实际消息槽位。
- 完整共享轨迹经过跨规则保存与消费，最终达到 Commit。
- 将真实保存事实的 marker 替换为裸 true，投影必须失败。
- 最终池中 VerifiedEncrypted 状态已被消费；再执行 Commit 规则必须失败。

负例的 Lean 文件、返回码、模型/工具/源码哈希及 stdout/stderr 保存为
`EncryptedStateNegatives.lean` 和 `state-negatives.json`。这是有限执行负例，不是官方 Tamarin 攻击轨迹。

本次新鲜状态证据：

| 输入 | 目录 | 自动状态检查 | 实际状态负例 |
|---|---|---|---|
| sign_then_encrypt | `artifacts/lean-bridge-drz5qx1g/` | required=true，checked=true，2 个 schema | Lean return_code=0 |
| encrypt_then_sign | `artifacts/lean-bridge-_zawj_au/` | required=true，checked=true，2 个 schema | Lean return_code=0 |

各有 6 条规则、10 个共享轨迹步骤；13 个模块、12 组 Lean 测试及主 Witness 均返回 0。
模型 SHA256 分别为 `1a32c9c5da10ccec30b367a5d5def4e4d02b53305bda7ff6287a82205600ec5c` 和
`e89314e8842609a2bad741eb10f830dd7ea5b518b952a098727655798045ddc8`。
这里的状态 checked 不会把 `certification_unlocked` 从 false 改成 true。

### 最终串行回归

项目根目录设置 `PYTHONPATH=src`，执行：

```powershell
python -m pytest tests/test_encrypted_state_bridge.py tests/test_encrypted_surface_trace.py tests/test_semantic_asymmetric_encryption.py tests/test_surface_state_bridge_export.py tests/test_lean_machine_segments.py -q --junitxml=artifacts/encrypted-state-bridge-final-20260905.xml
```

**46 passed，408.51 秒**；0 failed、0 errors、0 skipped。包括本轮 2 个跨规则状态用例、
既有 4 个加密专项和 40 个旧链路回归，不是 46 个独立协议任务。没有提高单次测试时限。
`git diff --check` 通过，`formal/experimental` 中没有 `.olean`，隔离证据及旧结果均保留。

## 证明边界与下一步

状态投影的成功仍不自动证明任意输入事实的来源。本轮通过实际有限生产轨迹取得被检查事实，
但没有证明任意无界轨迹都能产生对应的类型化状态机轨迹。
消息字段现在投影有限归一化结果；完整逐字段 source/target 值关系、恢复后的类型化消费与原始状态池
消费之间的通用模拟，仍需进一步闭合。已有 header/marker 定理不能替代这些义务。

本轮无 Tamarin 或 LLM 调用；未更改冻结实验、未读隐藏答案、未签发证书。
完整 Python 提取器 refinement、官方 MSR、新鲜性、无界攻击者和自然语言保真仍未完成。
`full_refinement_proved=false`、`certification_unlocked=false`；生成成功率提升仍“尚未验证”。
方法依据延续本地资料包的状态/轨迹关系及显式密码语义，不转移上游论文定理至本项目。

## 源码身份

SHA256：

- TamarinSurfaceStateBridge.lean：`76f1ff122d1c6ff6ab24b3be28dfe1e7967e8f09d62c741768ba48700d900f02`
- TamarinSurfaceStateBridgeTests.lean：`5a33da34b94a9f3dfbc9825f0c7ed4e2d864b4aebef1911c9093e3ff3b54d565`
- surface_state_bridge_export.py：`3aaa7e65cc6a27dc39e7867573f75271e4fdde18deb85692a0c41905b395d57e`
- lean_block_export.py：`a21afa756401c1fdaaf452b944d3f2b26877c4dcce8c9a8720a184d5ca346903`
- run_lean_block_bridge.py：`a8bf87825b91f5c61487a3672b9980958cdb94a466156a2eecf87240758c9ffa`
- test_encrypted_state_bridge.py：`238e70dd20a9d9fd81c46094a0c07e91658a3ce3e1cdafbfea8392a609f50406`

模型、Lean 二进制与依赖源码的完整运行绑定在各自 summary/export/negative JSON 中。
工作区非干净且用户修改保留，未提交或清理。
当前 HEAD 为 `40542017b67da64916caa342f77213570c0f45e4`。
