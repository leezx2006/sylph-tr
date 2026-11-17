# 加密嵌套：双向项投影与解密对应

日期：2026-09-05。延续既有实验验证器；不是完整目标验收，也未解锁认证。

## 实际改动与证明

`formal/experimental/TamarinSurfaceSignatureBridge.lean` 的既有 `projectGround/reifyGround`
现在支持显式配置的非对称密文构造，并继续要求 `checkedProjectGround` 精确还原原项。
这意味着密文内的签名、签名内的密文、接收密钥 owner/id 和嵌套层次不会在投影时被压平。
这是验证器的语法检查，不是参与者或攻击者读取密文内部内容的操作。

新增 `checked_decryption_correspondence`，证明：

- 原密文与原私钥分别通过精确还原检查；
- 类型化 `decryptTarget` 确实返回结果；
- 加解密符号已配置、彼此不同，且解密符号不同于签名符号；
- 则结果存在可还原的表层明文，原始解密项的有限归一化与该明文的归一化相等。

证明从 `decryptTarget` 的实际构造分支推出密钥和密文形状，再使用还原性和上一轮的匹配解密定理。
没有把待证模拟关系作为参数。`#print axioms` 为 `[propext, Quot.sound]`，无新增公理、`sorry` 或 `admit`。
原来的投影单射性、验签可靠性和同状态池轨迹对应定理在扩展后仍通过 Lean 编译。

`formal/experimental/TamarinSurfaceSignatureBridgeTests.lean` 增加两种嵌套、密文签名与明文签名
不混同、正确/错误解密密钥、未配置加密和 recipient 映射别名的正反测试。
修改前 5 个新正向断言由 Lean 明确判为 false；增加实现后测试通过。

## 实际编译产物的检查方法

`tests/test_encrypted_surface_trace.py` 沿用真实环境→动作计划→编译器→独立表层解析→Lean 导出器，
在既有集成测试中追加 `EncryptedTypedCorrespondence.lean`。测试中手工指定该开发协议应有的
构造树，不能由被测编译器生成自身的预期答案。

检查同时涉及三方：实际 `Out` 消息树、预期构造树、实际 `target_*` 块的执行结果。

1. 密文和完整网络消息包的投影与预期树一致，且可精确反向还原。
2. 执行实际发送块，输出密文和签名与预期一致。
3. 实例化通用解密对应定理；换成签名私钥不能解密接收者密文。
4. 仅注入真实接收字段、挑战值及角色具备的密钥，执行实际接收块，检查 Verified 和解密结果。
   sign-then-encrypt 的接收初态不注入密文内部签名，签名必须由 checkedDecrypt 获得。

每个追加检查的 `encrypted-typed-check.json` 保存模型、Lean、探针源码 SHA256、执行命令、
返回码及 stdout/stderr。现有 runner 的 `summary.json` 保存依赖源码和工具版本。

首次执行的句柄丢失，随后系统进程只读检查确认已无对应 Python/Lean 进程，且未产生最终 JUnit。
中断目录 `lean-bridge-rc5maq27`、`lean-bridge-wzew1fvw` 原样保留，不计为通过。
恢复后的初版 4 项通过（77.98 秒，`encrypted-typed-projection-20260905-recovery.xml`）；
随后补充完整消息包和解密结果断言，最终结果以本页下方新鲜验收记录为准。

## 不可扩大解释的边界

- 追加探针仍由开发测试构造，尚未移入主机对任意候选的通用证据导出；不是新的生产生成管线。
- 实际发送/接收块在显式提供的有限初态下运行，不是完整状态池或任意网络调度的跨表示模拟。
- 自动 `surface_signature_bridge` 仍限制直接签名输出，对这两个嵌套仍为 unsupported；
  其逐规则投影 guard 尚不接受嵌套解密和重加密等式。不能用本测试成功覆盖该字段。
- 下一步是将经过测试的嵌套项对应接入既有自动导出，明确解密、验签和状态证据的依赖，
  并证明新的 guard 对应；不能只递归扫描密文找出签名后就视为参与者拿到了签名。
- 本轮未调用 Tamarin 或 LLM，未复用旧 Tamarin 证明来声称新哈希已证明，未改盲测预算、未读隐藏答案。
  完整 Python→Lean→官方 Tamarin refinement、全局 freshness、无界攻击者和自然语言保真仍未完成。
  `full_refinement_proved=false`、`certification_unlocked=false`；生成率提升：**尚未验证**。

方法依据仍为本地资料包的候选验证、来源绑定和密码项语义，不转移任何上游论文的定理至本实现。

## 新鲜验收记录

项目根目录设置 `PYTHONPATH=src` 后运行：

```powershell
python -m pytest tests/test_encrypted_surface_trace.py -q --junitxml=artifacts/encrypted-typed-projection-20260905-final.xml
```

**4 passed，75.32 秒**，无失败、错误或跳过；是两个开发 fixture 的四项检查，不是四个协议任务。

| 输入 | 最终隔离目录 | 追加对应检查 |
|---|---|---|
| sign_then_encrypt | `artifacts/lean-bridge-fffrj8g6/` | return_code=0 |
| encrypt_then_sign | `artifacts/lean-bridge-lj2vhj6d/` | return_code=0 |

各自 13 个依赖模块、12 组 Lean 测试及原 Witness 均返回 0。

旧链路新鲜回归：

```powershell
python -m pytest tests/test_semantic_asymmetric_encryption.py tests/test_surface_state_bridge_export.py tests/test_lean_machine_segments.py -q --junitxml=artifacts/encrypted-typed-regression-20260905.xml
```

结果 **40 passed，222.83 秒**，无失败、错误或跳过。未覆盖之前的回归文件。
`git diff --check` 通过；改动的两个 Lean 文件未发现证明占位，`formal/experimental` 未留下 `.olean`。

模型 SHA256 分别为 `99197b130ecaf68964364d26ecdf0a5e9e2bf91ca58bf3642a65638867e35b63`、
`2ef4a65e5e18ce428cc7502f402efe7ee3281f2bcfaace457df4fa563989121a`。
这些只是被检查的模型身份，不附带本轮 Tamarin 安全证明。

## 源码身份

本阶段主要源码 SHA256：

- TamarinSurfaceSignatureBridge.lean：`118a74358126ea795e630aff2e8141479e018427e738b596fda37d4cfd9527d9`
- TamarinSurfaceSignatureBridgeTests.lean：`090a08b69c765a7c894a644bb4519eef7e0ca872247b4a15ce4233242786e746`
- test_encrypted_surface_trace.py：`65c7c3f87e93ddafaa7dbaed0c9f5a3fea2de1bf21beb1ecce313c5d4a2dfb70`

当前 Git HEAD 为 `40542017b67da64916caa342f77213570c0f45e4`，工作区非干净；没有提交、重置或清理用户修改。
Lean 4.33.0，commit `d8b18978322de05a8f3dba51ef03cf5461676c17`；实际二进制 SHA256 为
`dd86e9b24990b1da425ea4af910f016e4db8f9a25c9ddad27bc6bee3690e677f`。
