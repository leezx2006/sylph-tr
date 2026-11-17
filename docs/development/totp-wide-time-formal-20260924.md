# TOTP 宽时间算术投影

2026-09-24 适配器更新后，当前证据为[数值探针 v2](../../artifacts/layer1-handoff-20260923/totp-wide-time-probe-v2.json)、[Lean 报告 v2](../../artifacts/layer1-handoff-20260923/totp-wide-time-formal-v2.json)和[T2 Tamarin 投影 v6](../../artifacts/layer1-handoff-20260923/totp-t2-formal-projection-v6.json)。下文的 v1/v5 链接保留变更前的历史证据，不能用于验证当前适配器。v2 算术报告依然不证明 Python 到 Lean 的细化或完整协议保真。

[RFC 6238 §4.2](https://www.rfc-editor.org/rfc/rfc6238.html#section-4.2)规定时间步 `T = floor((Unix time − T0)/X)`，并要求实现支持 2038 年后大于 32 位的 `T`。这里必须区分 **2038 年附近的 Unix 秒数** 与 **时间步计数器本身超过 32 位**：`X=30` 时，Unix 秒数 `2^31` 对应的 `T` 仍远小于 `2^32`。现有[数值探针](../../artifacts/layer1-handoff-20260923/totp-wide-time-probe-v1.json)分别检查了两个边界。

新增的 [Lean 理论](../../formal/experimental/TotpWideTime.lean)用自然数表达时间步公式。实际运行 Lean 4.33.0 检查了 7 条定理：对齐时间 `T0 + X·counter` 恢复原计数器；`2^31` Unix 秒的具体商；`T=2^32+1` 的具体计算；任何 `counter≥2^32` 都不同于其 32 位取模值；该具体宽计数器不回绕；小于 `2^64` 的计数器不因 64 位取模被截断；具体宽计数器落在该范围内。[形式证据](../../artifacts/layer1-handoff-20260923/totp-wide-time-formal-v1.json)绑定 v11 来源候选、任务充分性 v6、数值适配器及既有探针哈希，验证命令为：

```powershell
python tools/evaluation/run_totp_wide_time_formal.py
```

这些定理证明的是**自然数算术模型**中的性质。它们没有证明 Python `time_step`、8 字节 HOTP 编码或 `TotpVerifier` 对该模型的细化，也没有把宽时间接到[T2 三步 Tamarin 投影](../../artifacts/layer1-handoff-20260923/totp-t2-formal-projection-v5.json)的规则与接受事件。HOTP 密码学性质、无限运行、来源解释独立审核及完整 RFC 保真同样未获证明。因此 T2 报告仍排除 `wide_time_step_counter`；任务充分性继续是 `incomplete`，真实案例准入不变。
