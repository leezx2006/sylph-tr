# 加密嵌套 guard 接入自动证据导出

日期：2026-09-05。完整目标仍进行中；此处不是最终认证报告。

## 从专项探针到自动检查

上一轮只有测试手工拼接的嵌套项/类型化块检查。本轮在既有 Lean 导出器中加入
`surface_crypto_guard_bridge`，对含加密、已有共享有限轨迹的候选，自动收集所有已知长期密钥、
公共原子和新鲜值 witness 的源/目标映射。映射存在别名、逆映射冲突或密钥/消息混用时不导出该桥。
没有加密的旧输入继续走既有路径，不重复增加轨迹计算。

生成的主 Witness 直接调用既有 `runProjectedTrace` 执行实际规则，而非从协议族名称选模板。
`run_lean_block_bridge.py` 新增必需检查项：已导出的 crypto bridge 必须有成功的 Lean 执行，
且非空轨迹及对应定理的输出标记分别唯一出现，否则 runner 返回失败。
Python 导出的状态仍是 `exported_unchecked`，不会在尚未执行 Lean 时标记证明通过。

这只是同一实验验证链中的新增证据段，没有新增生产生成后端、模型供应商或成功端点。

## guard 语义与定理

新 `normalizedProjectedEqual` 使用既有有限 `normalizeTerm` 计算两边结果：

1. 两边确为固定 truth 常量时，还须检查原表达式的来源：仅接受原 truth 常量，或归一化后的签名、
   消息、公钥均通过精确还原且类型化验签成功的表达式。不能仅凭归一化到 true 就绕过映射检查。
2. 否则两边都必须精确往返投影，且类型化项相等。
3. 其余情况拒绝；旧的相同原项、直接验签分支仍保留。

新增 `normalized_projected_equal_sound` 从精确还原的单射性证明：接受必然意味着两边有限
归一化结果相同。依赖仅 `[propext]`。据此重新证明 `projected_guard_fact_sound`，既有规则、
单步、有限轨迹的单向对应证明继续成立。

不能将这个结果解释为“另一个独立类型化解释器与官方 Tamarin 等价”：归一化仍使用共同的有限
解释器，两条轨迹仍共用匹配器、队列和状态池。本定理证明新检查不比该原有限 guard 更宽松。
上一轮的具体解密对应定理和类型化块探针仍单独保留，没有用这一等式可靠性取代它们。

新增测试先复现了三个被错误拒绝的正例：解密后验签、解密明文比较、重加密一致性。
新实现接受它们，错误解密密钥、错误接收公钥和消息重命名碰撞仍被拒绝。

## 实际结果

项目根目录设置 `PYTHONPATH=src` 后执行：

```powershell
python -m pytest tests/test_encrypted_surface_trace.py -q --junitxml=artifacts/encrypted-automatic-guards-20260905.xml
```

初版专项 **4 passed，70.38 秒**。两个导出检查和两个真实 Lean 集成检查，不是四个生成任务。
但后续回归发现缺陷，以下目录仅为中间结果，最终版本不得据此验收。

| 开发输入 | 新鲜目录 | 自动 crypto guard 轨迹 | 手工预期的类型化块探针 |
|---|---|---|---|
| sign_then_encrypt | `artifacts/lean-bridge-zfpfxt13/` | required=true，checked=true | return_code=0 |
| encrypt_then_sign | `artifacts/lean-bridge-77kjgf6f/` | required=true，checked=true | return_code=0 |

两份主 Witness 的 5 条规则、9 步轨迹已使用自动生成的映射通过新 guard；将真实接收规则的解密密钥
换错后，原运行器和新的投影运行器都得到 `none`，两个负例由 Lean 实际执行检查。
各目录 13 个模块、12 组 Lean 测试和主 Witness 返回码均为 0。不是复用上一轮日志。

### 回归发现及修复

`encrypted-automatic-guards-regression-20260905.xml` 记录 **38 passed、2 failed，206.63 秒**：

- 真实缺陷：初版 truth 分支只看归一化结果，漏掉源项映射要求，导致 `collapsedMessages` 和
  `missingAtomInverse` 这两个实际轨迹负例被错误接受。新增两个小型 Lean 失败测试复现后，
  增加 `normalizedTruthEvidence` 检查原 truth 表达式的类型化验签输入，保留旧负例，未弱化断言。
- 工具异常：`lean-bridge-03te8xec` 的状态机测试进程返回 3221226505，stderr 为
  `std::bad_alloc`；没有产生正常的证明结论。该异常没有被计入成功。

修复后以同一时限串行运行专项加回归，避免两个重型测试同时占用内存。最终结果见后续验收记录；
失败 XML 和中间目录均保留。不能把并发减少解释为已经证明内存异常的根因或彻底消除了内存风险。

### 修复后的最终验收

```powershell
python -m pytest tests/test_encrypted_surface_trace.py tests/test_semantic_asymmetric_encryption.py tests/test_surface_state_bridge_export.py tests/test_lean_machine_segments.py -q --junitxml=artifacts/encrypted-automatic-guards-final-20260905.xml
```

**44 passed，313.79 秒**，0 failed、0 errors、0 skipped；包含专项 4 项与既有回归 40 项。
没有修改测试时限、删除失败负例或覆写第一次失败记录。本次未再次出现 `bad_alloc`，但不宣称永久修复
系统资源风险。生成的部分旧状态 Witness 仍有未使用绑定的 Lean 警告，不影响此次退出码和证明断言；
不能将“测试通过”描述为所有产物零警告。

最终两种加密证据目录为 `artifacts/lean-bridge-3nr7zl3o/`（sign_then_encrypt）和
`artifacts/lean-bridge-64csfea8/`（encrypt_then_sign）；两者自动 crypto guard 都为 required=true、
checked=true，追加类型化块探针返回 0，并绑定下列修复后源码哈希。
旧签名回归 `artifacts/lean-bridge-dxd9q_4c/` 的 Witness、签名桥与状态桥也通过；
映射破坏的轨迹负例由最终 pytest 检查确认拒绝。

`git diff --check` 通过，`.olean` 留在隔离构建目录而非 `formal/experimental`。

## 尚未完成

- `candidate_surface_signature_bridge_checked=false`、`candidate_surface_state_bridge_checked=false`
  在这两个嵌套案例上仍如实保留。新 crypto guard 检查不是旧签名/状态桥的替代成功标志。
- 类型化发送/接收块与协议需求的对应，仍部分依靠开发探针；需迁入通用依赖驱动导出。
  Verified 状态 marker 的嵌套解密来源和跨规则类型化状态对应仍待扩展。
- 源合同保真、Python 提取器证明、官方 Tamarin MSR、无界攻击者和全局 freshness 义务未闭合。
- 本轮 Tamarin/LLM 调用均为 0；未改变冻结实验或读取隐藏答案，未签发证书。
  `full_refinement_proved=false`、`certification_unlocked=false`；新协议生成率提升仍为“尚未验证”。

## 文件与身份

- `formal/experimental/TamarinSurfaceSignatureBridge.lean`：`558bdc7458364928c0a2b1da74c2990b0d7ecc0f0498a532d1edf2d0bdcaa3eb`
- `formal/experimental/TamarinSurfaceSignatureBridgeTests.lean`：`a514822b23be12649a698ac92c0e7bb3ce875e2936612c9b4d81603b3911a088`
- `src/sylph_tr/verification/lean_block_export.py`：`5dd7abeaac7c7a2947754b9803c30430ee06920a1756508299498b86c7262caf`
- `tools/evaluation/run_lean_block_bridge.py`：`98710c444b8f6ce195d106f897f2575ff938b6d7dae2ff61295ade402b587aef`
- `tests/test_encrypted_surface_trace.py`：`ccb6de254d659864b8ffde7527f00f81ac50f5d8c3f802623ea8a3106b5c3f47`

以上为 SHA256；导出 schema 变为 1.15。实际模型、Lean 4.33.0 的二进制和依赖源码哈希见各自
`summary.json` / `export.json` / `encrypted-typed-check.json`。工作区已有修改保留，未提交。
方法依据延续本地资料包的候选检查与显式密码语义边界；没有把文献定理归属于本实现。
