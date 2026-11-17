# 从 Tamarin 模型到实现验证：artifact 接入说明

Sylph-TR 已接入 Arquint 等人的官方开源 artifact `v1.0.0`。接入点位于
`sylph_tr.refinement`，目标是让已经生成并验证的 Tamarin 模型可以继续进入
Tamigloo I/O specification generator，再由 Gobra 或 VeriFast 验证实现。

## 接入结构

```text
Protocol DSL
  -> Sylph-TR deterministic compiler
  -> .spthy + model/compiler hashes
  -> refinement job + Tamigloo profile preflight
  -> upstream I/O specification generator
  -> Gobra / VeriFast specifications
  -> implementation verifier (独立证明步骤)
```

上游源码不打进 Python wheel。`refinement fetch` 从不可变的 Zenodo version DOI
下载归档，先校验 SHA-256，再做防目录穿越解压，最后记录整个解压树的哈希。这样既
能复现实验，也不会让 236 MB 的 Haskell/Tamarin fork 污染 Sylph-TR 源码包。

## 使用

拉取 generator 和论文的 DH 示例：

```powershell
python -m sylph_tr refinement fetch --component specification-generator --component dh
python -m sylph_tr refinement status
```

为一个 Tamarin 模型准备配置：

```powershell
python -m sylph_tr refinement prepare .\model.spthy `
  --output-dir .\artifacts\refinement-demo `
  --module demo --verifier gobra
```

查看固定的 machine-readable profile，或在准备任务前单独检查模型：

```powershell
python -m sylph_tr refinement profile
python -m sylph_tr refinement profile .\model.spthy
```

安装 Haskell Stack 后可直接运行上游生成器：

```powershell
python -m sylph_tr refinement generate .\model.spthy `
  --output-dir .\artifacts\refinement-demo `
  --module demo --verifier gobra
```

Python 生成链可用 `prepare_compiled_protocol_job(compile_protocol_dsl(...), ...)`
把 DSL、deterministic compiler、`.spthy` 和 refinement job 的哈希串起来。

## 兼容边界

上游 `v1.0.0` 不是任意 Tamarin 模型的通用后端。它用名字识别角色状态，至少要求
`Setup_<Role>` 和 `St_<Role>_<Step>`。它还对 protocol rule 的前后状态有额外格式
假设。`tamigloo-v1.0.0-structural-v0` 是 content-addressed 的结构预检：它检查
setup/state/environment rule 分类、角色一致性、角色初始化和 run identifier 前置条件，
并为诊断记录 path、source span、actual、expected 与 backend impact。term/equational
theory、restriction、pretty-printer 和生成义务覆盖仍列在
`declared_not_yet_enforced`，真正的兼容性仍以上游 generator 为准。

这些限制只属于可选 refinement backend，不属于 Protocol DSL 的语义规则。因此：

- 不会因为上游只支持 role-local state，就撤销 DSL 的显式 `access_roles`；
- 不会因为上游期待后继状态，就把 DSL 的 `terminal=true` 判成非法；
- 不会因为上游案例习惯 action facts，就重新禁止 actionless transition；
- profile mismatch 会作为后端兼容诊断出现，不伪装成 DSL 硬错误。

生成 I/O specification 也不等于实现已经被证明。最终保证仍要求：Tamarin 模型证明
成功、generator 成功、Gobra/VeriFast 对具体实现成功，且密码学和网络抽象的可信
边界被单独审计。
