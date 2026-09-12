# 认证可执行协议草图 v2：实现与证据报告

日期：2026-08-30

## 结论

当前 public catalog 的 15 个 `certified_pair` 已全部接入统一 v2 可执行草图接口。每个草图均可由有限 typed holes 经确定性 elaborator 生成 typed imported IR 和 Tamarin 模型。两套互异完成值 A/B 共 30 个实例均在本轮重新调用 Tamarin，通过本地保守可推导性、逐规则 Seal、完整良构、executability 和全部声明安全引理。

该结果证明的是固定符号模型的安全端点，不证明完整标准合规、计算安全、实现安全或自然语言需求保真。

## 设计边界

当前开放洞采用最保守策略：

- `theory_name` 仅控制 artifact 标识，不拥有协议语义权限；
- `public_*` 仅允许对公开角色/上下文变量做双射 alpha-renaming；
- 规则、消息项、密码操作、状态事实、事件位置、Property AST、引理及妥协模型全部冻结；
- alpha-renaming 使用同时替换，允许合法变量交换而不会发生顺序替换碰撞；
- elaborator 强制做逆向 alpha-renaming，并要求恢复结果与签名源模型逐字节一致；
- 模板证书只提供设计来源证据，实例证明权威初始为 `none_until_real_tamarin_reverification`。

这保证了安全性，但也意味着当前 v2 更准确地说是“认证模板的安全实例化”，还不是能自由改变消息拓扑或密码结构的开放式协议合成语言。

## 15 个草图及 typed holes

| Sketch | Typed holes |
|---|---|
| `5g_aka/v2` | `theory_name`, `public_HN`, `public_SN`, `public_UE` |
| `bluetooth_secure_connections_passkey/v2` | `theory_name`, `public_A`, `public_B` |
| `ikev2/v2` | `theory_name`, `public_I`, `public_R` |
| `iso9798_2_4_aead_challenge/v2` | `theory_name`, `public_IdA`, `public_IdB` |
| `iso9798_3_4_signature_challenge/v2` | `theory_name`, `public_A`, `public_IdA`, `public_IdB` |
| `iso9798_4_4_mac_challenge/v2` | `theory_name`, `public_IdA`, `public_IdB` |
| `mls_group_rekey/v2` | `theory_name`, `public_A`, `public_Admin`, `public_B`, `public_G` |
| `needham_schroeder_lowe/v2` | `theory_name`, `public_A`, `public_I`, `public_R` |
| `oauth_dpop_resource_access/v2` | `theory_name`, `public_C` |
| `openid4vci_holder_binding/v2` | `theory_name`, `public_CI`, `public_PI`, `public_Wid`, `public_sub` |
| `signed_one_pass_authentication/v2` | `theory_name`, `public_A`, `public_B` |
| `tls13_certificate_handshake/v2` | `theory_name`, `public_C`, `public_S` |
| `wireguard_noise_ik/v2` | `theory_name`, `public_A`, `public_B`, `public_x` |
| `wpa2_four_way_handshake/v2` | `theory_name`, `public_AP`, `public_Client` |
| `wpa3_sae/v2` | `theory_name`, `public_A`, `public_B` |

每个草图还携带结构化 `applicability`、`negative_conditions`、`unsupported_requirements`、`proof_obligations` 与至少两个可机器执行的负 completion。负例覆盖未声明 Tamarin 注入、非法标识符以及（存在两个以上角色变量时）破坏双射的角色别名。

## 机器验证结果

| 实例组 | 协议族 | accepted | Rule Seal | executability | security goal | 规则检查点 | 引理 verdict |
|---|---:|---:|---:|---:|---:|---:|---:|
| A | 15 | 15 | 15 | 15 | 15 | 121 | 64 |
| B | 15 | 15 | 15 | 15 | 15 | 121 | 64 |
| 合计 | 30 | 30 | 30 | 30 | 30 | 242 | 128 |

A/B 的 15 对模型哈希全部不同。最终矩阵及输入报告 SHA-256 见 `artifacts/protocol-sketch-v2-instance-matrix/instance-matrix.json`。逐族可读结果见 `docs/research/certified-executable-sketch-v2-instance-report.md`。

工具链：

- Tamarin Prover 1.12.0，binary SHA-256 `9d3fcbaa65aeea244cff5b8074338d129427161cc8b02e5aee72d30ee072acc9`；
- Maude 3.2.1，binary SHA-256 `9eded3b48756c9a38c130fdf9616d193a4e28e1f118e066f32908353adef7698`。

## LLM 接口冒烟结果

使用本地 Codex app CLI 和 `gpt-5.6-sol` 对 NSL 自然语言需求执行了一次真实结构化选择：

- Top-1：`needham_schroeder_lowe/v2`；
- 未覆盖需求：空；
- LLM 未获得原始 Tamarin/DSL 输出权限；
- 主机编译后重新运行 Tamarin；
- 7/7 Rule Seal、`session_key_setup_possible`、`nonce_secrecy`、`injective_agree` 均 verified。

证据位于 `artifacts/llm-sketch-selection-nsl-v2-smoke/`。

## Fail-closed 与隔离

- public catalog 加载时验证证书 SHA-256 和 Ed25519 签名；
- 仅 `certified_pair` 进入 LLM 可选目录；
- family、sketch、source id/revision、certificate SHA-256、source model SHA-256 均可被 benchmark policy 排除；
- isolation 同时排除 family 的 correct、mutation、repair 语义来源；
- LLM 选择若存在任何 `uncovered_requirements`，主机拒绝编译并要求返回 `no_applicable_sketch`；
- retrieval/pattern 只有设计证据权限，不能满足证明端点。

本轮库审计：15 个有效证书、15 个 public catalog 条目、0 violations。专项回归：34 passed。

## 尚未完成，不能声称

五组 leave-one-family-out 消融尚未执行，因此当前不能声称草图库提高了未知协议生成成功率，也不能报告 Top-1/Top-3、`no_applicable` precision/recall、repair 成功率或显著性。

此外，严格 LOFO 会移除目标 family；此时 executable-sketch 组不能直接选择目标骨架。因此正式实验必须预注册为两个不同问题：

1. **in-catalog instantiation**：评估识别正确 family、填洞和实例证明；
2. **held-out-family generalization**：排除目标 family，只允许 pattern/局部结构迁移，评估生成或返回 `no_applicable`。

把两者混为一个成功率会系统性偏置实验。当前 30/30 只回答第一个问题中的确定性实例化与机器复验，不回答第二个问题。

部分协议族目前只有一个协议特定攻击 mutant；本轮补齐的是每个草图至少两个 host-rejected completion 负例，不等价于每族两个不同安全漏洞攻击轨迹。若论文将“两种漏洞 mutation/repair”列为正式端点，仍需单独扩充并重新认证。

工作区在任务开始前即存在大量未提交修改，本轮未清理、覆盖或提交这些用户变更，因此当前不能声称来自干净冻结 Git revision 的最终论文实验。

## 复现命令

```powershell
$env:PYTHONPATH='src'

python tools/generation/audit_verified_sketches_v2.py

python tools/generation/verify_protocol_sketches.py signed_one_pass_authentication/v2 `
  --auto-sources --timeout 120 `
  --output artifacts/protocol-sketch-v2-smoke

python tools/generation/verify_protocol_sketches.py signed_one_pass_authentication/v2 `
  --instance-label B --auto-sources --timeout 120 `
  --output artifacts/protocol-sketch-v2-smoke-b

python -m pytest -q tests/test_protocol_sketch.py `
  tests/test_protocol_sketch_library.py `
  tests/test_certified_protocol_sketch_v2.py `
  tests/test_scoped_sketch_pipeline.py `
  tests/test_canonical_pipeline.py `
  tests/test_verifier_conditioned_rag.py
```
