# Benchmark 协议语料与漏洞变体

## 当前范围

Sylph-TR benchmark 目前包含 7 个参考案例，其中 1 个是评测器 smoke
案例，6 个是面向协议建模能力的正式小型协议家族。六个协议家族都包含：

- 一个能够通过完整三层验证链路的安全参考模型；
- 一个只引入单一缺陷的最小漏洞变体；
- evaluator 持有的可达性与安全性质；
- 固定的 action interface、oracle 与 SHA-256；
- 一段说明协议语义和变体缺陷的文本。

| 协议家族 | 参考模型验证目标 | 最小漏洞变体 | 应被发现的失败 |
|---|---|---|---|
| `shared_key_message` | 对称加密消息机密性、接收真实性 | 额外明文输出消息 | 消息机密性 |
| `one_time_challenge` | 响应对应性、提交唯一性 | 把线性会话状态改为持久状态 | 重放/重复提交 |
| `signed_identity_binding` | 签名覆盖双方身份与 nonce | 接收方身份移出签名 | 身份错绑 |
| `signed_dh_binding` | 签名覆盖双方身份与双方 DH share | 发起方 share 移出签名 | 密钥协商错绑 |
| `public_key_encryption` | 公钥加密消息机密性 | 发布接收方私钥 | 消息泄露 |
| `password_challenge` | 口令机密性、接受对应响应 | 发布共享口令 | 口令泄露与伪造响应 |

公钥加密案例不声称发送者认证。攻击者知道公钥后本来就可以构造新密文，
因此仅凭公钥加密不能推出发送者真实性。这个边界被显式记录在
`semantic_contract.yaml` 中。

## 漏洞变体契约

带变体的案例在本案例目录中增加 `variants.yaml`：

```yaml
schema_version: "1.0"
variants:
  - id: plaintext_leak
    model: buggy_plaintext_leak.spthy
    description: The sender additionally releases the secret in plaintext.
    source_sha256: <64-character SHA-256>
    property_overrides:
      message_secrecy: falsified
```

加载器会拒绝以下情况：

- 变体 ID 或模型路径不合法、重复；
- 模型不在案例根目录或不是 `.spthy`；
- 文件 SHA-256 与声明不一致；
- override 指向不存在的 property obligation；
- override 不是 `verified`/`falsified`；
- override 没有改变参考模型的预期结论。

变体沿用参考案例的可达性门禁和 action interface，只覆盖预期发生变化的
安全性质。这保证漏洞模型仍然能正常执行，第三层失败来自真实攻击，而不是
死协议或语法错误。

## 运行方式

校验案例与变体契约：

```bash
sylph-tr benchmark validate benchmarks/sylph_tr_legacy/cases
```

同时验证参考模型和仓库内的漏洞变体：

```bash
sylph-tr benchmark run benchmarks/sylph_tr_legacy/cases \
  --include-variants \
  --output-dir artifacts/benchmark-corpus \
  --fail-on-case-failure \
  --fail-on-unknown
```

`--include-variants` 只用于 benchmark 自检，不能与 `--candidates` 同时使用。
评测外部 LLM 输出时仍然使用：

```bash
sylph-tr benchmark run benchmarks/sylph_tr_legacy/cases \
  --candidates runs/model-output
```

报告中的 `variant_id` 用于区分参考模型和漏洞变体。汇总另外记录：

- `reference_cases` / `reference_passed`；
- `variant_cases` / `variant_passed`；
- `PSR`：应被证明的性质中实际证明成功的比例；
- `ADR`：应被攻破的性质中实际找到攻击的比例。

## 固定环境验收

2026-07-27 使用 Oracle VM 中的 Tamarin Prover 1.12.0 与 Maude 3.5.1
进行了单线程完整回归：

- 7/7 参考案例通过；
- 6/6 漏洞变体被正确识别；
- 26/26 可达性 obligations 验证成功；
- 20/20 安全性质 verdict 与 oracle 一致；
- PR、WFR、ER、VRA、PSR、ADR 和全链通过率均为 100%。

这些数字证明当前小型语料和评测链路相互一致，不代表模型已经具备对大型真实
协议的泛化能力。下一阶段仍需增加多阶段协议、密钥泄露模型、等价性性质以及
训练集/验证集/测试集的固定切分。
