# Benchmark v2 案例契约

每个正式案例使用独立目录：

```text
case_id/
├── spec.md
├── protocol_plan.yaml
├── reference.spthy
├── action_interface.yaml
├── hidden_reachability.spthy.inc
├── hidden_properties.spthy.inc
├── oracle.yaml
├── semantic_contract.yaml
└── provenance.yaml
```

## 文件职责

- `spec.md`：模型可见的自然语言任务，不包含参考答案；
- `protocol_plan.yaml`：人工标注的结构化协议计划；
- `reference.spthy`：经过固定 Tamarin 版本验证的参考模型；
- `action_interface.yaml`：候选必须产生的 action facts 及其元数；
- `hidden_reachability.spthy.inc`：评测器持有的 `exists-trace` lemmas；
- `hidden_properties.spthy.inc`：评测器持有的默认 `all-traces` 安全 lemmas；
- `oracle.yaml`：每条隐藏 lemma 的预期 verdict；
- `semantic_contract.yaml`：第四层实际执行的版本化语义约束；
- `provenance.yaml`：来源、许可、版本和参考模型 SHA-256。

“隐藏”表示文件不提供给被测模型、prompt 或测试阶段 RAG。公开仓库中的开发案例用于验证评测器；正式盲测集应将隐藏文件放在受控评测环境中。

## action interface

```yaml
schema_version: "1.0"
reserved_prefix: SylphTR_
actions:
  - name: Commit
    arity: 3
    purpose: Responder accepted a session with a peer and session identifier.
```

候选不得定义名称以 `SylphTR_` 开头的 fact、rule 或 lemma。

## oracle v2

```yaml
schema_version: "2.0"
case_id: example_case

executability:
  hidden_lemmas: hidden_reachability.spthy.inc
  obligations:
    - id: initiator_complete
      lemma: SylphTR_Reach_InitiatorComplete
      expected: verified
      category: executability
      mandatory: true

properties:
  hidden_lemmas: hidden_properties.spthy.inc
  obligations:
    - id: session_key_secrecy
      lemma: SylphTR_SessionKeySecrecy
      expected: verified
      category: secrecy
      mandatory: true
    - id: replay_attack_detected
      lemma: SylphTR_InjectiveAgreement
      expected: falsified
      category: authentication
      mandatory: true
```

可执行性是硬门禁，因此正式案例的 `executability.*.expected` 只能是 `verified`。第三层性质允许 `verified` 或 `falsified`，评测的是实际 verdict 是否与 oracle 一致。

## semantic contract v2

```yaml
schema_version: "2.0"
summary: A fresh message is never sent in plaintext.
vocabulary:
  roles: [sender, receiver]
  primitives: [symmetric-encryption]
constraints:
  - id: message_is_fresh
    type: action_arg_fresh
    description: MessageSecret identifies a value created with Fr.
    parameters: {action: MessageSecret, arg: 0}
  - id: message_not_public
    type: action_arg_not_directly_output
    description: The secret message is not emitted as a direct Out value.
    parameters: {action: MessageSecret, arg: 0}
```

`vocabulary` 供人阅读和报告使用；`constraints` 是机器执行部分。每条约束都有
稳定 ID、约束类型、说明、参数，并可选 `expected` 和 `mandatory`（默认均为
`true`）。漏洞变体可在 `variants.yaml` 的 `semantic_overrides` 中把某条约束
的预期改为 `false`，用于验证检测器确实识别了已知语义缺陷。

## 候选目录

支持三种入口布局；同一案例只能出现一种：

```text
candidates/example_case.spthy
candidates/example_case/main.spthy
candidates/example_case/reference.spthy
```

模块化模型从入口使用相对路径：

```tamarin
#include "modules/initiator.spthy"
```

被 include 的文件必须位于候选工程根目录内、扩展名为 `.spthy`，并使用 `/` 路径分隔符。

## 案例发布检查

1. `case_id` 与目录名一致；
2. 所有 obligation ID 和 lemma 名唯一；
3. evaluator lemma 使用 `SylphTR_` 前缀；
4. reachability lemmas 明确声明 `exists-trace`；
5. property lemmas 使用默认 `all-traces`；
6. action interface 覆盖所有隐藏 lemma 引用的协议事件；
7. `provenance.yaml` 的参考模型 hash 与文件一致；
8. 参考模型在固定真实 Tamarin 环境中得到全部 oracle verdict；
9. `spec.md`、训练语料和 RAG 索引不泄露隐藏 lemma。
10. `semantic_contract.yaml` 使用 v2 schema，constraint ID 唯一且至少包含一条
    mandatory 约束；
11. 参考模型与漏洞变体的第四层 observed 结果分别符合基础契约和
    `semantic_overrides`。

`tests/fixtures/` 只测试评测器实现，不属于正式 benchmark。
