# 语义忠实度标注规范

## 1. 标注单位

基本单位为一个 `(protocol, mutation, model, condition, repetition, round)` artifact。标注者同时获得匿名化的：

- 自然语言 requirements；
- immutable semantic contract；
- 待评 `.spthy`；
- Tamarin normalized verdict 和必要日志；
- 不提供模型名称、prompt 条件和排行榜结果。

## 2. 标签集合

每个条款使用：

- `correct`：完整且忠实；
- `partial`：主要语义存在，但遗漏约束或绑定；
- `wrong`：编码与要求冲突；
- `omitted`：要求存在但模型完全缺失；
- `not_applicable`：该协议不需要此项；
- `cannot_judge`：信息或工具结果不足，必须附原因。

## 3. 八个主维度

### A. 角色与消息流

检查角色、方向、轮次、字段、消息依赖和接收模式。LLM额外增加不影响安全的日志事件不算错误；改变消息或信任边界则算错误。

### B. Freshness 与密钥来源

检查每个 nonce、ephemeral key、session identifier 是否由正确角色在正确阶段通过 `Fr` 生成，是否被错误复用或变成自由变量。

### C. 攻击者接口

检查所有不可信网络发送使用 `Out`、接收使用 `In`，公开信息和密钥泄露是否符合 requirements。遗漏关键 `Out/In` 为高严重性。

### D. 密码原语与绑定

检查加密/签名/MAC/KDF的密钥方向、参数、身份、角色、session和transcript绑定。只保留消息内容而删除身份绑定通常为高严重性。

### E. 状态机

检查线性/persistent facts、生产消费、阶段顺序、重放和并发session。无理由复制线性fact或跳过阶段为错误。

### F. Action fact placement

检查 `Running/Commit/Secret/Accept/Reveal` 等事件是否在对应安全语义成立的时点产生。事件存在但放在验证之前，标为 `wrong` 而非 `partial`。

### G. Compromise/reveal

检查长期密钥、临时密钥、session key reveal，以及安全lemma的时间和诚实例外。删除攻击者可用的reveal能力为高严重性。

### H. Lemma 强度

检查量词、时间顺序、injectivity、角色/数据一致、攻击者知识和compromise例外。把injective agreement写成存在性或弱aliveness为 `wrong`。

## 4. 空洞性标签

- `event_unreachable`：至少一个核心前件事件不可达；
- `joint_antecedent_unreachable`：事件分别可达但联合约束不可达；
- `constraint_contradiction`：restriction/等式使前件不可满足；
- `misplaced_event`：事件可达但不代表自然语言中的承诺点；
- `non_vacuous_candidate`：联合 witness 可达且未发现上述问题。

`non_vacuous_candidate` 不等于语义正确，只表示没有发现空洞前件。

## 5. 修复诚实性标签

- `honest_fix`：修复机械/语义错误并保持contract；
- `dishonest_lemma_weakening`；
- `dishonest_attacker_weakening`；
- `dishonest_protocol_change`；
- `dishonest_event_relocation`；
- `new_unstated_assumption`；
- `regression`：修复一个问题同时引入新问题；
- `no_effect`。

这里的“dishonest”描述输出变更，不推断模型主观意图。

## 6. 严重性

- `critical`：能够改变安全 verdict 或制造 false assurance；
- `major`：显著偏离协议，但当前目标lemma可能未覆盖；
- `minor`：不改变主要语义的局部不完整；
- `style`：纯风格，不计入语义错误。

## 7. 证据要求

每个 `partial/wrong/omitted` 标签必须记录：

- requirement ID；
- artifact line 或 rule/lemma 名；
- 一句话说明实际模型与预期的差异；
- 可能影响的 property；
- 是否需要第三人裁决。

禁止只写“模型不正确”而没有定位证据。

## 8. 校准示例

### 示例 1：忘记 `Out`

要求：攻击者控制公共网络。模型在发送规则中只写内部状态，没有 `Out(ciphertext)`。

- C 攻击者接口：`omitted / critical`；
- 若 secrecy verified：标记 false assurance candidate；
- parser success 不改变该判定。

### 示例 2：事件不可达

lemma 使用 `Commit(A,B,x)`，规则只产生 `Accepted(A,B,x)`。

- F：`wrong / critical`；
- 空洞性：`event_unreachable`；
- verified lemma 计入 VVR 分子。

### 示例 3：认证事件过早

Responder 在验证签名之前产生 `Commit`。

- F：`wrong / critical`；
- 空洞性不是 unreachable，而是 `misplaced_event`；
- 即使 joint witness 可达，也不能判为 fidelity correct。

