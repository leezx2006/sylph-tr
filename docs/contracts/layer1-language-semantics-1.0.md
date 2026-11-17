# 第一层语言关系有限语义合同 1.0

日期：2026-10-02。此合同定义已有表示的解释边界，不创建新可执行协议语言。适用英文来源与经来源审核确认的有限要求；来源提案仍保留 pending_review。

## 1. 语义参照及对象

令 K 为从冻结原文独立确认的一组有限要求。每项记录来源、相关事件/对象、方向、条件、要求强度、否定对象、作用域和例外。未审核的词法记录不能作为 K 的已确认真值。

一个已绑定事件实例为 `e = (actor_id, action, argument_ids, scope_id, occurrence_id, outcome)`。这是解释规范：当前来源事件通常只有片段和词法动词，actor/object/outcome/scope 尚未解析完整。记录中的 `event_id` 是源片段提案身份，并非已经确定的协议运行实例。重复模板必须另有 occurrence 解释，禁止把模板名称直接当单次时间点。

同一性依据稳定 ID 与明确作用域，不依据名称。比较验签与接受时须核对同一消息/绑定内容和会话。签名操作与验证操作可由不同角色执行，应审核对应角色而不能要求二者角色相等。不同消息、不同会话、不同迭代的证据不能自动互代。

## 2. 条件、时序与情态的含义

| 形式 | 有限解释 | 当前承载与边界 |
| --- | --- | --- |
| IF C, MUST A | 条件 C 成立时存在执行 A 的义务 O(A\|C)，不声称 A 已经发生 | conditional_trigger + condition + obligation；条件/情态均需审核。 |
| A only if C | A 的发生/被允许受 C 这个必要前提约束；不能反推出 C 成立时必须 A | necessary_condition、right_required_for_left。 |
| A iff C | 在明确支持的同一上下文中分别保留必要条件与条件触发两方向 | 两条来源提案，未自动证明双向等价。 |
| A before B | 在绑定的实例范围内 t(A)<t(B) | before；不推 A 成功、因果、必然发生或 B 已获授权。 |
| A after B | 同范围内 t(B)<t(A) | after 的左右事件及方向；不能按原文位置排序。 |
| only after successful V may A | 许可 P(A) 与 A 所需的先行 V 成功前提同时保存 | before、requires_success、permission；单纯验签尝试不足。 |
| MUST A / MUST NOT A | 义务 O(A) / 禁止 F(A)，规范一致性不等于已发生事件 | obligation/prohibition 与否定绑定。 |
| MAY A | 文档在条件和范围内明示许可 P(A) | permission；不增加 A 的执行义务。 |
| SHOULD A / SHOULD NOT A | 建议及建议不执行，保留可辩护例外和极性 | recommendation + event 否定；不编译成无例外的 MUST。 |
| not required to A | 对执行义务的否定，不能推出禁止 A | 现有 requirement_kind=unknown 与 negation.target_kind=obligation。 |
| unless C, MUST A | 经确认的简单例外解释为未满足例外时的义务 O(A\|¬C) | exception + NOT 条件；不自动规定 C 成立时要做什么。 |

规范文本的事实描述、行为要求、设计目标和实现选择分开。MUST 约束合规行为，不是证明某次运行已经执行。MAY 也不能仅从“没有禁止”推得。普通小写 may/can 可能表示能力、可能性或许可，必须结合上下文；缺少大写规范词不表示文本没有要求。

当前词法器明确提出 MUST/MUST NOT、SHOULD/SHOULD NOT、MAY、REQUIRED、OPTIONAL 和 recommendation 类关键词的候选。完整 RFC 关键词覆盖、任意被动句和所有规范性句型不在本轮自动解释保证中；例如 SHALL 系列不能因为没有匹配而被当作无要求。所有源段仍保留在台账中。

## 3. 布尔条件、比较、量词及未知

条件语法对应已有 EVENT、COMPARE、AND、OR、NOT、unknown 节点。AND/OR 的结合和否定范围须明确；原文不能确定分组时保留 unknown。OR 不能默认选择一个分支或断言全部分支执行；互斥性由原文明示后保留 exactly_one，不能自行增加。

规范化条件的有限评估采用“真/假/未知”解释：NOT 未知仍未知；AND 有假则假、全部真则真，否则未知；OR 有真则真、全部假则假，否则未知。该表规定解释目标，现有核对器没有成为通用条件求值器。COMPARE 要求已绑定的操作数与比较域；只有文本操作数时仍是来源提案，不能作为运行值推理。

简单“Each party/session …”保留量词域、谓词及对象/会话范围。当前 context_bindings 只提取表面域和谓词，object_id 常为 unknown；没有域解析与来源审核，不执行对任意参与者或无限会话的量化证明。复杂量词嵌套、时间算术、概率断言与任意隐含前提保留原文并标明不支持。

未知状态为信息状态，不是布尔假值。source_context_missing、source_unspecified、representation_unsupported、extraction_error 等原因分开。要求“拒绝重复请求”不指定缓存、线性状态或数据库实现。只有新的有依据解释/补充与规定审核，才能改变对应未知字段；新候选仍未审核。

## 4. 重复模板及顺序前提

单次已声明严格顺序形成闭环时属于结构冲突。对携带非空、非单次标记 repeat_condition 的模板，闭环不足以证明同一运行实例的时间矛盾。当前 schema 缺少 occurrence-indexed 边，检查器返回 order.template_cycle_requires_review，并禁止用该循环直接证明同一次执行的双消费。

该处理不证明循环合法、不创造迭代实例、不删除回边。未知来源解释仍需审核。线性资源实际跨迭代如何重建也不由该处理解决。旧兼容检查路径保留原有行为；新报告应记录采用的代码版本。

## 5. 相对语义保真及核对分工

对任务 T、独立确认的要求 K 和候选 I，有限相对保真要求：

1. I 的确定性任务相关断言具有来源支持或明确标记的建模选择；两者不可混称。
2. K 中任务相关的重要要求有完整映射，或明确的不支持/未知说明；未知阻断与否由任务充分性审核决定。
3. 对有映射项，事件身份、参数、方向、条件、否定、情态、量词/会话范围及例外保持相同解释；不能加强或削弱原要求。
4. 叙述与结构、事实与关系之间没有未经解决的任务相关解释冲突。

这是相对于 K 和声明观察范围的判定，不是任意原文的形式等价。模型可以协助提出疑点，但不能自己认证 K。

确定检查：引用存在性、类型、重复 ID、精确来源位置及版本绑定。语义疑点：空映射、未映射原文、关系方向/条件/情态/范围未证明保留。`layer1_language_alignment.py` 的 preservation_unverified 正是后一类；无检测结果也不签发语义通过。

审核顺序为“确认来源解释 → 确认候选错误 → 形成具体修改授权 → 补丁及完整检查 → 新的未审核候选”。引用/哈希验证不能替代这条语义判断链。具体规则与数学模型见 [保证说明](../development/layer1-theory-rule-guarantees-20261002.md)。

## 6. 理论资源与实际采用部分

- [PDTB-3 手册](https://catalog.ldc.upenn.edu/docs/LDC2019T05/PDTB3-Annotation-Manual.pdf)：采用关系分类、参数片段与方向、显式/隐式区别，不继承一般语料准确率。
- [TimeML 规范](https://timeml.github.io/timeMLdocs/TimeML_1.2.1a.html)：采用事件/实例和时间关系区分，不继承协议成功前提或安全语义。
- [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119.html) 与 [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174.html)：采用要求强度及大写特殊含义；普通小写和无关键词规范句仍需上下文。
- [von Fintel 条件句综述](https://mit.edu/fintel/fintel-2011-hsk-conditionals.pdf)：采用条件、情态和量词组合需要语义范围分析的边界，不把任意英语条件句当作材料蕴含。
- [RARR](https://aclanthology.org/2023.acl-long.910/)：参考证据支持、尽量保留原候选的修订原则，不继承自然语言等价或密码协议正确性保证。
