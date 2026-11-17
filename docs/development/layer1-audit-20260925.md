# 六模块解译审查：2026-09-25

本次检查当前代码和真实运行入口，使用既有测试夹具、离线输入变异和模拟模型响应复现。线上模型调用为 0；没有修改产品代码。下列发现尚未修复。

现有哈希和待复核状态可以保留版本边界，但仍存在修正授权过宽、遗漏缺少补回通路、异常诊断失败和前后端数据不一致的问题。之前的 337 项回归通过不能覆盖本次新反例。

## 1. P1：一个密钥引用错误就能授权删除整条密码操作

位置：`src/sylph_tr/requirements/layer1_source_repair.py:199`，以及该文件的 `remove_fact` 分支。

复现：从结构有效的候选出发，只把一条密码操作的 `key` 改成不存在的 ID。正确的密钥对象仍在对象表里。主机诊断为 `reference.missing`，却同时将整个操作加入 `remove_fact_ids`。提交删除该操作的补丁后，完整编译和草稿检查通过。

实际结果：`remove_authorized=true`、`patch_accepted=true`、`draft_created=true`、`consistent=true`。该操作及两条关联关系被删除，对应原文陈述被降为 `unresolved`。整个过程没有提供来源语义审核。

原因：删除授权只看报错字段是否要求 `state`／`key`，没有要求目标必须是已确认错误的状态或密钥事实，也没有区分引用笔误与事实本身不成立。

影响：错误的字段引用能被转化成已知行为的丢失，结构通过率可能随之提高。陈述仍保留为未知并不能证明这种删除忠实于原文。

建议：单纯引用错误只授权修正引用字段；整条事实的删除需单独的来源依据及审核授权，且保留仍被原文支持的行为。

证据：`artifacts/layer1-audit-20260925/reproduce_repair_scope.py` 和同名 `.json` 中的 `delete_operation_for_key_typo`。

## 2. P1：模型漏提后，人工纠正无法形成新候选

相关位置：

- `requirements/source_agreement.py:50`：只把 `specified` 字段发给来源筛查，返回的疑点也只能针对这些字段。
- `requirements/source_review.py:64`：人工复核只能选择模型已提出的疑点 ID。
- `requirements/requirement_outline.py:243`：带来源审核的草稿一旦结构被人工修改，直接拒绝。
- `apps/benchmark-web/app/components/StructuredFactFields.tsx:84`：界面仍提供“明确回答或更正此字段”。

复现一：把原文已经规定的检查条件从 `specified` 改为 `not_stated`。结构检查仍通过，但来源筛查请求中不再包含这个字段；即使模型报告该遗漏，也因 `path is not a unique specified field` 被拒绝。

复现二：模型报告零疑点，人工完成来源复核后，通过界面对应的字段回答合同补填一个未知字段。后端返回 `source_review.binding: changed structure requires a new candidate review`。保持原候选不改则可确认。人工新增一个疑点也会被拒绝为未知 ID。

影响：正确的“候选变化后必须重新审核”要求没有配套的新候选创建通路。对象表第一次漏提的对象也会受到类似限制：一旦后续事实诚实保留为未知，就没有对应诊断来授权补回。

建议：提供“人工发现遗漏／更正字段 → 带来源证据的新候选 → 原子检查 → 新审核”入口；来源检查增加从原文陈述到候选的覆盖方向，并允许区分原文未规定与模型漏提。

证据：`reproduce_repair_scope.json` 中的 `source_specified_but_marked_unknown`；`reproduce_review_ui.py` 与 `review-ui-audit-results.json` 中的人工修改复现。

## 3. P1：部分合法 JSON 会让诊断器崩溃，首次提取记录来不及保存

位置：`runtime/api/runtime_clarification.py:178` 在保存 `extraction-0` 之前执行候选检查；`requirements/layer1_source_repair.py:188` 假定结构是字典，`:190` 假定 schema 的预期类型可作字典键。

六组入口对照：

- `structure: null`：抛 `AttributeError`，没有 `extraction-0.json`。
- `sections: null`：抛 `TypeError: unhashable type: 'list'`，没有 `extraction-0.json`。
- 错误 schema 版本：正常保存首次失败记录，再返回范围诊断。

前两组在来源筛查开、关两种设置下均复现。开启筛查的 `sections: null` 还先消耗一次模拟来源筛查调用，再在主机诊断时崩溃。

影响：合法 JSON 的结构错误没有被转换成预期的机器可读失败记录，提取层的逐轮追踪链断开。这里确认的是提取记录缺失；不据此断言线上提供方的底层响应日志一定不存在。

建议：收到响应后先持久化原始响应，再进行形状检查；schema 失败时诊断代码不得继续假定候选内部类型正确。确定性检查应先于依赖候选形状的来源模型调用。

证据：`artifacts/layer1-audit-20260925/reproduce_review_runtime.py`；`runtime-audit-20260925T010017713323Z/report.json`。

## 4. P2：确认响应与前端备选条件检查的数据位置不一致

位置：`apps/benchmark-web/app/lib/requirementClarification.ts:123` 只检查顶层 `record.structure.logic_groups`；后端确认响应的结构实际位于 `generation_input.layer1_output.structure`。确认后的界面提示也读错位置。

用真实确认响应喂给前端函数：实际存在 1 个备选逻辑组，顶层 `structure` 不存在；前端返回“没有待选备选条件”，相应的生成阻止逻辑放行。

影响：用户会收到错误的生成可用提示，前端原有防线失效。这里没有证明后端所有准入检查都会放行。

建议：让前端统一读取草稿和确认记录的结构位置，并用后端实际返回值做接口测试。原有前端测试手工构造了含顶层结构的确认记录，因而没有发现这一差异。

证据：`review-ui-audit-results.json`；前端函数实际读取的后端返回保存在 `ui-actual-resolved-record.json`。

## 5. P2：成功修正的响应丢失后，旧记录不能指向新候选

位置：`runtime/api/runtime_clarification.py:516` 拒绝在已经产生子候选的父记录上再次修正；`:599` 开始的查询入口不返回子候选关联。

复现：成功修正后仅保留旧记录 ID，读取旧记录得到的内容不含新 ID；再次修正报 `continue review on the repaired child candidate`。新 ID 存在于主机内部的 `source-repair` 文件，现有界面恢复入口却无法获取。

影响：网络中断或页面关闭后，用户不能通过旧 ID 继续这条审核流程。

建议：查询返回父子修订关联；已经成功完成的重复修正请求返回现有子候选或其 ID，保持调用幂等。

证据：`reproduce_review_ui.py` 与 `review-ui-audit-results.json` 中的父子候选恢复复现。

## 6. P2：本地 schema 校验漏掉字符串长度上限

位置：`requirements/layer1_schema.py:60` 声明文本最多 3000 字符；`generation/json_schema.py:203` 的字符串分支只检查 `pattern` 和 `minLength`。

完整入口复现：给密码操作的 `composition.value` 填入 3001 字符，`inspect_candidate → compile_anchored_extraction → build_outline` 全部通过，草稿保留超长字段。

影响：`schema_passed` 与系统声明给提供方的 schema 合同不完全一致。这是格式约束漏验，不是语义通过。

建议：补齐 `maxLength` 等实际使用的校验规则，并对系统支持的 schema 关键字建立合同对照。

证据：`reproduce_schema_limits.py`、`schema_limits_reproduction.json`；补充记录为 `schema_checks_audit.json`。

## 需要补强，但不应夸大为全面绕过的问题

- `before(role → operation)`、`verifies(role → key)` 的两端 ID 存在时，一致性检查可能静默跳过相应关系。当前关系合同的端点类型还没有完整定义，后续也会把关系列入待审核，所以这是关系类型和诊断的补强项，不能据此声称已通过全部语义审核。
- 恢复界面从 `input.outline_format` 读取模式，而草稿输入未保存这个字段。恢复新模式草稿时可能显示兼容模式，随后再次提取的配置发生变化。应保存模式或从版本字段可靠恢复。

优先顺序：先收紧删除授权、建立人工修改的新候选通路、保证异常落盘；再补前后端合同、修订恢复与 schema 约束。这些发现指向工程实现缺口，尚不足以否定六模块划分本身。
