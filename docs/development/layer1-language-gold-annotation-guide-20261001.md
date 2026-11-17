# 第一层语言关系独立标注说明

这份说明配合 `artifacts/layer1-language-relations-replay-20261001/source-only-gold-packet.json` 使用。标注包从冻结实验中按来源去重，含 16 份开发输入、578 个来源句段及其原文偏移。它**没有**系统的关系提案、候选事实或核对诊断；所有 `annotation` 初始为 `null`。当前八个协议族已参与方法设计，所以这份包只用于开发评测，不能作为未见协议盲测。

标注者先阅读完整 `source_text` 和相邻句段，再逐项填写。对标题、示例、目的说明、研究假设、规范要求分别标记 `source_role`；不要把研究攻击假设当成协议执行动作。每个需要保留的要求建立一条或多条关系记录，标出条件、例外、先后、成功前提、目的、并列/替代、要求强度、否定对象和量词范围。一个句段可以有多个关系。`if C, MUST A` 与 `A only if C` 的方向相反；`MAY` 不升级成义务；`before` 不表示先行事件必须成功；`to prevent` 不等于已经证明安全性质。

人工结果保存在**另一个文件**，保留原始空白包和 `packet_sha256`。评分入口接受下列结构。`gold_sha256` 是移除该字段后，对整个对象计算的 canonical SHA-256；哈希只绑定文件版本，不能证明审阅者身份。每个来源句段必须恰有一条 annotation；没有完成时评分器只报告缺失段，不输出精确率或召回率。

```json
{
  "schema_version": "sylph-tr.layer1-language-gold/1.0",
  "packet_sha256": "64位哈希",
  "case_id": "原标注包中的case_id",
  "source_sha256": "原标注包中的source_sha256",
  "reviewer_ids": ["独立标注者", "争议裁决者"],
  "adjudication_status": "final",
  "annotations": [{
    "segment_id": "source_0001",
    "source_role": "normative",
    "importance_for_modeling": "essential",
    "relations": [{
      "type": "conditional_trigger",
      "direction": "left_triggers_right",
      "condition_operator": "EVENT",
      "negation_scope": "none",
      "quantifier_scope": "unknown"
    }],
    "requirements": [{"kind": "obligation", "marker_text": "MUST"}],
    "unknown_reasons": []
  }],
  "gold_sha256": "64位哈希"
}
```

原文证据、左右事件偏移和争议说明应随人工审核记录保存，偏移相对于 `source_text`，左闭右开；跨句关系分别标出两个来源位置。`unknown_reasons` 只能使用 `original_unspecified`、`missing_context`、`representation_unsupported`、`extraction_error`。评分 1.1/1.2 中，前三类暂不进入精确率/召回率分母，并公开排除数量与覆盖率；`extraction_error` 保留在分母，不能用模型失败排除困难样本。若错误与其他原因并列，错误优先保留计分；标注者应尽量裁决单一原因。没有未知原因也不能省略 `relations` 和 `requirements`；确认没有关系或规范词时填空数组。两名审阅者的名字只是提交声明，程序无法核实其独立性，因此评分报告不会签发语义通过标签。

单案例评分命令：

```powershell
python tools/evaluation/score_layer1_language_relations.py --packet artifacts/layer1-language-relations-replay-20261001/source-only-gold-packet.json --gold path/to/human-gold.json --record path/to/relations.json --output path/to/new-score.json
```

需要统计重要陈述的**尚未完整映射**数量时，另加 `--alignment` 和 `--candidate`，评分器会先验证二者与来源记录的绑定。该数量不能直接称为真实语义遗漏；即便已有映射，条件、情态和范围仍须逐项审核。

真正的盲测还需另选不在八协议分析中的协议族与文档风格，先固定原文和标注，再运行系统。盲测答案不得进入解析模板、提示词或修订规则。

## 详细标注 1.1

旧 1.0 文件仍可读取，但仅支持标签比较。需要比较关系作用对象时使用 `sylph-tr.layer1-language-gold/1.1`，并重新计算该独立标注文件的 `gold_sha256`；不能改变已经归档的标注来替换旧得分。

每条关系增加 `left_span`、`right_span` 和显式的 `condition_tree`（无条件树时为 `null`）。片段统一为 `{ "start": 整数, "end": 整数, "text": "原文字面" }`，必须精确匹配本案例原文。EVENT 叶节点使用 `span`；NOT 使用 `argument`；AND/OR 使用 `arguments`；原文比较可用 COMPARE、`comparator` 和 `left_span/right_span`。评分比较完整树、左右作用对象与否定位置，AND/OR 子节点顺序可交换，但分组仍有区别。当前使用精确偏移比较，不是宽松的语义同义匹配。

每条要求增加 `event_span` 与 `scope`，明确该情态约束哪项动作及什么范围。明确否定目标时，可添加 `negation_binding: { "target_kind": "event/obligation/condition 中的一项", "scope_span": 片段 }`；明确量词绑定时，添加 `quantifier_binding`，包含 `quantifier_span`、`domain_span` 和 `predicate_span`。未知时用 `null` 或暂不填写，并在审核备注中说明，不能猜测。

当前关系记录 1.1 的 context_bindings 会为部分简单主体量词提出量词、域和谓词片段，也记录条件否定、动作禁止和义务否定的范围；这些全部是待审核来源提案。评分 1.2 增加比较式、复合条件否定和简单量词绑定比较。范围不明确时仍不产生已确定绑定；评分器把人工已确定但系统未提供的绑定记为 FN，不会把词法命中算成绑定正确。合成最小对照测试用于验证评分算法，不能作为真实协议的独立金标。新台账可将同一原目录片段细分为多个列表陈述，标注包原有 segment_id 和分母保持不变；该段的标注应覆盖其全部重要子项。

新增的 [NTS 与 Noise 来源包](../../artifacts/layer1-language-blind-source-reserve-20261001-v2/source-only-blind-packet.json) 共 241 个句段，全部标注为空。它绑定的是本轮试点代码快照；原始全文和精确截取范围同时保存，便于补充上下文。它只是盲测来源储备，没有独立标注或运行分数。最终盲测须先固定最终执行代码和独立答案；依据盲测答案修改系统后，该材料就应转为开发数据。
