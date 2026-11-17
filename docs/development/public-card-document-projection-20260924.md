# 公共知识卡正文检索投影 1.1／1.2（开发开关）

当前 BM25/RRF 排序器的旧版文档分析只读取知识卡顶层的 `semantic_intent`。例如 v4 HOTP 卡的 `reference_fragment` 有 `lockout`，但旧版对这个词给三张卡的词法分数均为 0。这是索引文本选择的缺口，不等于该卡对任意任务都适用。在允许该卡的开发隔离策略下，`OTP lockout` 从旧版零张卡变成 1.1 交付 HOTP 卡；这项回归同时检查了最终交付结果，而不只检查排序分数。

新增显式 `document_analysis_revision=1.1`：对公共卡只分析顶层语义意图与 `knowledge` 内的输入、输出、前提、状态效果、负面条件、抽象、原文参考片段和使用说明；卡片 ID、来源 URL、发布谱系及审计字段不参与相关性打分。来源与卡片完整内容仍进入哈希及宿主适用性检查。原子算子保持原分析方式，隔离和硬性检索锚点仍先于排序生效。`negative_conditions` 和 `usage_notes` 中的词只是检索线索，不能当成适用性或协议事实的证明。

默认仍为 1.0。离线 A/B/C spec 可写 `document_analysis_revision: "1.1"`；正式运行时仅在启用文本 RAG 时可设置环境变量 `SYLPH_TR_PUBLIC_CARD_ANALYSIS_REVISION=1.1`。两者的记录均绑定分析版本，A/B/C 三路必须一致；版本不明或不同步时拒绝。旧索引结果和历史哈希不覆盖。该开关仅改变公共卡排序，不改变第一层事实、模型输入合同或既有协议生成准入。

[v16 RFC 离线预览](../../artifacts/layer1-handoff-20260923/rfc-rag-abc-preview-v16.json)在 v15 的 v4 待审目录、v12 第一层候选和相同查询上重放两案六路。入选卡片集合不变；DPoP 的 A 路两张卡顺序由 JWS、Tamarin 变为 Tamarin、JWS，其余顺序不变。两案六路均无事实或关系遗漏，模型和证明器调用均为 0。这只能说明排序算法的输出发生变化；没有独立相关性标签、已审公共发布或第二层建模质量证据，不能据此默认启用 1.1。

同一目录对 `one-use consumption` 仍交付零张卡，因为 Tamarin 卡的主题锚词含 `one-time` 而不含 `one-use`。这是另一个待标注的召回缺口，不能仅凭词形相近就改写适用性或来源判断。反过来，`garbled circuit oblivious transfer` 会在纯正文排序中因 HOTP 卡的“transfer HOTP semantics”获得弱词法分数；正式检索的 HOTP/OTP 主题锚点将其排除。说明新正文投影会同时增加有效命中与词面误召回，不能只看正例或只报排序分数。

下一步给正文命中、相似但不适用、来源字段伪命中和无相关结果分别制作独立标签，再比较检索准确性、下游语义保真与成本。HOTP 卡虽含 `lockout`，其他任务的协议族隔离仍可正确排除它；不要为了制造命中而放松隔离。

已准备[12 个开发查询、36 个空白卡片判断](../../artifacts/layer1-handoff-20260923/public-card-relevance-review-v1/review-packet.json)，并将[旧版/1.1 词法输出](../../artifacts/layer1-handoff-20260923/public-card-relevance-review-v1/ranker-observations.json)放在独立文件。审核包提供情境、当前三张开发卡、`answer_in_corpus`、相关性及适用性的空白字段；不向审阅者展示排序。12 个查询是分析者选取的开发探针，包含正文命中、无知识和表面词相似的负例，不能冒充独立抽样。新版在 7 个查询上改变了正分候选集合，其中既有正文召回，也有 `transfer` 等额外词面匹配。36 项尚无审阅裁决，不能计算或声称独立相关性提升。脚本拒绝覆盖被填写的审核包。

[提交模板](../../artifacts/layer1-handoff-20260923/public-card-relevance-review-v1/review-submission-template.json)与原始审核包分开。审阅者应复制模板后填写，保留原包及算法输出不变：每个查询填 `answer_in_corpus` 和依据；每个查询×卡片填相关性 `0`（不相关）、`1`（主题相关但未直接回答）、`2`（直接回答），再填适用性 `ready`、`needs_dependency`、`unknown`、`conflict` 或 `not_relevant` 及依据。`unknown` 不能算作不适用负例。完整提交须绑定原包哈希，所有 12×3 项齐全且“库中有答案”与直接回答判断一致；评分器拒绝空白、重复、矛盾、混入算法输出或篡改来源材料。`reviewer_id`/`review_kind` 仍是自报字段，机械校验不能认证独立身份或语义判断。

审核完成后才可运行：

```powershell
python tools/evaluation/score_public_card_relevance_review.py --packet artifacts/layer1-handoff-20260923/public-card-relevance-review-v1/review-packet.json --observations artifacts/layer1-handoff-20260923/public-card-relevance-review-v1/ranker-observations.json --submission <已填写的新文件.json> --output <新的报告.json>
```

报告分别给出直接答案和 `ready` 答案的前三名命中，以及无答案查询出现正词法分数的次数。它只评估纯词法排序，不包含宿主隔离、主题锚点后的最终交付，也不评价知识来源正确性、第二层生成或协议安全。目前模板仍全空；尝试评分被拒绝且没有生成正式分数报告。

## 1.2：负面条件不再制造正向检索命中

1.1 把 `negative_conditions` 一并用于正向词法排序，会产生一种可复现的伪命中：普通签名卡仅在负面条件中写着“`message recovery is not supported`”，查询 `message recovery` 却得到正分。显式选择 `document_analysis_revision="1.2"` 时，这一字段不参与 BM25、重叠、CJK 后备和标识符通道的正向评分；其余正文字段和宿主的结构化适用性检查保持原样。卡片若由其他正向证据选中，仍会完整交付负面条件；自由文本负面条件并未变成宿主可执行的排除规则，也不能把“未命中”解释为条件已满足。

1.2 的公共卡投影版本为 `sylph-tr.public-card-text-projection/1.2`，集合排序收据为 `sylph-tr.public-subset-ranking/2.2`，整体检索排序收据为 `sylph-tr.semantic-action-ranking/2.2`。版本进入查询、排序、检索上下文及 A/B/C 比较的绑定；三路混用或改写版本会被拒绝。默认仍为 1.0，1.1 的既有输出和哈希不重写。离线比较可显式传入 1.2；运行时仅在启用文本 RAG 时通过 `SYLPH_TR_PUBLIC_CARD_ANALYSIS_REVISION=1.2` 选择。

这项修复只覆盖“相关词仅出现在 `negative_conditions`”的情况。若同一词同时出现在引用片段或使用说明中，它仍可能获得正分；逻辑上的不适用必须由单独的适用性判断处理。反过来，如果用户是在询问一个限制条件，而限制只写在负面字段，1.2 也可能漏掉有用的警示卡；后续需要单独的限制条件检索通道和标签，不能把本次排除推广成普遍规则。目前没有独立相关性标签，也没有正式已审知识发布，不能宣称 1.2 提高了真实检索准确率或第二层建模质量。已用合成硬负例、A/B/C 版本绑定和相关回归验证其机械行为；正式比较仍等待上述审核包填写后进行。

[单独的 1.0／1.1／1.2 排序观察](../../artifacts/layer1-handoff-20260923/public-card-relevance-review-v1/ranker-observations-v12.json)复用原来 12 个盲审查询和 36 项空白判断，不更改审核包或旧观察文件。三版正分候选集合仅在 q06 有差别：1.1 给 JWS 与 HOTP 卡正分，1.2 只给 JWS 卡正分。该观察由固定 v4 待审卡、固定查询和排序器重建，模型与证明器调用均为 0；它并未判定哪张卡真正相关。评分入口可在同一份完整审核提交上输出三版结果，且拒绝即使重算哈希的观察文件篡改。重新生成独立观察文件：

```powershell
python tools/evaluation/build_public_card_relevance_review_packet.py --with-v12-observations
```

正式审核提交仍要先填写原来的盲审模板；填写前不得把合成测试标签当成审阅结论。评分时将 `--observations` 指向 `ranker-observations-v12.json`，旧 1.0／1.1 文件仍可按原合同评分和复现。

为检查“删除负面字段是否丢失有用警示”，另建[盲审包 v2](../../artifacts/layer1-handoff-20260923/public-card-relevance-review-v2/review-packet.json)及[三版算法观察](../../artifacts/layer1-handoff-20260923/public-card-relevance-review-v2/ranker-observations-v12.json)。前 12 个查询与 v1 完全相同，追加两个分析者设计的限制条件询问：q13 问每次创建新 permission 是否保证一次性接受，q14 问 JWS 中的 JWK 能否直接确认签名者。共 14 个查询、42 个空白卡片判断；旧包、旧标签入口和旧算法文件均不覆盖。当前词法输出显示 1.1 对两案分别召回 Tamarin 与 JWS 卡，1.2 对这两张目标卡均不给正分；这是**可复现的潜在漏召回**，而非独立审阅给出的效果分数。合成测试中人为把这两张卡设为直接答案，只用于检查评分公式会将它们计为 1.2 漏召回，不是正式判断。

```powershell
python tools/evaluation/build_public_card_relevance_review_packet.py --with-limitation-queries --with-v12-observations
```

v2 与 v1 有不同的审核包哈希，提交不得跨包复用。1.2 在完成限制条件查询的独立裁决与完整交付检查前继续保持显式实验选项，不能作为默认排序；后续应比较“正向建模建议”和“限制／警示”分开的检索通道，而非一律丢掉负面条件。
