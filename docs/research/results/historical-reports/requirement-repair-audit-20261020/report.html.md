# 修复模块问题审计与执行提示词

<h1>需求解译修复模块：问题审计与修复提示词</h1>
<p>本次在需求解译草稿修复路径中定位 26 项问题、策略不足和边界。三个 P0 是必要内容删减、已知签名载荷置空、错误密码覆盖。完整清单区分代码缺陷、能力限制和实验验证缺口；不宣称穷尽整个项目所有修复子系统的潜在错误。</p>
<p>P0 表示本次内容质量修复的优先级。这些待审提案没有获得人工确认、独立保真或安全证明，不能把内容缺陷描述为已绕过这些准入环节。</p>
<p>当前六个关键文件与实验快照相同。现有 60 个相关测试通过；离线 7 个探针、14 次已发布语义变更重放确认额外问题；5 个有内容问题的变更轮次已回存。本次没有真实模型调用，没有修改生产修复器或旧实验数据。</p>
<p><span>完整、可直接执行的修复提示词</span> · <span>完整问题 JSON</span> · <span>离线证据</span> · <span>测试记录</span></p>
<h2>问题索引</h2><table><tr><th>ID / 优先级</th><th>类别</th><th>问题</th></tr>
<tr><td><a href="#A01">A01 / P0</a></td><td>实证缺陷</td><td>有效引文可绕过必要载荷的保留检查</td></tr>
<tr><td><a href="#A02">A02 / P0</a></td><td>实证缺陷</td><td>已知签名载荷可清空成 null 并发布</td></tr>
<tr><td><a href="#A03">A03 / P0</a></td><td>实证缺陷</td><td>错误引用和密码覆盖的内容检查不足</td></tr>
<tr><td><a href="#A04">A04 / P1</a></td><td>实证缺陷</td><td>空壳密码关系被作为推进和完成处理</td></tr>
<tr><td><a href="#A05">A05 / P1</a></td><td>策略不足</td><td>角色到身份值及内部名称的修复路径不完整</td></tr>
<tr><td><a href="#A06">A06 / P1</a></td><td>实证缺陷</td><td>密码输出、接收、比较和目标引用缺少整链一致性修复</td></tr>
<tr><td><a href="#A07">A07 / P1</a></td><td>策略不足</td><td>字段范围缺少完成修复所需的依赖闭包</td></tr>
<tr><td><a href="#A08">A08 / P1</a></td><td>实证缺陷</td><td>未改值的补丁也会永久占用完成状态</td></tr>
<tr><td><a href="#A09">A09 / P1</a></td><td>实证缺陷</td><td>字段一旦处理就退出，部分关系难以继续补全</td></tr>
<tr><td><a href="#A10">A10 / P1</a></td><td>实证缺陷</td><td>元数据也被要求提供新的事实引文</td></tr>
<tr><td><a href="#A11">A11 / P1</a></td><td>策略不足</td><td>无关补丁共用一包原子事务，阻塞有效工作</td></tr>
<tr><td><a href="#A12">A12 / P1</a></td><td>实证缺陷</td><td>遗漏空集合键会关闭原本支持的追加入口</td></tr>
<tr><td><a href="#A13">A13 / P1</a></td><td>实证缺陷</td><td>结构候选被拒后没有反馈真正的补丁</td></tr>
<tr><td><a href="#A14">A14 / P1</a></td><td>实证缺陷</td><td>反馈前八条常是旧提示，真正的新冲突被遗漏</td></tr>
<tr><td><a href="#A15">A15 / P1</a></td><td>策略不足</td><td>重复和推进指纹没有区分语义与表示变化</td></tr>
<tr><td><a href="#A16">A16 / P1</a></td><td>策略不足</td><td>案例查询主要由范围组名推导，缺少具体故障特征</td></tr>
<tr><td><a href="#A17">A17 / P2</a></td><td>策略不足</td><td>检索没有拒选与完整适用性契约</td></tr>
<tr><td><a href="#A18">A18 / P1</a></td><td>实证缺陷</td><td>内容有问题的补丁可回存为可检索案例</td></tr>
<tr><td><a href="#A19">A19 / P1</a></td><td>策略不足</td><td>上下文只有局部字符预算，整请求仍很大</td></tr>
<tr><td><a href="#A20">A20 / P1</a></td><td>实证缺陷</td><td>案例上下文未进入通用证据适配器</td></tr>
<tr><td><a href="#A21">A21 / P1</a></td><td>能力边界</td><td>提供方格式错误、余额失败与可恢复工作缺少细分</td></tr>
<tr><td><a href="#A22">A22 / P2</a></td><td>策略不足</td><td>运行原因和界面不足以解释修复质量</td></tr>
<tr><td><a href="#A23">A23 / P1</a></td><td>验证缺口</td><td>测试充分覆盖控制流程，缺少真实语义回退反例</td></tr>
<tr><td><a href="#L01">L01 / P1</a></td><td>能力边界</td><td>当前 IR 的密码原语能力限制修复上限</td></tr>
<tr><td><a href="#L02">L02 / P2</a></td><td>能力边界</td><td>修复入口依赖可编辑的类型化草稿</td></tr>
<tr><td><a href="#L03">L03 / P1</a></td><td>验证缺口</td><td>当前实验只能评价整套冷启动策略的表现</td></tr>
</table><h2>逐项证据与验收</h2>
<details id="A01"><summary>A01 · P0 · 有效引文可绕过必要载荷的保留检查</summary>
<p><b>问题：</b>case_guided 的 proposed(address) 只看补丁有引文和 proposed 标记；非空替换列表由此可以移除已有成员。原文中的身份、签名、会话密钥被删除后仍可能发布待审结果。出处检查不能提供这种语义删减许可。</p><p><b>证据：</b>Otway–Rees r01/r03、Yahalom r03、SigFox r01/r02、X.509 r03 的实际差异；离线重放仍被当前门禁接受。</p>
<p><b>代码：</b><span>review_auto_repair.py:168</span> · <span>review_auto_repair.py:204</span></p>
<p><b>修复方向：</b>以源文中的发送、保护和核验义务及可审计变换检查替代“有引文即可删除”。保留内容在正确的加密/签名和发送路径中的含义，不机械保留错误的旧字符串。</p><p><b>验收：</b>阻止删除 A/B、kab、sig 及密文改明文；允许把原先错误但已声明的载荷替换为正确载荷。</p></details>
<details id="A02"><summary>A02 · P0 · 已知签名载荷可清空成 null 并发布</summary>
<p><b>问题：</b>新增 needs_clarification 被全部排除在新冲突门禁之外；标量没有与非空列表相同的退化约束。已明确 message_ref 改成 null 可以成为 proposed。</p><p><b>证据：</b>offline-probes.json clear_known_message_ref：authentications/AliceAuthentication/message_ref 从 auth_transcript 改为 null 后发布。清空 evidence_ref 的反例被拒，不能把所有字段都描述为可绕过。</p>
<p><b>代码：</b><span>review_auto_repair.py:216</span> · <span>review_auto_repair.py:222</span> · <span>requirement_review_correction.py:308</span></p>
<p><b>修复方向：</b>区分源文确有不确定性的修订与把已知事实降为未知；精确分类新增澄清原因，保留不完整建议但不将信息丢失算推进。</p><p><b>验收：</b>该最小例子不能再作为有效修复推进；正确的信息纠正仍可执行，不得全局禁止 null。</p></details>
<details id="A03"><summary>A03 · P0 · 错误引用和密码覆盖的内容检查不足</summary>
<p><b>问题：</b>引用存在、附有真实引文或诊断减少，不足以验证它是否为正确的签名对象、哈希输入或受保护载荷。</p><p><b>证据：</b>EDHOC r02 新哈希遗漏输入；SigFox r02 签名对象改成 na 且发送明文；X.509 r03 把密文引用换为 encData。</p>
<p><b>代码：</b><span>review_auto_repair.py:158</span> · <span>repair_cases.py:27</span> · <span>requirement_semantic_plan.py:109</span></p>
<p><b>修复方向：</b>生成类型化语义差异与源文保护层/输入项检查；在支持范围内核对完整输入和连接，不能把字符串存在当内容正确。</p><p><b>验收：</b>对三种错误均给出具体违反项；有用的 KEMTLS Finished 局部修复保留。</p></details>
<details id="A04"><summary>A04 · P1 · 空壳密码关系被作为推进和完成处理</summary>
<p><b>问题：</b>部分草稿允许空字段是合理设计，但新关系的密钥、密文、解密输出为空且 message_ref 指向网络消息时，仍可能被发布、完成和回存。需要把不完整提案与义务修复分开。</p><p><b>证据：</b>NSPK r02/r03、Woo–Lam r03 以及 Otway–Rees r01 的关系；A02 所用新澄清豁免也放过大量新缺口。</p>
<p><b>代码：</b><span>structured_requirement_review.py:41</span> · <span>review_auto_repair.py:216</span> · <span>runtime_requirement_repair.py:404</span></p>
<p><b>修复方向：</b>保留有用部分输出供审阅，增加完整连接义务和进度类别；不完整关系继续修复，不进入语义成功或可用语义案例。</p><p><b>验收：</b>追加有意义但未接通的关系被标为 incomplete，不能显示为该工作项已解决。</p></details>
<details id="A05"><summary>A05 · P1 · 角色到身份值及内部名称的修复路径不完整</summary>
<p><b>问题：</b>角色和消息中的身份数据需要区分；当前草稿可同时有角色 A 和“引用未声明 A”。在没有补身份值的工作项里，模型通过删 A/B 减少错误。</p><p><b>证据：</b>Yahalom r03、Otway–Rees r01/r03 初稿的 references undeclared A/B 与后续删除；实验字段优先级通常未包含 base_values 追加。</p>
<p><b>代码：</b><span>structured_requirement_review.py:35</span> · <span>requirement_review_correction.py:42</span> · <span>run_autosm18_case_repair.py:142</span></p>
<p><b>修复方向：</b>对源文明示的身份发送建立可审计的角色/身份值映射和内部命名修复；表示选择与公开知识、初始化事实分开。</p><p><b>验收：</b>A/B 保留在正确消息中，不要求作者命名内部 ID，也不擅自增加公开知识假设。</p></details>
<details id="A06"><summary>A06 · P1 · 密码输出、接收、比较和目标引用缺少整链一致性修复</summary>
<p><b>问题：</b>只修一处引用不能修复所有消费者；消息 ID、数据值、签名证据、验证结果和本地/收到实例应明确区分。不能仅凭同名比较断言错误，也不能把同名填回算已完成。</p><p><b>证据：</b>KEMTLS r02 的接受条件已改为 ServerFinishedMAC_Verified，但 security_intents 仍为 ServerFinishedMACVerified；NSPK、Woo–Lam 的本地/收到 nonce 仍未完整绑定。</p>
<p><b>代码：</b><span>review_dependencies.py:36</span> · <span>runtime_requirement_repair.py:332</span></p>
<p><b>修复方向：</b>围绕实际产生者/消费者做一致性工作项；生成者与转发者分开，收到实例与本地预期值按消息和角色实例区分。</p><p><b>验收：</b>修正别名时更新所有获准消费者；转发不被改成重新加密；同名实例有可检查的来源绑定。</p></details>
<details id="A07"><summary>A07 · P1 · 字段范围缺少完成修复所需的依赖闭包</summary>
<p><b>问题：</b>API 固定最多 16 个字段；实验按消息等字段排序选范围，没有确保声明、关系、发送、验证消费者在同一可完成工作项内。</p><p><b>证据：</b>selected-targets.json 与 KEMTLS 残留目标引用、身份值缺少追加范围；这是修复范围和实验选择的共同限制。</p>
<p><b>代码：</b><span>requirement_review_correction.py:114</span> · <span>runtime_requirement_repair.py:194</span> · <span>run_autosm18_case_repair.py:142</span></p>
<p><b>修复方向：</b>启动前规划有界的依赖工作项并展示范围；超范围则明确所需字段或拆成后续项，不能运行中擅自扩权。</p><p><b>验收：</b>同一次修复能更新必要声明和消费者；与该义务无关的已确认内容保持不变。</p></details>
<details id="A08"><summary>A08 · P1 · 未改值的补丁也会永久占用完成状态</summary>
<p><b>问题：</b>completed_proposal_targets 加入所有 correction_audit 的 target，不检查前后值是否相同。</p><p><b>证据：</b>SSH r02 首轮五个语义 no-op 被列为 completed，第二轮从允许目标中消失。offline-probes.json 已复核。</p>
<p><b>代码：</b><span>runtime_requirement_repair.py:404</span> · <span>runtime_requirement_repair.py:332</span></p>
<p><b>修复方向：</b>分别记语义修改、证据修改与 no-op；完成由义务满足决定。</p><p><b>验收：</b>混合了引文修复的 no-op 不妨碍之后真正修复该字段；引文改善仍被如实记录。</p></details>
<details id="A09"><summary>A09 · P1 · 字段一旦处理就退出，部分关系难以继续补全</summary>
<p><b>问题：</b>除 no-op 外，真实但部分的修改也被一次性标记完成；追加的关系字段不在原固定授权列表内，剩余轮次无法逐步完善。</p><p><b>证据：</b>NSPK 空密文关系、Woo–Lam 空共享密钥连接与 terminal human_review_required；控制器按触及 target 排除后续操作。</p>
<p><b>代码：</b><span>runtime_requirement_repair.py:259</span> · <span>runtime_requirement_repair.py:404</span> · <span>requirement_review_correction.py:101</span></p>
<p><b>修复方向：</b>以工作项剩余义务管理多轮；为新增对象建立在既有授权内可审计的后续编辑机制。</p><p><b>验收：</b>第一轮部分关系能在原预算内继续接通；不允许借新增关系编辑无关字段。</p></details>
<details id="A10"><summary>A10 · P1 · 元数据也被要求提供新的事实引文</summary>
<p><b>问题：</b>apply_correction 在区分操作类型之前对每个 patch 强制非空新引文，内部地址/问题 target 重定向也受同一规则。</p><p><b>证据：</b>合并后的新版 61 轮引文类拒绝中，46 轮缺新引文的项目只涉及 issues/provenance 元数据。不能据此认定其余补丁一定正确。</p>
<p><b>代码：</b><span>requirement_review_correction.py:293</span> · <span>requirement_review_correction.py:296</span> · <span>runtime_clarification.py:470</span></p>
<p><b>修复方向：</b>宿主确定性处理可验证地址/空白；元数据用自己的可核对前提，事实修改继续有源文依据。</p><p><b>验收：</b>元数据无需制造事实引文；伪造、错误位置及事实变更仍被拒绝或明确标为未核实。</p></details>
<details id="A11"><summary>A11 · P1 · 无关补丁共用一包原子事务，阻塞有效工作</summary>
<p><b>问题：</b>任一 patch 的 schema/引文错误会使全部事务失败；规划层没有区分独立元数据与应一起修复的密码依赖项。原子性本身应保留在相关事务内。</p><p><b>证据：</b>NSPK r02 首轮 issues/4/target 无引文，使同包其他修改一并失败；元数据拒绝在实验中反复出现。</p>
<p><b>代码：</b><span>requirement_review_correction.py:253</span> · <span>runtime_requirement_repair.py:352</span></p>
<p><b>修复方向：</b>规划独立事务；元数据可单独处理，密码生成/发送/验证链保持原子提交。</p><p><b>验收：</b>独立坏元数据不回滚另一独立好事务；相关密码链不会被拆成有误的半成品。</p></details>
<details id="A12"><summary>A12 · P1 · 遗漏空集合键会关闭原本支持的追加入口</summary>
<p><b>问题：</b>correction_fields 只为 plan 中已有的 group 广告 append_rows；可选 encryptions 缺键和空数组行为不同。</p><p><b>证据：</b>offline-probes.json：缺 encryptions 时无追加入口，加空数组后有；正式实验前对此做过共同准备适配，生产逻辑仍如此。</p>
<p><b>代码：</b><span>requirement_review_correction.py:70</span></p>
<p><b>修复方向：</b>按实际 schema 对可选集合提供确定性的空槽规范化，保存前后及哈希，不创造协议事实。</p><p><b>验收：</b>缺键和空集合具有相同可用操作，历史生产失败不被重记成功。</p></details>
<details id="A13"><summary>A13 · P1 · 结构候选被拒后没有反馈真正的补丁</summary>
<p><b>问题：</b>feedback_context 只取 child.failed_patch；通过 apply_correction 后再被 validate_transition 拒绝的候选，修改在 correction_audit 中，failed_patch 通常不存在。</p><p><b>证据：</b>Example r02 首轮 new_conflict 的 previous_failure.rejected_patch=null；离线探针确认。</p>
<p><b>代码：</b><span>repair_cases.py:198</span> · <span>repair_cases.py:207</span></p>
<p><b>修复方向：</b>按本轮父子 audit 差量构造被拒修改的目标、前后值、操作和依据，绑定父版本。</p><p><b>验收：</b>typed rejection 与 schema rejection 都反馈实际尝试，不能混入旧轮次补丁。</p></details>
<details id="A14"><summary>A14 · P1 · 反馈前八条常是旧提示，真正的新冲突被遗漏</summary>
<p><b>问题：</b>反馈按 child.issues 的顺序切前八条，未计算本次门禁引入/保留的真实违反项。</p><p><b>证据：</b>Example r02 的 duplicate_value 不在反馈中，实际送出的八条主要是旧 source_evidence/model_question；probe 已确认。</p>
<p><b>代码：</b><span>repair_cases.py:206</span> · <span>review_auto_repair.py:211</span></p>
<p><b>修复方向：</b>返回稳定、结构化的本次拒绝原因和最小相关上下文，优先新问题再旧问题，明确遗漏。</p><p><b>验收：</b>引入重复值、重复 ID、签名覆盖丢失等都能在下一轮看到具体目标与原因。</p></details>
<details id="A15"><summary>A15 · P1 · 重复和推进指纹没有区分语义与表示变化</summary>
<p><b>问题：</b>candidate_key 包含 proposal/引文；patch 指纹包含引文及 patch 顺序。仅改排版或引文可能避开语义重复检测；失败后仍对同一大范围、同一类案例重试。</p><p><b>证据：</b>新版 142 轮中多次重复与格式修复；代码只有完全相同候选/补丁指纹与一次触及 target 的完成状态。不是所有元数据变化都无用。</p>
<p><b>代码：</b><span>review_auto_repair.py:28</span> · <span>runtime_requirement_repair.py:366</span> · <span>repair_cases.py:150</span></p>
<p><b>修复方向：</b>独立语义、元数据和规范化指纹；按工作项记录诊断与义务推进，允许真实证据修正，约束实质重复。</p><p><b>验收：</b>改引文顺序不会掩盖重复语义；有用引文修正不会被错误地当循环阻断。</p></details>
<details id="A16"><summary>A16 · P1 · 案例查询主要由范围组名推导，缺少具体故障特征</summary>
<p><b>问题：</b>features 把消息组直接归为 payload、密码组归为 crypto，所有 message_ref 又归为 signature_coverage；没有充分利用新违反项、值类型和输入输出义务。</p><p><b>证据：</b>合并正式比较的 142 轮只选中 generic-crypto 102 次、generic-missing_relation 40 次；这不是八类案例均得到有效检验。</p>
<p><b>代码：</b><span>repair_cases.py:55</span> · <span>repair_cases.py:91</span></p>
<p><b>修复方向：</b>按具体失败工作项、操作类型、命名空间、保护层和依赖故障检索，保存归类依据。</p><p><b>验收：</b>引用、签名覆盖、转发、嵌套、元数据等变体可选到适用策略，不能仅按组名命中。</p></details>
<details id="A17"><summary>A17 · P2 · 检索没有拒选与完整适用性契约</summary>
<p><b>问题：</b>即使相似度为零仍选第一条；未显式过滤 schema/格式/能力前提。family 只去 AutoSM 前缀和标点，同族别名隔离能力有限；本次没有观察到跨族泄漏。</p><p><b>证据：</b>零相似案例仍被选中的离线探针；family()、retrieve_case() 代码。通用 missing_relation 示例通过当前 schema，不能宣称示例格式无效。</p>
<p><b>代码：</b><span>repair_cases.py:51</span> · <span>repair_cases.py:101</span> · <span>repair_cases.py:44</span></p>
<p><b>修复方向：</b>提供不选案例/最低适用门槛、版本与类型前提、质量状态、明确协议族标识及保守隔离。</p><p><b>验收：</b>不适用案例不进入提示；同族/同源排除保持有效，阈值不能为命中率硬调。</p></details>
<details id="A18"><summary>A18 · P1 · 内容有问题的补丁可回存为可检索案例</summary>
<p><b>问题：</b>retain_case 仅要求 checks.resolved 非空与大小合限；标为 advisory/not certified 后仍会进入一般案例检索。标注不是质量准入。</p><p><b>证据：</b>五个明确有内容问题的修改轮次实际回存：Yahalom r03/2、Otway r01/3、SigFox r02/1、X.509 r03/1、Otway r03/1。实验案例库隔离，未观测跨样本污染。</p>
<p><b>代码：</b><span>repair_cases.py:120</span> · <span>repair_cases.py:111</span></p>
<p><b>修复方向：</b>区分隔离候选、元数据案例、具备必要内容检查的语义案例；回退/不完整候选保留审计但不默认供语义检索。</p><p><b>验收：</b>这五例不能成为默认语义经验；确定性的引文规范化可按元数据用途复用。</p></details>
<details id="A19"><summary>A19 · P1 · 上下文只有局部字符预算，整请求仍很大</summary>
<p><b>问题：</b>dependency_context 有 24k 字符上限，feedback 有 12k，但请求另含全部 issues、provenance、editable schema 和完整源文，没有统一总预算。</p><p><b>证据：</b>原运行新版提示 token 中位数 43,602；完整比较新版 142 次/6,622,152 tokens，对照 54 次/2,205,199 tokens。无法单独归因给某一组件。</p>
<p><b>代码：</b><span>requirement_review_correction.py:114</span> · <span>runtime_clarification.py:457</span> · <span>runtime_clarification.py:485</span></p>
<p><b>修复方向：</b>整请求预算统一覆盖必要源文、对象、schema、案例和失败；去重复、保留完整记录、显式列出遗漏。</p><p><b>验收：</b>实际 prompt 有可执行预算与送达记录；不能截断引文后假称上下文完整。</p></details>
<details id="A20"><summary>A20 · P1 · 案例上下文未进入通用证据适配器</summary>
<p><b>问题：</b>derive_prompt_context 不识别 case_guidance；source fallback 也不识别 natural_language_requirement。实际路径另传 source_text，因此不能声称源文完全未送达。空 context 还可能因提示中偶有空对象而碰巧匹配。</p><p><b>证据：</b>全部两次运行 211 请求里保留 124 项 context_in_prompt 失败；专门的实际请求核对已确认原文、案例、反馈在 wire 中。</p>
<p><b>代码：</b><span>model_call_evidence.py:79</span> · <span>model_call_evidence.py:93</span> · <span>runtime_clarification.py:480</span></p>
<p><b>修复方向：</b>新增版本化的上下文/来源/检索适配和实际送达校验，支持 case_id；保留历史字节与失败，不重生成旧 context。</p><p><b>验收：</b>新调用上下文非空且与实际请求匹配；篡改/删掉案例或反馈会失败，旧证据继续按旧规则读取。</p></details>
<details id="A21"><summary>A21 · P1 · 提供方格式错误、余额失败与可恢复工作缺少细分</summary>
<p><b>问题：</b>JSON/截断可成为 provider_error 并立即停止，不能像补丁 schema 错误那样进入有限反馈；HTTP 402 在公共状态里归为笼统 provider_failure。已终止任务不能原位恢复，补跑需要手工建新任务。</p><p><b>证据：</b>13 次 402 后执行了 13 项完整补跑，其中两项各重做了一个已返回的正常拒绝轮次；原调用和费用已保留，没有静默续权。</p>
<p><b>代码：</b><span>runtime_clarification.py:532</span> · <span>runtime_requirement_repair.py:235</span> · <span>failure_diagnostics.py:35</span></p>
<p><b>修复方向：</b>明确错误类别；可修格式问题在现有预算内反馈；余额问题提供绑定原工作的新授权后续任务机制，累计记账。</p><p><b>验收：</b>不无限自动重试、不清零预算、不覆盖终止历史；恢复后来源、配置、剩余工作与累计消耗可核对。</p></details>
<details id="A22"><summary>A22 · P2 · 运行原因和界面不足以解释修复质量</summary>
<p><b>问题：</b>控制器把一些异常折叠为 binding_or_request_invalid/internal_error；界面主要显示 correction_audit，failed_patch、案例选择和质量状态未充分展示。human_review_required 也混合了范围结束与真实缺信息。</p><p><b>证据：</b>RequirementAutoRepair.tsx 的轮次渲染与 stop reason 字典；_work 异常处理。原始数据保留良好，问题是呈现和故障诊断。</p>
<p><b>代码：</b><span>runtime_requirement_repair.py:412</span> · <span>RequirementAutoRepair.tsx:40</span> · <span>requirementAutoRepair.ts:14</span></p>
<p><b>修复方向：</b>显示具体停止原因、失败补丁、实际违反项、案例、改前改后和完成质量；异常日志保留安全的结构化原因。</p><p><b>验收：</b>用户能区分元数据整理、部分提案、局部修复、待审、真实补充问题和正式确认，不泄露密钥。</p></details>
<details id="A23"><summary>A23 · P1 · 测试充分覆盖控制流程，缺少真实语义回退反例</summary>
<p><b>问题：</b>当前测试检查授权、预算、幂等、取消、回滚等；已有 no-op 测试只覆盖单独 no-op，没有覆盖混合元数据进展时的完成状态。不能将这些通过解释为协议修复正确。</p><p><b>证据：</b>本次实际运行 60 tests passed；7 个离线探针及 14 次已发布语义变更重放仍暴露上述问题。</p>
<p><b>代码：</b><span>test_requirement_case_repair.py:195</span> · <span>test_requirement_auto_repair_lifecycle.py:72</span></p>
<p><b>修复方向：</b>补真实反例、正确替换正例、变名/改顺序/嵌套变体、混合 no-op、反馈和案例质量生命周期测试；维护已有控制保证。</p><p><b>验收：</b>给出问题 ID 到回归测试、代码改动和证据的对应；不能只对内部函数或协议名写镜像断言。</p></details>
<details id="L01"><summary>L01 · P1 · 当前 IR 的密码原语能力限制修复上限</summary>
<p><b>问题：</b>encryptions 当前是非对称加密关系；对称加密、KEM、KDF、AEAD/XOR 等没有同等完整类型和编译路径。修复模块不能凭多轮补丁补出不存在的语义能力。</p><p><b>证据：</b>requirement_semantic_plan 的加密 key_pair/非对称初始化要求；Woo–Lam、Otway 等共享密钥没有落到新增 encryptions 关系中。</p>
<p><b>代码：</b><span>requirement_semantic_plan.py:184</span> · <span>requirement_semantic_plan.py:530</span></p>
<p><b>修复方向：</b>保留原文操作和精确支持缺口；需要扩展时同步类型、依赖、检查、编译与适用证明，不只放宽 schema。</p><p><b>验收：</b>不把 MAC 当对称加密或 DH 当 KEM；未完成类型在报告中保持未完成。</p></details>
<details id="L02"><summary>L02 · P2 · 修复入口依赖可编辑的类型化草稿</summary>
<p><b>问题：</b>无可用 proposal、重复/歧义 ID 或局部无效结构会使 correction_fields 为空；实验的 28 份非历史类型化初稿由共同准备适配恢复，没有证明生产入口能自动恢复这些响应。</p><p><b>证据：</b>correction_fields 的早退和 nodes 异常；run02/preparation-summary.json 的 54 份准备记录及原生产状态。</p>
<p><b>代码：</b><span>requirement_review_correction.py:54</span> · <span>structured_requirement_review.py:112</span></p>
<p><b>修复方向：</b>有界解析、保存原始响应、隔离坏行、确定性命名与可修部分；语义歧义不靠猜，失败状态不重分类。</p><p><b>验收：</b>完整片段可修且截断问题/未知事实不伪造；重复身份的物理地址和语义身份区分可审计。</p></details>
<details id="L03"><summary>L03 · P1 · 当前实验只能评价整套冷启动策略的表现</summary>
<p><b>问题：</b>54 份来自公开开发集，每样本独立八类通用模板，范围最多 16 字段，实际调用量不同；无组件消融、留族测试或人工独立正确率。</p><p><b>证据：</b>merged analysis：19 待审、11 结构变化；AI 内容评阅为 1 局部、3 部分、7 问题。完整比较 196 请求，真实累计 211 请求/8,926,662 observed tokens。</p>
<p><b>代码：</b><span>run_autosm18_case_repair.py:48</span> · <span>analyze_autosm18_replacement.py:24</span></p>
<p><b>修复方向：</b>固定新版本、独立/留族协议、公平预算和组件消融；分别报告格式、内容、完整连接、回退、调用和人工结果。</p><p><b>验收：</b>离线重放不叫新模型准确率；不把待审修改/减少诊断叫语义正确率；不外推为论文完整复现。</p></details>
<h2>已有保证和本次排除的疑点</h2><ul>
<li>新的未知引用替换另一未知引用，在已测例子中被拒绝；现有 common_cause 区分有效。</li>
<li>测试中的 evidence_ref 置空被拒绝，不能把 message_ref 的漏洞泛化为任意字段均能绕过。</li>
<li>通用 missing_relation 示例符合当前行模式；不能把模型输出问题全归因于示例 schema 无效。</li>
<li>父草稿不可变、授权、预算、幂等性、取消、签名日志、进程锁和人工确认边界已有测试，修复不能拆掉这些保证。</li></ul>
<h2>执行顺序</h2><ol><li>先加真实回退、置空、混合 no-op、反馈缺失等回归，保留正确纠正的正例。</li>
<li>修内容义务和依赖完整工作项，分开确定性元数据整理。</li><li>修完成状态、反馈、重复检测、案例隔离和上下文预算。</li>
<li>修证据适配、恢复和界面；明确并逐项处理上游 IR 能力和入口边界。</li>
<li>重放保留数据并逐项验收；之后另立独立协议与组件消融实验。</li></ol>
<h2>完整执行提示词</h2><p>提示词要求实际修改代码、完成离线验证并交付报告。本次只生成提示词，没有启动其中的代码改造。</p>
