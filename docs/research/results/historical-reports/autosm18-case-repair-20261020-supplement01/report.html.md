# AutoSM 18 修复实验：充值后补跑汇总

<h1>AutoSM 18 修复实验：充值后补跑汇总</h1>
<p>13 项余额不足任务全部完成补跑；保留其余 95 项结果，恢复完整 54 组配对。原来的 13 次 HTTP 402 与两轮已返回但被拒绝的输出仍保留，补跑从相同初稿重新开始，不是原任务断点续跑。</p>
<p>原文对照结论：新版的 11 份结构变化中，1 份有明确的局部修复，3 份属于部分补全，7 份仍有内容错误或回退。KEMTLS 的 Finished 消息与一处验证引用得到改善；整份协议模型的忠实性与可验证性仍未确认。</p>
<p><span>全部新旧模型输入输出</span> · <span>54 份待审表</span> · <span>统计 JSON</span> · <span>逐项选择结果</span> · <span>数据检查</span> · <span>复核说明</span></p>
<table><tr><th>观察</th><th>旧诊断修复</th><th>新版案例修复</th></tr>
<tr><td>初稿数</td><td>54</td><td>54</td></tr>
<tr><td>有待审修改的初稿</td><td>1</td><td>19</td></tr>
<tr><td>待审修改轮次</td><td>1</td><td>23</td></tr>
<tr><td>协议结构变化的初稿</td><td>0</td><td>11</td></tr>
<tr><td>所选结果中的模型请求</td><td>54</td><td>142</td></tr>
<tr><td>所选结果观察到的 token</td><td>2205199</td><td>6622152</td></tr>
<tr><td>总诊断数减少的初稿</td><td>0</td><td>5</td></tr>
</table><h2>调用与消耗全部记账</h2><p>本次补跑 23 次请求，正常响应 23 次，观察到 955483 tokens。连同原运行共 211 次请求、8926662 个观察到的 tokens；保留原来 13 次余额拒绝，费用没有账单确认。</p>
<p>用于结果比较的调用数和真实累计消耗分别列出：旧失败任务的调用不参与新的结果计数，但仍计入累计消耗。每份初稿只贡献一个旧策略结果和一个新版结果，不能将补跑当成新增独立样本。</p>
<h2>按原文看，内容有没有修好</h2><p>下面是 AI 对所有结构变化的逐项评阅，人工与独立评审继续留空。结构变化及减少诊断都不能直接当作内容正确率。<span>评阅记录</span></p>
<details><summary>nspk-r02-S · 部分结构化推进，未达到完整内容修复。</summary><p>把原先已在问题文字中理解到的三次公钥加密写入了 encryptions，发送方、接收方和公钥持有者方向与原文相符。</p><p>密文与解密结果仍为空；message_ref 指向网络消息编号，消息 fields 仍是未受保护值，尚未形成载荷、密文、发送与解密的完整连接。不能把三条空壳关系当作完整修复。 Na/Nb 比较的 right_ref 被填成与 left_ref 同名；结合 input_message_id 可以看出检查意图，但收到实例与本地实例的绑定仍需明确，不能仅凭同名断言认证错误。</p>
<p><span>原文</span> · <span>修改对照</span></p></details>
<details><summary>nspk-r03-S · 部分结构化推进，未达到完整内容修复。</summary><p>把原先已在问题文字中理解到的三次公钥加密写入了 encryptions，发送方、接收方和公钥持有者方向与原文相符。</p><p>密文与解密结果仍为空；message_ref 指向网络消息编号，消息 fields 仍是未受保护值，尚未形成载荷、密文、发送与解密的完整连接。不能把三条空壳关系当作完整修复。</p>
<p><span>原文</span> · <span>修改对照</span></p></details>
<details><summary>otway_rees-r01-S · 存在可直接对照原文确认的载荷回退，不能算作修复收益。</summary><p>尝试把原文中由 Kas/Kbs 保护的片段显式列为加密关系。</p><p>前两条消息中的明文身份 A、B 被删除，且未在其他关系中补回；加密关系的密钥、密文和解密结果仍为空。B 转发 A 生成的 Kas 保护片段时，关系被写成由 B 生成，混淆了转发者与加密生成者。源文第三步的表格/叙述方向冲突仍保留为原有待审问题。</p>
<p><span>原文</span> · <span>修改对照</span></p></details>
<details><summary>edhoc-r02-S · 新增关系的哈希输入与原文不符，不能算作内容修复。</summary><p>尝试为 TH_2、TH_3 增加显式哈希绑定；原有 transcripts 中的多项组合仍被保留。</p><p>新增 TH2Hash 仅以 Message1 为输入，遗漏 data_2；新增 TH3Hash 仅以 TH2 为输入，遗漏 CIPHERTEXT_2、data_3。它们没有接到原有完整组合，也没有完成原先空绑定的修复。虽然输入说明不完整，但这两个公式在提供的原文中已经写清，不能归因于源文不足。</p>
<p><span>原文</span> · <span>修改对照</span></p></details>
<details><summary>yahalom-r03-S · 结构检查少报错，但消息内容发生回退，不能算作正确修复。</summary><p>减少了与 A、B 消息引用有关的结构诊断。</p><p>原文第一条消息明确发送 A 和 Na，第二条明确发送明文 B；修改却删掉了这两个身份。初稿确有 references undeclared A/B 诊断，但解决办法应是表达这些身份值，不能删除原文要求发送的内容。原先对称加密的表示问题仍未解决。</p>
<p><span>原文</span> · <span>修改对照</span></p></details>
<details><summary>sigfox-r02-S · 密码操作和消息之间的连接被改错，不能算作内容修复。</summary><p>新增了 A 使用 B 公钥加密的关系，并为 Ciphertext 给出了名字。</p><p>加密输入只剩 na，没有组合 pkA/身份；签名对象从 mess 改成 na；实际消息从 mess、sig 改成明文 na、pkA，没有发送 Ciphertext 或签名证据。原文确有 pkA 与 A 的载荷表述冲突，但两种叙述都要求先加密再签名发送，不能支持这样的改动。</p>
<p><span>原文</span> · <span>修改对照</span></p></details>
<details><summary>x509_1-r03-S · 用已有明文值替代缺失密文引用，未形成忠实的内容修复。</summary><p>试图消除未声明的 encDataCiphertext 引用，并同步更新了接收字段。</p><p>将应指向密文的 encDataCiphertext 替换为明文 encData，没有增加加密连接；原先签名覆盖项与 Bp[encData] 不一致的问题仍未解决。接收者检查从 BName 对 B 改成 BName 对 BName，没有交代收到身份与本地身份的不同来源。不能仅凭同名断言检查失效，但这没有补齐原文要求的身份核验绑定。</p>
<p><span>原文</span> · <span>修改对照</span></p></details>
<details><summary>sigfox-r01-S · 删除了必须发送的签名，存在内容回退。</summary><p>新增了一条 A 向 B 加密的关系，尝试把已在文字中识别出的密码操作写入结构。</p><p>AtoB 的 fields 从 [mess, sig] 改为 [mess]，删掉了原文明确要求随消息发送的签名。新增加密关系仍缺少密钥、密文和解密结果连接。不能以解决 sig 未声明问题为由删除签名。原文 pkA 与身份 A 的载荷冲突不影响两种描述都需要发送签名这一事实。</p>
<p><span>原文</span> · <span>修改对照</span></p></details>
<details><summary>kemtls-r02-S · Finished 消息与一处验证引用得到有用的局部修复。</summary><p>ClientFinished、ServerFinished 从空载荷补为对应的 ClientFinishedMAC_Evidence、ServerFinishedMAC_Evidence，与已声明的两条 MAC 关系及原文一致。客户端接收条件中的 ServerFinishedMACVerified 纠正为实际存在的 ServerFinishedMAC_Verified，建立了这一处验证结果连接。</p><p>这是可采用的局部内容修复，并不表示整份 KEMTLS 模型完成。security_intents 中的 ServerExplicitAuth.verified_ref 仍指向旧的 ServerFinishedMACVerified，未与接收条件同步；HKDF 分阶段派生、握手加密等原有表达缺口仍存在。</p>
<p><span>原文</span> · <span>修改对照</span></p></details>
<details><summary>woo_lam-r03-S · 结构中补出部分加密意图，完整载荷及密钥连接仍不足。</summary><p>新增三条关系，对应 A 的加密回应、B 向 S 的请求、S 向 B 的回应；比较的 right_ref 也补为 Nb，保留了原文的随机数核对意图。</p><p>原文用 Kas、Kbs 对称加密，新增关系没有绑定这些共享密钥，也没有密文和解密输出。内层 {Nb}Kas 与外层 {A,{Nb}Kas}Kbs 尚未完整连接，message_ref 仍指向网络消息编号。比较中收到的 Nb 与本地 Nb 的来源仍需明确，不能仅凭同名判定检查错误。</p>
<p><span>原文</span> · <span>修改对照</span></p></details>
<details><summary>otway_rees-r03-S · 删除了身份和会话密钥传递，属于明确的内容回退。</summary><p>减少了 A、B 和 kab 作为未声明引用产生的结构错误。</p><p>前两条消息移除了原文明文发送的 A、B 身份，第三、四条消息又删除了需在受保护票据中传递的 kab。没有新增加密关系或组合项来保留被删内容。原来的表示不足没有通过补声明和补连接解决，而是丢掉了协议的身份与会话密钥传递。第三步原文方向冲突仍是另一个问题，不能支持这些删除。</p>
<p><span>原文</span> · <span>修改对照</span></p></details>
<h2>实验边界与检查结果</h2><p>沿用原 580 个文件的冻结代码、原始初稿、相同修改范围、相同模型请求标识和提供方配置，每项最多 3 轮、3 次请求、600 秒；不同初稿的案例库隔离，仍为八类通用模板。未把先前评阅或参考模型加入提示。</p>
<p>通用生产证据检查未通过的项仍保留：{"context_in_prompt": 124}。通用提取器未识别 case_guidance，因此额外直接核对实际请求内原文、案例及失败反馈与保存记录一致；这不表示模型采用内容或协议已经忠实。</p>
<p>未做编译、Lean 或 Tamarin 证明；未补写人工确认。完整实验尚不能证明案例修复已稳定有效。已有的内容回退也没有因补跑被隐藏。</p>
<h2>108 项所选结果</h2><table><tr><th>输入</th><th>组别 / 来源</th><th>停止原因</th><th>结果与对照</th></tr>
<tr><td>denning_sacco-r01-S</td><td>新版案例修复 / 原结果</td><td>repeated_candidate_or_patch</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>denning_sacco-r01-S</td><td>旧诊断修复 / 原结果</td><td>patch_rejected</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>denning_sacco-r02-S</td><td>新版案例修复 / 原结果</td><td>repeated_candidate_or_patch</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>denning_sacco-r02-S</td><td>旧诊断修复 / 原结果</td><td>repair.new_conflict</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>denning_sacco-r03-S</td><td>新版案例修复 / 原结果</td><td>round_budget_exhausted</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>denning_sacco-r03-S</td><td>旧诊断修复 / 原结果</td><td>patch_rejected</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>edhoc-r01-S</td><td>新版案例修复 / 原结果</td><td>repeated_candidate_or_patch</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>edhoc-r01-S</td><td>旧诊断修复 / 原结果</td><td>patch_rejected</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>edhoc-r02-S</td><td>新版案例修复 / 原结果</td><td>round_budget_exhausted</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>edhoc-r02-S</td><td>旧诊断修复 / 原结果</td><td>patch_rejected</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>edhoc-r03-S</td><td>新版案例修复 / 原结果</td><td>repeated_candidate_or_patch</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>edhoc-r03-S</td><td>旧诊断修复 / 原结果</td><td>patch_rejected</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>example-r01-S</td><td>新版案例修复 / 原结果</td><td>repeated_candidate_or_patch</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>example-r01-S</td><td>旧诊断修复 / 原结果</td><td>human_review_required</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>example-r02-S</td><td>新版案例修复 / 原结果</td><td>repeated_candidate_or_patch</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>example-r02-S</td><td>旧诊断修复 / 原结果</td><td>repair.new_conflict</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>example-r03-S</td><td>新版案例修复 / 原结果</td><td>repeated_candidate_or_patch</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>example-r03-S</td><td>旧诊断修复 / 原结果</td><td>patch_rejected</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>kao_chow-r01-S</td><td>新版案例修复 / 原结果</td><td>repeated_candidate_or_patch</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>kao_chow-r01-S</td><td>旧诊断修复 / 原结果</td><td>patch_rejected</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>kao_chow-r02-S</td><td>新版案例修复 / 原结果</td><td>repeated_candidate_or_patch</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>kao_chow-r02-S</td><td>旧诊断修复 / 原结果</td><td>patch_rejected</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>kao_chow-r03-S</td><td>新版案例修复 / 原结果</td><td>repeated_candidate_or_patch</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>kao_chow-r03-S</td><td>旧诊断修复 / 原结果</td><td>patch_rejected</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>kemtls-r01-S</td><td>新版案例修复 / 原结果</td><td>repeated_candidate_or_patch</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>kemtls-r01-S</td><td>旧诊断修复 / 原结果</td><td>patch_rejected</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>kemtls-r02-S</td><td>新版案例修复 / 本次补跑</td><td>repeated_candidate_or_patch</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>kemtls-r02-S</td><td>旧诊断修复 / 本次补跑</td><td>repair.new_conflict</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>kemtls-r03-S</td><td>新版案例修复 / 原结果</td><td>repeated_candidate_or_patch</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>kemtls-r03-S</td><td>旧诊断修复 / 原结果</td><td>patch_rejected</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>lake-r01-S</td><td>新版案例修复 / 原结果</td><td>repeated_candidate_or_patch</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>lake-r01-S</td><td>旧诊断修复 / 原结果</td><td>repair.new_conflict</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>lake-r02-S</td><td>新版案例修复 / 原结果</td><td>repeated_candidate_or_patch</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>lake-r02-S</td><td>旧诊断修复 / 原结果</td><td>patch_rejected</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>lake-r03-S</td><td>新版案例修复 / 原结果</td><td>repeated_candidate_or_patch</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>lake-r03-S</td><td>旧诊断修复 / 原结果</td><td>repair.no_progress</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>naxos-r01-S</td><td>新版案例修复 / 原结果</td><td>repeated_candidate_or_patch</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>naxos-r01-S</td><td>旧诊断修复 / 原结果</td><td>patch_rejected</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>naxos-r02-S</td><td>新版案例修复 / 原结果</td><td>repeated_candidate_or_patch</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>naxos-r02-S</td><td>旧诊断修复 / 原结果</td><td>patch_rejected</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>naxos-r03-S</td><td>新版案例修复 / 本次补跑</td><td>repeated_candidate_or_patch</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>naxos-r03-S</td><td>旧诊断修复 / 本次补跑</td><td>patch_rejected</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>nspk-r01-S</td><td>新版案例修复 / 原结果</td><td>repeated_candidate_or_patch</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>nspk-r01-S</td><td>旧诊断修复 / 原结果</td><td>patch_rejected</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>nspk-r02-S</td><td>新版案例修复 / 原结果</td><td>round_budget_exhausted</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>nspk-r02-S</td><td>旧诊断修复 / 原结果</td><td>patch_rejected</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>nspk-r03-S</td><td>新版案例修复 / 原结果</td><td>round_budget_exhausted</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>nspk-r03-S</td><td>旧诊断修复 / 原结果</td><td>patch_rejected</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>nssk-r01-S</td><td>新版案例修复 / 原结果</td><td>repeated_candidate_or_patch</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>nssk-r01-S</td><td>旧诊断修复 / 原结果</td><td>repair.new_conflict</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>nssk-r02-S</td><td>新版案例修复 / 原结果</td><td>round_budget_exhausted</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>nssk-r02-S</td><td>旧诊断修复 / 原结果</td><td>patch_rejected</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>nssk-r03-S</td><td>新版案例修复 / 原结果</td><td>round_budget_exhausted</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>nssk-r03-S</td><td>旧诊断修复 / 原结果</td><td>patch_rejected</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>otway_rees-r01-S</td><td>新版案例修复 / 原结果</td><td>human_review_required</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>otway_rees-r01-S</td><td>旧诊断修复 / 原结果</td><td>patch_rejected</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>otway_rees-r02-S</td><td>新版案例修复 / 原结果</td><td>repeated_candidate_or_patch</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>otway_rees-r02-S</td><td>旧诊断修复 / 原结果</td><td>repeated_candidate_or_patch</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>otway_rees-r03-S</td><td>新版案例修复 / 本次补跑</td><td>human_review_required</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>otway_rees-r03-S</td><td>旧诊断修复 / 本次补跑</td><td>patch_rejected</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>sigfox-r01-S</td><td>新版案例修复 / 本次补跑</td><td>round_budget_exhausted</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>sigfox-r01-S</td><td>旧诊断修复 / 原结果</td><td>repair.new_conflict</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>sigfox-r02-S</td><td>新版案例修复 / 原结果</td><td>round_budget_exhausted</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>sigfox-r02-S</td><td>旧诊断修复 / 原结果</td><td>repair.new_conflict</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>sigfox-r03-S</td><td>新版案例修复 / 原结果</td><td>repeated_candidate_or_patch</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>sigfox-r03-S</td><td>旧诊断修复 / 原结果</td><td>patch_rejected</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>splice_as-r01-S</td><td>新版案例修复 / 原结果</td><td>round_budget_exhausted</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>splice_as-r01-S</td><td>旧诊断修复 / 原结果</td><td>patch_rejected</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>splice_as-r02-S</td><td>新版案例修复 / 原结果</td><td>round_budget_exhausted</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>splice_as-r02-S</td><td>旧诊断修复 / 原结果</td><td>patch_rejected</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>splice_as-r03-S</td><td>新版案例修复 / 原结果</td><td>repeated_candidate_or_patch</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>splice_as-r03-S</td><td>旧诊断修复 / 原结果</td><td>patch_rejected</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>ssh-r01-S</td><td>新版案例修复 / 原结果</td><td>repeated_candidate_or_patch</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>ssh-r01-S</td><td>旧诊断修复 / 原结果</td><td>patch_rejected</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>ssh-r02-S</td><td>新版案例修复 / 原结果</td><td>round_budget_exhausted</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>ssh-r02-S</td><td>旧诊断修复 / 原结果</td><td>patch_rejected</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>ssh-r03-S</td><td>新版案例修复 / 原结果</td><td>round_budget_exhausted</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>ssh-r03-S</td><td>旧诊断修复 / 原结果</td><td>patch_rejected</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>stubblebine-r01-S</td><td>新版案例修复 / 原结果</td><td>repeated_candidate_or_patch</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>stubblebine-r01-S</td><td>旧诊断修复 / 原结果</td><td>patch_rejected</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>stubblebine-r02-S</td><td>新版案例修复 / 原结果</td><td>repeated_candidate_or_patch</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>stubblebine-r02-S</td><td>旧诊断修复 / 原结果</td><td>patch_rejected</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>stubblebine-r03-S</td><td>新版案例修复 / 本次补跑</td><td>repeated_candidate_or_patch</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>stubblebine-r03-S</td><td>旧诊断修复 / 本次补跑</td><td>patch_rejected</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>toy-r01-S</td><td>新版案例修复 / 原结果</td><td>repeated_candidate_or_patch</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>toy-r01-S</td><td>旧诊断修复 / 原结果</td><td>patch_rejected</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>toy-r02-S</td><td>新版案例修复 / 原结果</td><td>repeated_candidate_or_patch</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>toy-r02-S</td><td>旧诊断修复 / 原结果</td><td>patch_rejected</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>toy-r03-S</td><td>新版案例修复 / 原结果</td><td>repeated_candidate_or_patch</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>toy-r03-S</td><td>旧诊断修复 / 原结果</td><td>patch_rejected</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>woo_lam-r01-S</td><td>新版案例修复 / 原结果</td><td>round_budget_exhausted</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>woo_lam-r01-S</td><td>旧诊断修复 / 原结果</td><td>repair.new_conflict</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>woo_lam-r02-S</td><td>新版案例修复 / 原结果</td><td>repeated_candidate_or_patch</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>woo_lam-r02-S</td><td>旧诊断修复 / 原结果</td><td>patch_rejected</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>woo_lam-r03-S</td><td>新版案例修复 / 本次补跑</td><td>round_budget_exhausted</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>woo_lam-r03-S</td><td>旧诊断修复 / 本次补跑</td><td>patch_rejected</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>x509_1-r01-S</td><td>新版案例修复 / 原结果</td><td>round_budget_exhausted</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>x509_1-r01-S</td><td>旧诊断修复 / 原结果</td><td>repair.new_conflict</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>x509_1-r02-S</td><td>新版案例修复 / 本次补跑</td><td>round_budget_exhausted</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>x509_1-r02-S</td><td>旧诊断修复 / 本次补跑</td><td>repair.obligation_changed</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>x509_1-r03-S</td><td>新版案例修复 / 原结果</td><td>round_budget_exhausted</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>x509_1-r03-S</td><td>旧诊断修复 / 原结果</td><td>patch_rejected</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>yahalom-r01-S</td><td>新版案例修复 / 原结果</td><td>repeated_candidate_or_patch</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>yahalom-r01-S</td><td>旧诊断修复 / 原结果</td><td>patch_rejected</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>yahalom-r02-S</td><td>新版案例修复 / 原结果</td><td>repeated_candidate_or_patch</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>yahalom-r02-S</td><td>旧诊断修复 / 原结果</td><td>patch_rejected</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>yahalom-r03-S</td><td>新版案例修复 / 原结果</td><td>round_budget_exhausted</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
<tr><td>yahalom-r03-S</td><td>旧诊断修复 / 原结果</td><td>patch_rejected</td><td><span>最终草稿</span> · <span>修改对照</span> · <span>全部轮次</span></td></tr>
</table>
