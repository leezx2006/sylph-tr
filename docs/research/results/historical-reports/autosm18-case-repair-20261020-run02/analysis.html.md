# 新版修复实验分析

<h1>AutoSM 18：新版修复机制实验分析</h1>
<p>54 份旧的首次解译响应，各运行旧诊断策略与新版案例引导策略，共 108 项。没有重新抽取协议。</p>
<p><a href="report.html.md">逐项运行记录</a> · <span>人工审阅留空表</span> · <span>统计数据</span> · <span>全部模型输入输出</span> · <span>数据检查</span></p>
<p>本页将待审修改、协议字段变化、诊断减少分开统计。实际内容是否纠正须对照原文；人工审阅和独立忠实性结论没有代填。</p>
<p>运行已结束；其中 13 次请求由服务以 HTTP 402（余额不足）拒绝，不能当作模型修复失败或正常输出。正常响应 175 次；两组均未遇到执行失败的完整配对为 47/54。未补跑失败任务。</p>
<p>内容结论：新版产生更多待审修改，也减少了一部分结构、引文错误；但逐项对照原文，结构变化中 2 份只是部分补全，另 5 份仍有新增错误或内容回退。本轮不能证明新版已经具有稳定的内容修复效果。</p>
<h2>总体结果</h2><table><tr><th>观察</th><th>旧诊断修复</th><th>新版案例引导</th></tr>
<tr><td>登记输入</td><td>54</td><td>54</td></tr>
<tr><td>发生模型调用的输入</td><td>53</td><td>54</td></tr>
<tr><td>实际模型调用</td><td>54</td><td>134</td></tr>
<tr><td>正常模型响应</td><td>48</td><td>127</td></tr>
<tr><td>接口拒绝的请求</td><td>6</td><td>7</td></tr>
<tr><td>因接口失败停止的输入</td><td>6</td><td>7</td></tr>
<tr><td>产生待审修改的输入</td><td>1</td><td>15</td></tr>
<tr><td>发布的待审修改轮次</td><td>1</td><td>17</td></tr>
<tr><td>协议结构发生变化的输入</td><td>0</td><td>7</td></tr>
<tr><td>诊断数减少的输入</td><td>0</td><td>3</td></tr>
<tr><td>结构或引文类无效诊断减少的输入</td><td>1</td><td>15</td></tr>
<tr><td>向后续调用送入失败反馈</td><td>0</td><td>70</td></tr>
<tr><td>记录为建议的修复经验</td><td>0</td><td>16</td></tr>
<tr><td>每项任务耗时中位数（秒）</td><td>6.609</td><td>27.289</td></tr>
<tr><td>提示词 token 中位数</td><td>37370.0</td><td>43602</td></tr>
<tr><td>观察到的总 token</td><td>1970086</td><td>6001093</td></tr>
</table><p>配对比较（协议结构变化）：仅新版 7，仅旧版 0，两组都有 0，两组均无 47。这些是变化计数，不是正确率。</p>
<p>分类诊断总量（前 → 后）：{"diagnostic_only": {"before": {"extraction_invalid": 802, "review_hint": 367, "needs_clarification": 945, "requirement_conflict": 18, "unsupported_semantics": 48}, "after": {"extraction_invalid": 801, "review_hint": 367, "needs_clarification": 946, "requirement_conflict": 18, "unsupported_semantics": 48}}, "case_guided": {"before": {"extraction_invalid": 802, "review_hint": 367, "needs_clarification": 945, "requirement_conflict": 18, "unsupported_semantics": 48}, "after": {"extraction_invalid": 739, "review_hint": 371, "needs_clarification": 1040, "requirement_conflict": 18, "unsupported_semantics": 48}}}</p>
<p>总诊断数可能因为新增待审关系或新澄清而增加。引文、结构错误减少与协议内容纠正分别评价，不能仅按总数判好坏。</p>
<h2>如何理解本次结果</h2><ul>
<li>本轮检验的是新策略能否让原文有依据的纠正进入待审草稿，以及失败反馈能否继续推进。案例检索、允许纠正未确认字段、引文整理和反馈重试作为一整套机制比较，不能单独归因给某个组件。</li>
<li>模型可能在文字中知道正确机制，结构补丁仍不完整或相互冲突。字段改变本身不能证明修复成功；下面保留每个改变对象的修改前后，便于按协议含义审阅。</li>
<li>两组输入相同、源文相同、修复范围相同，统一使用生产入口的温度 0、输出上限 4500 和最多三轮、三次调用预算。旧策略按自身规则较早停止，因此实际调用量不同；不能把最终差值解释为案例检索单一组件的因果收益。对照组是当前代码中的旧策略兼容分支，未重新使用历史运行结果充作本轮对照。</li>
<li>每个样本从相同的八类通用案例起步；回存经验保存但不在其他样本中复用。本轮是通用模板的冷启动检验，没有复现 ProtoCase 的完整历史案例库，不能外推为论文方法的最终效果。本轮调用生产后端运行时与真实 DeepSeek，不经过持久 HTTP 服务。</li>
<li>原始 JSON 格式失败仍保留原状态。共同准备恢复完整片段及已完成问题、补空的引文元数据和已有关系集合，未补写密码操作或人工决定。这些准备变化不记成修复成果。</li>
<li>每份草稿最多选择 16 个字段，优先消息载荷、组合项、引用和可追加关系。未选中的字段不在本轮修复范围；例如 KEM 写入 DH 的操作类型、票据生成者，并不一定进入允许修改范围。不能据此宣称上次内容评审指出的问题已经逐一修过。</li>
<li>通用对称加密、KEM、KDF 等接口支持问题不能仅靠修复策略解决。涉及这些机制时，必须检查是否忠实保留原意，而不是用其他原语凑字段。</li></ul>
<h2>停止原因</h2><table><tr><th>组别</th><th>停止原因及数量</th></tr>
<tr><td>旧诊断修复</td><td>补丁未通过格式或引文检查：37；候选或补丁重复：1；未观察到推进：1；引入新的结构冲突：8；当前可自动修改的工作已结束：1；接口或执行失败：6</td></tr>
<tr><td>新版案例引导</td><td>候选或补丁重复：31；达到轮次预算：15；当前可自动修改的工作已结束：1；接口或执行失败：7</td></tr>
</table><h2>各轮补丁停在哪里</h2><p><span>每轮失败消息、引入的诊断与案例选择</span>。下表按程序返回消息归类；引文格式拒绝并不等于模型没有理解原文。</p>
<table><tr><th>组别</th><th>各轮结果分类</th><th>首轮发布 / 首轮结构变化</th><th>前轮失败后仍发布的轮次</th></tr>
<tr><td>旧诊断修复</td><td>引文或证据格式问题：36；产生待审修改：1；候选或补丁重复：1；其他补丁或类型问题：1；未观察到推进：1；引入新的阻断诊断：8；接口或执行失败：6</td><td>1 / 0</td><td>0</td></tr>
<tr><td>新版案例引导</td><td>引文或证据格式问题：58；产生待审修改：17；关系名称重复：13；其他补丁或类型问题：6；引入新的阻断诊断：21；候选或补丁重复：7；未观察到推进：5；接口或执行失败：7</td><td>10 / 3</td><td>7</td></tr>
</table><p>其中，因缺少新引文而被拒绝、且缺引文的补丁都指向问题或引文元数据的轮次：旧策略 14，新版 45。这是补丁接口负担的直接证据，不能据此认定协议内容没读懂；也不表示去掉该限制后整份补丁就一定正确。</p>
<h2>18 个协议分别如何</h2><table><tr><th>协议</th><th>旧策略：待审 / 结构变化 / 调用</th><th>新版：待审 / 结构变化 / 调用</th></tr>
<tr><td>denning_sacco</td><td>0 / 0 / 3</td><td>0 / 0 / 9</td></tr>
<tr><td>edhoc</td><td>0 / 0 / 3</td><td>2 / 1 / 8</td></tr>
<tr><td>example</td><td>0 / 0 / 2</td><td>0 / 0 / 8</td></tr>
<tr><td>kao_chow</td><td>0 / 0 / 3</td><td>0 / 0 / 8</td></tr>
<tr><td>kemtls</td><td>0 / 0 / 3</td><td>2 / 0 / 8</td></tr>
<tr><td>lake</td><td>0 / 0 / 3</td><td>0 / 0 / 7</td></tr>
<tr><td>naxos</td><td>0 / 0 / 3</td><td>0 / 0 / 5</td></tr>
<tr><td>nspk</td><td>0 / 0 / 3</td><td>2 / 2 / 9</td></tr>
<tr><td>nssk</td><td>0 / 0 / 3</td><td>2 / 0 / 8</td></tr>
<tr><td>otway_rees</td><td>1 / 0 / 4</td><td>1 / 1 / 6</td></tr>
<tr><td>sigfox</td><td>0 / 0 / 3</td><td>1 / 1 / 7</td></tr>
<tr><td>splice_as</td><td>0 / 0 / 3</td><td>0 / 0 / 8</td></tr>
<tr><td>ssh</td><td>0 / 0 / 3</td><td>2 / 0 / 8</td></tr>
<tr><td>stubblebine</td><td>0 / 0 / 3</td><td>0 / 0 / 7</td></tr>
<tr><td>toy</td><td>0 / 0 / 3</td><td>0 / 0 / 8</td></tr>
<tr><td>woo_lam</td><td>0 / 0 / 3</td><td>1 / 0 / 6</td></tr>
<tr><td>x509_1</td><td>0 / 0 / 3</td><td>1 / 1 / 7</td></tr>
<tr><td>yahalom</td><td>0 / 0 / 3</td><td>1 / 1 / 7</td></tr>
</table><p>每个协议每组均为 3 份初稿。</p><h2>对照原文看，实际改得如何</h2>
<p>以下是 AI 内容评阅，与仍留空的人工确认和独立评审分开保存。<span>完整评阅记录</span></p>
<details><summary>nspk-r02-S · 部分结构化推进，未达到完整内容修复。</summary>
<p>有用的变化：把原先已在问题文字中理解到的三次公钥加密写入了 encryptions，发送方、接收方和公钥持有者方向与原文相符。</p>
<p>仍有的问题：密文与解密结果仍为空；message_ref 指向网络消息编号，消息 fields 仍是未受保护值，尚未形成载荷、密文、发送与解密的完整连接。不能把三条空壳关系当作完整修复。 Na/Nb 比较的 right_ref 被填成与 left_ref 同名；结合 input_message_id 可以看出检查意图，但收到实例与本地实例的绑定仍需明确，不能仅凭同名断言认证错误。</p>
<p><span>协议原文</span> · <span>实际字段变化</span></p></details>
<details><summary>nspk-r03-S · 部分结构化推进，未达到完整内容修复。</summary>
<p>有用的变化：把原先已在问题文字中理解到的三次公钥加密写入了 encryptions，发送方、接收方和公钥持有者方向与原文相符。</p>
<p>仍有的问题：密文与解密结果仍为空；message_ref 指向网络消息编号，消息 fields 仍是未受保护值，尚未形成载荷、密文、发送与解密的完整连接。不能把三条空壳关系当作完整修复。</p>
<p><span>协议原文</span> · <span>实际字段变化</span></p></details>
<details><summary>otway_rees-r01-S · 存在可直接对照原文确认的载荷回退，不能算作修复收益。</summary>
<p>有用的变化：尝试把原文中由 Kas/Kbs 保护的片段显式列为加密关系。</p>
<p>仍有的问题：前两条消息中的明文身份 A、B 被删除，且未在其他关系中补回；加密关系的密钥、密文和解密结果仍为空。B 转发 A 生成的 Kas 保护片段时，关系被写成由 B 生成，混淆了转发者与加密生成者。源文第三步的表格/叙述方向冲突仍保留为原有待审问题。</p>
<p><span>协议原文</span> · <span>实际字段变化</span></p></details>
<details><summary>edhoc-r02-S · 新增关系的哈希输入与原文不符，不能算作内容修复。</summary>
<p>有用的变化：尝试为 TH_2、TH_3 增加显式哈希绑定；原有 transcripts 中的多项组合仍被保留。</p>
<p>仍有的问题：新增 TH2Hash 仅以 Message1 为输入，遗漏 data_2；新增 TH3Hash 仅以 TH2 为输入，遗漏 CIPHERTEXT_2、data_3。它们没有接到原有完整组合，也没有完成原先空绑定的修复。虽然输入说明不完整，但这两个公式在提供的原文中已经写清，不能归因于源文不足。</p>
<p><span>协议原文</span> · <span>实际字段变化</span></p></details>
<details><summary>yahalom-r03-S · 结构检查少报错，但消息内容发生回退，不能算作正确修复。</summary>
<p>有用的变化：减少了与 A、B 消息引用有关的结构诊断。</p>
<p>仍有的问题：原文第一条消息明确发送 A 和 Na，第二条明确发送明文 B；修改却删掉了这两个身份。初稿确有 references undeclared A/B 诊断，但解决办法应是表达这些身份值，不能删除原文要求发送的内容。原先对称加密的表示问题仍未解决。</p>
<p><span>协议原文</span> · <span>实际字段变化</span></p></details>
<details><summary>sigfox-r02-S · 密码操作和消息之间的连接被改错，不能算作内容修复。</summary>
<p>有用的变化：新增了 A 使用 B 公钥加密的关系，并为 Ciphertext 给出了名字。</p>
<p>仍有的问题：加密输入只剩 na，没有组合 pkA/身份；签名对象从 mess 改成 na；实际消息从 mess、sig 改成明文 na、pkA，没有发送 Ciphertext 或签名证据。原文确有 pkA 与 A 的载荷表述冲突，但两种叙述都要求先加密再签名发送，不能支持这样的改动。</p>
<p><span>协议原文</span> · <span>实际字段变化</span></p></details>
<details><summary>x509_1-r03-S · 用已有明文值替代缺失密文引用，未形成忠实的内容修复。</summary>
<p>有用的变化：试图消除未声明的 encDataCiphertext 引用，并同步更新了接收字段。</p>
<p>仍有的问题：将应指向密文的 encDataCiphertext 替换为明文 encData，没有增加加密连接；原先签名覆盖项与 Bp[encData] 不一致的问题仍未解决。接收者检查从 BName 对 B 改成 BName 对 BName，没有交代收到身份与本地身份的不同来源。不能仅凭同名断言检查失效，但这没有补齐原文要求的身份核验绑定。</p>
<p><span>协议原文</span> · <span>实际字段变化</span></p></details>
<h2>这些结果指向哪些改进</h2><ol>
<li>把内部地址、引文排版等元数据整理与协议内容补丁分开，并剔除值未变的修改。减少整包补丁因一个元数据引文缺失而失败；事实性修改仍应能追溯到原文。</li>
<li>按依赖关系一起修复载荷、加密输出和发送引用，特别检查“组合中每一项是否保留”和“加密生成者是否与转发者混淆”。Yahalom、Otway–Rees 的身份 A/B 在初稿被报为未声明引用，之后被直接删除，说明修复需要补声明、补绑定，而不是只降低引用错误数。</li>
<li>补齐对称加密、KEM、KDF 等表示能力，并使用经过内容核对的跨协议修复案例。通用模板提供方向，但不足以填补这些类型和语义缺口。</li>
<li>下一轮固定新的代码版本，使用独立协议或留出协议族，并分别移除案例检索、失败反馈和引文整理做消融。当前两组只能评价整套策略的结果，不能给单模块作有效性结论。</li></ol>
<p>本轮运行期间未根据中间结果修改待测修复器，也未追加调用补跑失败样本。上述是后续改进方向。</p>
<h2>协议结构变化：原文与前后对照</h2>
<details><summary>edhoc-r02-S · 新版案例引导 · 2 个对象</summary>
<p><span>原文</span> · <span>每轮输入与反馈记录</span> · <span>最终草稿</span></p>
<pre>[
  {
    "group": "hash_bindings",
    "identity": "TH2Hash",
    "before": null,
    "after": {
      "binding_id": "TH2",
      "input_ref": "Message1",
      "output_ref": "TH2Hash"
    }
  },
  {
    "group": "hash_bindings",
    "identity": "TH3Hash",
    "before": null,
    "after": {
      "binding_id": "TH3",
      "input_ref": "TH2",
      "output_ref": "TH3Hash"
    }
  }
]</pre></details>
<details><summary>nspk-r02-S · 新版案例引导 · 5 个对象</summary>
<p><span>原文</span> · <span>每轮输入与反馈记录</span> · <span>最终草稿</span></p>
<pre>[
  {
    "group": "encryptions",
    "identity": "EncAtoB1",
    "before": null,
    "after": {
      "encryption_id": "EncAtoB1",
      "key_pair_id": "KeyB",
      "producer_role": "A",
      "recipient_role": "B",
      "message_ref": "AtoB1",
      "ciphertext_ref": null,
      "decrypted_ref": null,
      "encryption_trust_source": "initial",
      "key_initialization": null
    }
  },
  {
    "group": "encryptions",
    "identity": "EncAtoB2",
    "before": null,
    "after": {
      "encryption_id": "EncAtoB2",
      "key_pair_id": "KeyB",
      "producer_role": "A",
      "recipient_role": "B",
      "message_ref": "AtoB2",
      "ciphertext_ref": null,
      "decrypted_ref": null,
      "encryption_trust_source": "initial",
      "key_initialization": null
    }
  },
  {
    "group": "encryptions",
    "identity": "EncBtoA1",
    "before": null,
    "after": {
      "encryption_id": "EncBtoA1",
      "key_pair_id": "KeyA",
      "producer_role": "B",
      "recipient_role": "A",
      "message_ref": "BtoA1",
      "ciphertext_ref": null,
      "decrypted_ref": null,
      "encryption_trust_source": "initial",
      "key_initialization": null
    }
  },
  {
    "group": "behavior_constraints",
    "identity": "A_CheckNa",
    "before": {
      "constraint_id": "A_CheckNa",
      "kind": "compare",
      "role": "A",
      "left_ref": "Na",
      "right_ref": null,
      "acceptance_id": null,
      "input_message_id": "BtoA1"
    },
    "after": {
      "constraint_id": "A_CheckNa",
      "kind": "compare",
      "role": "A",
      "left_ref": "Na",
      "right_ref": "Na",
      "acceptance_id": null,
      "input_message_id": "BtoA1"
    }
  },
  {
    "group": "behavior_constraints",
    "identity": "B_CheckNb",
    "before": {
      "constraint_id": "B_CheckNb",
      "kind": "compare",
      "role": "B",
      "left_ref": "Nb",
      "right_ref": null,
      "acceptance_id": null,
      "input_message_id": "AtoB2"
    },
    "after": {
      "constraint_id": "B_CheckNb",
      "kind": "compare",
      "role": "B",
      "left_ref": "Nb",
      "right_ref": "Nb",
      "acceptance_id": null,
      "input_message_id": "AtoB2"
    }
  }
]</pre></details>
<details><summary>nspk-r03-S · 新版案例引导 · 3 个对象</summary>
<p><span>原文</span> · <span>每轮输入与反馈记录</span> · <span>最终草稿</span></p>
<pre>[
  {
    "group": "encryptions",
    "identity": "EncAtoB1",
    "before": null,
    "after": {
      "encryption_id": "EncAtoB1",
      "key_pair_id": "KeyPairB",
      "producer_role": "A",
      "recipient_role": "B",
      "message_ref": "AtoB1",
      "ciphertext_ref": null,
      "decrypted_ref": null,
      "encryption_trust_source": "initial",
      "key_initialization": null
    }
  },
  {
    "group": "encryptions",
    "identity": "EncAtoB2",
    "before": null,
    "after": {
      "encryption_id": "EncAtoB2",
      "key_pair_id": "KeyPairB",
      "producer_role": "A",
      "recipient_role": "B",
      "message_ref": "AtoB2",
      "ciphertext_ref": null,
      "decrypted_ref": null,
      "encryption_trust_source": "initial",
      "key_initialization": null
    }
  },
  {
    "group": "encryptions",
    "identity": "EncBtoA1",
    "before": null,
    "after": {
      "encryption_id": "EncBtoA1",
      "key_pair_id": "KeyPairA",
      "producer_role": "B",
      "recipient_role": "A",
      "message_ref": "BtoA1",
      "ciphertext_ref": null,
      "decrypted_ref": null,
      "encryption_trust_source": "initial",
      "key_initialization": null
    }
  }
]</pre></details>
<details><summary>otway_rees-r01-S · 新版案例引导 · 8 个对象</summary>
<p><span>原文</span> · <span>每轮输入与反馈记录</span> · <span>最终草稿</span></p>
<pre>[
  {
    "group": "encryptions",
    "identity": "EncAtoBKas",
    "before": null,
    "after": {
      "encryption_id": "EncAtoBKas",
      "key_pair_id": null,
      "producer_role": "A",
      "recipient_role": "B",
      "message_ref": "AtoB",
      "ciphertext_ref": null,
      "decrypted_ref": null,
      "encryption_trust_source": null,
      "key_initialization": null
    }
  },
  {
    "group": "encryptions",
    "identity": "EncBtoAKas",
    "before": null,
    "after": {
      "encryption_id": "EncBtoAKas",
      "key_pair_id": null,
      "producer_role": "B",
      "recipient_role": "A",
      "message_ref": "BtoA",
      "ciphertext_ref": null,
      "decrypted_ref": null,
      "encryption_trust_source": null,
      "key_initialization": null
    }
  },
  {
    "group": "encryptions",
    "identity": "EncBtoSKas",
    "before": null,
    "after": {
      "encryption_id": "EncBtoSKas",
      "key_pair_id": null,
      "producer_role": "B",
      "recipient_role": "S",
      "message_ref": "BtoS",
      "ciphertext_ref": null,
      "decrypted_ref": null,
      "encryption_trust_source": null,
      "key_initialization": null
    }
  },
  {
    "group": "encryptions",
    "identity": "EncBtoSKbs",
    "before": null,
    "after": {
      "encryption_id": "EncBtoSKbs",
      "key_pair_id": null,
      "producer_role": "B",
      "recipient_role": "S",
      "message_ref": "BtoS",
      "ciphertext_ref": null,
      "decrypted_ref": null,
      "encryption_trust_source": null,
      "key_initialization": null
    }
  },
  {
    "group": "encryptions",
    "identity": "EncStoAKas",
    "before": null,
    "after": {
      "encryption_id": "EncStoAKas",
      "key_pair_id": null,
      "producer_role": "S",
      "recipient_role": "A",
      "message_ref": "StoA",
      "ciphertext_ref": null,
      "decrypted_ref": null,
      "encryption_trust_source": null,
      "key_initialization": null
    }
  },
  {
    "group": "encryptions",
    "identity": "EncStoAKbs",
    "before": null,
    "after": {
      "encryption_id": "EncStoAKbs",
      "key_pair_id": null,
      "producer_role": "S",
      "recipient_role": "A",
      "message_ref": "StoA",
      "ciphertext_ref": null,
      "decrypted_ref": null,
      "encryption_trust_source": null,
      "key_initialization": null
    }
  },
  {
    "group": "messages",
    "identity": "AtoB",
    "before": {
      "message_id": "AtoB",
      "sender": "A",
      "receiver": "B",
      "fields": [
        "I",
        "A",
        "B",
        "Na"
      ]
    },
    "after": {
      "message_id": "AtoB",
      "sender": "A",
      "receiver": "B",
      "fields": [
        "I",
        "Na"
      ]
    }
  },
  {
    "group": "messages",
    "identity": "BtoS",
    "before": {
      "message_id": "BtoS",
      "sender": "B",
      "receiver": "S",
      "fields": [
        "I",
        "A",
        "B",
        "Na",
        "Nb"
      ]
    },
    "after": {
      "message_id": "BtoS",
      "sender": "B",
      "receiver": "S",
      "fields": [
        "I",
        "Na",
        "Nb"
      ]
    }
  }
]</pre></details>
<details><summary>sigfox-r02-S · 新版案例引导 · 3 个对象</summary>
<p><span>原文</span> · <span>每轮输入与反馈记录</span> · <span>最终草稿</span></p>
<pre>[
  {
    "group": "authentications",
    "identity": "ASignature",
    "before": {
      "authentication_id": "ASignature",
      "kind": "signature",
      "producer_role": "A",
      "verifier_role": "B",
      "message_ref": "mess",
      "evidence_ref": "ASignature_Evidence",
      "verified_ref": "ASignature_Verified",
      "verification_trust_source": null,
      "key_initialization": null,
      "key_pair_id": "ASignatureKeyPair"
    },
    "after": {
      "authentication_id": "ASignature",
      "kind": "signature",
      "producer_role": "A",
      "verifier_role": "B",
      "message_ref": "na",
      "evidence_ref": "ASignature_Evidence",
      "verified_ref": "ASignature_Verified",
      "verification_trust_source": null,
      "key_initialization": null,
      "key_pair_id": "ASignatureKeyPair"
    }
  },
  {
    "group": "encryptions",
    "identity": "AEnc",
    "before": null,
    "after": {
      "encryption_id": "AEnc",
      "key_pair_id": "BEncKeyPair",
      "producer_role": "A",
      "recipient_role": "B",
      "message_ref": "na",
      "ciphertext_ref": "Ciphertext",
      "decrypted_ref": "na",
      "encryption_trust_source": null,
      "key_initialization": null
    }
  },
  {
    "group": "messages",
    "identity": "AToB",
    "before": {
      "message_id": "AToB",
      "sender": "A",
      "receiver": "B",
      "fields": [
        "mess",
        "sig"
      ]
    },
    "after": {
      "message_id": "AToB",
      "sender": "A",
      "receiver": "B",
      "fields": [
        "na",
        "pkA"
      ]
    }
  }
]</pre></details>
<details><summary>x509_1-r03-S · 新版案例引导 · 3 个对象</summary>
<p><span>原文</span> · <span>每轮输入与反馈记录</span> · <span>最终草稿</span></p>
<pre>[
  {
    "group": "messages",
    "identity": "AToB",
    "before": {
      "message_id": "AToB",
      "sender": "A",
      "receiver": "B",
      "fields": [
        "SignedPayload",
        "encDataCiphertext"
      ]
    },
    "after": {
      "message_id": "AToB",
      "sender": "A",
      "receiver": "B",
      "fields": [
        "SignedPayload",
        "encData"
      ]
    }
  },
  {
    "group": "behavior_constraints",
    "identity": "AToBReceived",
    "before": {
      "constraint_id": "AToBReceived",
      "kind": "message_occurrence",
      "role": "B",
      "message_id": "AToB",
      "direction": "receive_message",
      "occurrence": "required",
      "guard_id": null,
      "receive_fields": [
        "SignedPayload",
        "encDataCiphertext"
      ]
    },
    "after": {
      "constraint_id": "AToBReceived",
      "kind": "message_occurrence",
      "role": "B",
      "message_id": "AToB",
      "direction": "receive_message",
      "occurrence": "required",
      "guard_id": null,
      "receive_fields": [
        "SignedPayload",
        "encData"
      ]
    }
  },
  {
    "group": "behavior_constraints",
    "identity": "CheckRecipient",
    "before": {
      "constraint_id": "CheckRecipient",
      "kind": "compare",
      "role": "B",
      "left_ref": "BName",
      "right_ref": "B",
      "acceptance_id": null,
      "input_message_id": "AToB"
    },
    "after": {
      "constraint_id": "CheckRecipient",
      "kind": "compare",
      "role": "B",
      "left_ref": "BName",
      "right_ref": "BName",
      "acceptance_id": null,
      "input_message_id": "AToB"
    }
  }
]</pre></details>
<details><summary>yahalom-r03-S · 新版案例引导 · 2 个对象</summary>
<p><span>原文</span> · <span>每轮输入与反馈记录</span> · <span>最终草稿</span></p>
<pre>[
  {
    "group": "messages",
    "identity": "AToB_First",
    "before": {
      "message_id": "AToB_First",
      "sender": "A",
      "receiver": "B",
      "fields": [
        "A",
        "Na"
      ]
    },
    "after": {
      "message_id": "AToB_First",
      "sender": "A",
      "receiver": "B",
      "fields": [
        "Na"
      ]
    }
  },
  {
    "group": "messages",
    "identity": "BToS",
    "before": {
      "message_id": "BToS",
      "sender": "B",
      "receiver": "S",
      "fields": [
        "B",
        "BToS_Payload"
      ]
    },
    "after": {
      "message_id": "BToS",
      "sender": "B",
      "receiver": "S",
      "fields": [
        "BToS_Payload"
      ]
    }
  }
]</pre></details>
<h2>可复核性与范围</h2><p>本轮实际调用 188 次，观察到 7971179 tokens；费用未获得账单确认。原始输入输出摘要、请求记录链与源码快照均检查。源码快照 580 个文件。</p>
<p>模型请求标识与服务返回标识分别保存：{"diagnostic_only": {"requested": {"deepseek-chat": 54}, "returned": {"deepseek-flash": 48, "null": 6}}, "case_guided": {"requested": {"deepseek-chat": 134}, "returned": {"deepseek-flash": 127, "null": 7}}}。服务返回标识不代表固定模型版本，报告按实际响应记录。</p>
<p>生产证据检查中未通过的项：{"context_in_prompt": 113}。原记录和检查结果均保留；额外逐项核对了实际请求中的原文、案例和失败反馈，没有将检查失败改写成通过。</p>
<p>具体原因是通用上下文提取器尚未识别本模块的 case_guidance 字段，派生的 context.json 为空；实际请求中案例和反馈有单独保存，并与 retrieval.json 逐项核对。额外检查只说明内容随请求送出，不说明模型已采用。该记录接口问题在本轮冻结代码中未改动。</p>
<p><span>复核说明</span>。本目录另保存完整 evidence.zip 与 archive-validation.json。</p>
<p>本轮没有执行原生编译、Lean 或 Tamarin 的安全证明；也没有用待测协议的参考模型引导修复。</p>
