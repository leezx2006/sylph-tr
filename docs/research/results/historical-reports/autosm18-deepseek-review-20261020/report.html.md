# DeepSeek 协议提取评审 · 按内容重新评价

<h1>DeepSeek 协议提取评审：按内容重新评价</h1>
<p>2026-10-20 · AutoSM 18 个输入，每个 3 次，共 54 份首次响应 · AI 按协议读者的标准重新评阅</p>
<div><strong>总体意见</strong><p>DeepSeek 对多数协议的参与方、主流程和主要密码动作有实质理解，也能发现部分源文矛盾。目前更突出的缺点是把已理解的内容留在澄清问题中，结构字段却留空或填得不一致，且有些候选确实写错了原语和载荷。从阅读协议的角度，这批输出是有用、可以修订的草稿；不能用未通过接口校验、尚未编译来概括为没有读懂。这也不代表每个结构字段都可以直接采用，真正改变协议含义的地方仍要改正。</p></div>
<p>本轮将结构草稿、澄清文字和原始响应放在一起看。能够正确复述的内容计入理解表现；空字段、标识符、JSON 尾部错误另行记录。各条判断均限于已有输出，不推断模型没有展示的能力。</p>
<p><span>更新后的逐项意见表</span> · <span>本轮完整评审记录</span> · <span>关键重新判断的文字依据</span></p>
<p><a href="#analysis">综合分析与复验建议</a> · <a href="#protocols">18 个协议逐项意见</a></p>
<h2>怎么评价</h2><ul><li>先看是否忠实理解协议：谁做什么、发什么、用什么密钥、如何检查；主流程和关键安全含义比字段填满更重要。</li><li>整份输出一起读。正确说在澄清文字中的事实也计入理解；同时指出它与结构字段是否矛盾。</li><li>接受常规别名、符号重命名与抽象表示；无证据时，不把底层类型标签或同名引用直接升级为协议理解错误。</li><li>把换原语、写错消息内容、弄错票据生成者、改变签名覆盖对象列为实际要修的问题；问题中提出但尚未采用的选项与已填错的结构分开评价。</li><li>只追问会改变协议含义的源文缺口或冲突。内部编号与格式枚举由表示层整理；密钥初始化、轮换等会影响分析结果的选择另作建模说明，无需让它们阻碍记录已经明确的事实。原文未用形式验证术语，不影响识别其普通语言意图。</li></ul>
<h2>之前哪些评价需要调整</h2><table><tr><th>先前着重点</th><th>本轮内容判断</th></tr>
<tr><td>encryptions 为空，等同于漏掉了加密理解</td><td>Example、NSPK 等问题文字已准确说明加密。应认可理解，同时指出结构字段没有保持一致。</td></tr><tr><td>Toy KDF、SSH 派生、Stubblebine 复用都未落地</td><td>它们没有完整写进结构，但已经在文字中出现。应评价为理解到了、表示不足。</td></tr><tr><td>Naxos r3 把表达式放进 ID 字段，仍视为严重不完整</td><td>完整 g^h1(...) 比 r1/r2 只写 h1 更忠实，应在内容评审中给予肯定。</td></tr><tr><td>同引用比较/同名哈希意味着没有理解检查</td><td>NSPK/Woo–Lam 等文字已区分收到值与本地值，SSH 也说明 hash 的输入。优先定为绑定或命名问题，逐项看上下文。</td></tr><tr><td>EDHOC 的目标和保护机制只看已取出的 semantic_plan</td><td>两次截断前仍有完整澄清问题，包含隐式认证、显式确认和部分保护机制；这些也应纳入评阅。</td></tr><tr><td>所有草稿统一建议修订后再确认</td><td>改为分别说明理解表现、实际错误和三次差异，不用统一准入结论代替内容评价。</td></tr>
</table>
<h2>六类内容的总体表现</h2><table><tr><th>类别</th><th>内容评价</th></tr>
<tr><td>参与者</td><td>表现较好。常见二方、三方参与者及职责基本清楚；部署边界可以作说明。</td></tr><tr><td>密码操作</td><td>文字理解明显好于结构填写。多数能说出原有操作，但部分候选确实把加密写成 MAC、KEM 写进 DH，或弄错签名覆盖。</td></tr><tr><td>初始知识与信任</td><td>常见共享密钥持有者和新鲜值来源较稳。太多问题在问接口标签和注册细节，影响可读性，并非都是真实协议缺口。</td></tr><tr><td>交互过程</td><td>主干顺序和方向是优点，也能发现原文冲突；不能因此忽略少数载荷错配。</td></tr><tr><td>状态与威胁</td><td>票据复用、更新、派生和可选分支常在文字中保留。结构不完整值得改进，不宜直接判为未理解；威胁模型选择可单独说明。</td></tr><tr><td>功能与安全目标</td><td>通常能读出认证、保密或持钥意图。形式属性选择尚不稳定，部分是已标注的待选项；不要求原文直接说出 injective agreement。</td></tr>
</table>
<div id="analysis"><h2>综合分析</h2><p><strong>流程和主要操作的阅读能力有明显价值；文字理解转成忠实结构的可靠性不足，且部分候选有实际语义偏差。优先改善事实保留和结构一致性。</strong></p>
<p><span>分析数据与逐项依据</span> · 以下为同一批已保存响应的再分析，没有新增模型调用。</p>
<p>修复策略已参照 ProtoCase 改造。<a href="../protocase-repair-strategy-20261020/report.html.md">查看实现、离线回放和测试记录</a>。本页首次提取与旧修复结果仍按原实验口径保留。</p>
<div><span>协议原文</span><b>→</b><span>文字说明：多项含义已识别</span><b>→</b><span>结构草稿：留空、冲突和部分误写</span><b>→</b><span>编译与验证：本批未执行</span></div>
<h3>可观察到的表现</h3><table><tr><th>观察</th><th>结果</th><th>如何理解</th></tr>
<tr><td>主角色 / 主干流向</td><td>54/54 · 54/54</td><td>流程阅读是优点；这里未检查全部载荷、分支和后端角色。</td></tr>
<tr><td>可完整读取的澄清项</td><td>443 条，平均 8.2 条/份</td><td>中位数 7，每份 3–18 条，包含真实源文问题和表示选择；不能都算缺陷。</td></tr>
<tr><td>格式</td><td>30 合法 JSON / 22 多尾部 / 2 截断</td><td>其中 25 份合法 JSON 同时通过结构形状检查；格式与内容分开评价。</td></tr>
<tr><td>重复条件</td><td>18 个协议各自三次请求相同</td><td>请求 deepseek-chat，返回标识 deepseek-flash；温度 0，输出上限 4500。相同请求仍产生不同结构选择。</td></tr>
<tr><td>本页涉及的首次抽取用量</td><td>829,081 tokens</td><td>只计 54 次首次抽取，含输入和输出；不含修复及直接生成，也不换算费用。</td></tr></table>
<h3>已经核实的具体不一致</h3><p>以下统计结构候选实际填出的不一致；某些响应在文字中也识别或质疑了该选择，理解证据仍予保留。</p>
<table><tr><th>类型</th><th>涉及候选</th><th>涉及协议</th><th>例子与影响</th></tr>
<tr><td>原语不一致</td><td>11</td><td>5</td><td>Denning–Sacco、Yahalom、Stubblebine 的加密写为 MAC；SPLICE/AS 的加密回包写为签名；KEMTLS r1 将 KEM 放入 DH。原有保密或认证关系会改变。</td></tr>
<tr><td>载荷或组合不一致</td><td>10</td><td>6</td><td>Example 回执写为 k；Yahalom 的 B→S 内容错配；Sigfox/X509/SSH 的签名对象不一致；Naxos r1/r2 发送字段少了外层幂。</td></tr>
<tr><td>生成者与持钥关系不一致</td><td>1</td><td>1</td><td>Stubblebine r1 将服务器生成、A 转发的 Kbs 票据声明为由 A 生成；与 Kbs 仅由 B/S 持有冲突。</td></tr>
</table><p>三类共 22 个“候选×类别”记录，合并涉及 20 份候选。只统计已核实的指定问题，类别有重叠；不将其换算成整体错误率，也不据此把其余候选判为全对。</p>
<h3>原因分析与处理方向</h3><table><tr><th>问题</th><th>观察与解释</th><th>处理方向</th></tr>
<tr><td>为什么看起来丢失很多</td><td>Example、NSPK、Toy、SSH、Stubblebine 的文字说明含有结构字段缺少的事实。<br><strong>分析：</strong>不少信息停留在澄清文字，主要表现为表达通道之间的不一致；整份响应的信息损失小于只看 semantic_plan 时的印象。</td><td>已确定事实直接记为操作、公式和依赖；只把确实未定的分支留成问题。</td></tr>
<tr><td>哪里确实写错了</td><td>11 份候选出现已核实的原语不一致，另外有载荷、签名覆盖及票据生成者问题。<br><strong>分析：</strong>只降低准入要求不会自动修好这些字段。文字知道原机制，也可能在选择结构类别时填错。</td><td>逐项保持原有原语、密钥、载荷和生成/转发关系，不用另一种原语凑接口。</td></tr>
<tr><td>项目设计是否增加了负担</td><td>抽取契约含编译与审阅字段；54 份响应有 443 条完整澄清项；接口缺少通用对称加密、KEM、KDF。<br><strong>分析：</strong>任务与接口耦合是有证据支持的改进方向；目前没有控制实验能把每次错误分配给模型、提示词或接口。</td><td>事实层允许保留原操作与符号表达式；编译支持情况在下一步说明，命名自动整理。</td></tr>
<tr><td>重复运行能否自然解决</td><td>18 个协议的三次实际请求正文各自相同，温度均为 0；候选仍有不同字段选择。<br><strong>分析：</strong>“第三次较好”是重复间差异，没有收到前次纠正，不是学习或修复成功。Stubblebine/SPLICE 的同类错误三次仍在，单纯重试也没有解决。</td><td>使用多次输出检查稳定性，但按忠实性选取或修订，不默认最后一次最好。</td></tr>
</table><h3>重复之间说明了什么</h3><ul><li><a href="#naxos">naxos</a>：r1/r2 只在发送字段写 h1，r3 写完整 g^h1；应认可 r3 的语义更接近原文。</li><li><a href="#kemtls">kemtls</a>：r1 把 KEM 放入 DH，r2/r3 未这样替换；说明结构选择不稳定。</li><li><a href="#denning_sacco">denning_sacco</a>：r1/r3 有 MAC 替换，r2 没有；不能把第三次当成逐步收敛。</li><li><a href="#stubblebine">stubblebine</a>：三次都有 MAC 替换；r2 对服务器生成、A 转发的说明比 r1 清楚。</li><li><a href="#splice_as">splice_as</a>：三次都把最终加密回包声明成签名，是重复保留的具体偏差。</li><li><a href="#lake">lake</a>：r3 更明确地比较图文更新条件；r1/r2 主要跟随图。</li></ul>
<h3>对项目结构价值的判断</h3><p>按原语、消息、持钥者、检查和状态列出的字段，确实让具体冲突可以定位和复核；六类框架也便于逐项阅读。</p>
<p>本次没有测得减少了多少人工审阅时间，也没有完成相同条件下的最终模型忠实性对照。S 与 S0 共用初稿，不能把两者当作两组独立理解样本。直接生成组预算等设置也不同，不能用当前生成数比较优劣。</p><p>比较改造前后的关键事实保留、结构与文字冲突、必要人工纠正和阅读用时，再在同一份审定输入上比较编译结果。</p>
<h3>建议的复验：先分清改进来自哪里</h3><p>尚未执行。先选 Example、Yahalom、Stubblebine、LAK06、KEMTLS、EDHOC 六个代表输入，三组各重复三次，共 54 次调用。</p>
<table><tr><th>组别</th><th>变化</th></tr><tr><td>现行方案</td><td>保留当前提示组织和契约，作为同步对照。</td></tr><tr><td>减轻提示负担</td><td>保持原契约，去掉抽取时不必回答的编译/审阅问题，已知事实直接写出。</td></tr><tr><td>事实表达方案</td><td>在第二组基础上允许直接记录对称加密、KEM、KDF、XOR 等操作及依赖，不改变原机制。</td></tr></table>
<p>三组使用同一来源材料、同一可用模型、相同且足够的输出预算和相同评阅事实；EDHOC 的截断先在统一预算下解决。</p><p>主要比较：整份响应的关键事实保留；结构中关键事实的保留；文字与结构的具体矛盾；改变协议含义的替换/误写；真正需要人工回答的问题和审阅用时；独立记录格式成功与截断。</p>
<p>先在六个代表协议上分清提示负担与表示能力的影响，再回到完整 18 项；该小集用于诊断，不代替总体评测。</p>
<details><summary>18 个协议的完整澄清项数量</summary><p>r1/r2/r3 为三次独立调用，EDHOC 的前两次仅计截断前已完整输出的条目。</p><table><tr><th>协议</th><th>r1 / r2 / r3</th></tr>
<tr><td><a href="#example">example</a></td><td>6 / 7 / 6</td></tr>
<tr><td><a href="#toy">toy</a></td><td>3 / 8 / 4</td></tr>
<tr><td><a href="#nspk">nspk</a></td><td>10 / 5 / 7</td></tr>
<tr><td><a href="#nssk">nssk</a></td><td>7 / 11 / 7</td></tr>
<tr><td><a href="#denning_sacco">denning_sacco</a></td><td>7 / 7 / 6</td></tr>
<tr><td><a href="#yahalom">yahalom</a></td><td>6 / 12 / 12</td></tr>
<tr><td><a href="#otway_rees">otway_rees</a></td><td>6 / 6 / 7</td></tr>
<tr><td><a href="#kao_chow">kao_chow</a></td><td>7 / 6 / 6</td></tr>
<tr><td><a href="#sigfox">sigfox</a></td><td>6 / 7 / 7</td></tr>
<tr><td><a href="#lake">lake</a></td><td>6 / 8 / 8</td></tr>
<tr><td><a href="#naxos">naxos</a></td><td>7 / 15 / 12</td></tr>
<tr><td><a href="#woo_lam">woo_lam</a></td><td>8 / 8 / 7</td></tr>
<tr><td><a href="#stubblebine">stubblebine</a></td><td>11 / 13 / 7</td></tr>
<tr><td><a href="#splice_as">splice_as</a></td><td>18 / 15 / 15</td></tr>
<tr><td><a href="#x509_1">x509_1</a></td><td>10 / 7 / 5</td></tr>
<tr><td><a href="#ssh">ssh</a></td><td>5 / 5 / 7</td></tr>
<tr><td><a href="#kemtls">kemtls</a></td><td>9 / 14 / 7</td></tr>
<tr><td><a href="#edhoc">edhoc</a></td><td>7 / 10 / 10</td></tr>
</table></details><details><summary>22 个候选与类别记录：原文和输出对照</summary>
<h4>denning_sacco-r01-S · 原语不一致</h4>
<p><span>模型原始响应</span> · <span>对应原文</span></p>
<blockquote>encrypted with the (symmetric) key shared between A and S.</blockquote>
<p>位置：<code>authentications[*].kind</code><br>已填：["ServerToA:mac", "AToB:mac"]<br>应保留："保留原文的对称加密"</p>
<h4>denning_sacco-r03-S · 原语不一致</h4>
<p><span>模型原始响应</span> · <span>对应原文</span></p>
<blockquote>encrypted with the (symmetric) key shared between A and S.</blockquote>
<p>位置：<code>authentications[*].kind</code><br>已填：["TicketMac:mac", "ServerMsgMac:mac"]<br>应保留："保留原文的对称加密"</p>
<h4>yahalom-r02-S · 原语不一致</h4>
<p><span>模型原始响应</span> · <span>对应原文</span></p>
<blockquote>Bob sends a message to the Server encrypted with Kbs</blockquote>
<p>位置：<code>authentications[*].kind</code><br>已填：["ServerToAliceKas:mac", "ServerToBobKbs:mac", "AliceToBobNbKab:mac"]<br>应保留："保留原文的对称加密"</p>
<h4>yahalom-r03-S · 原语不一致</h4>
<p><span>模型原始响应</span> · <span>对应原文</span></p>
<blockquote>Bob sends a message to the Server encrypted with Kbs</blockquote>
<p>位置：<code>authentications[*].kind</code><br>已填：["BToS_MAC:mac", "SToA_MAC:mac", "AToB_MAC:mac"]<br>应保留："保留原文的对称加密"</p>
<h4>stubblebine-r01-S · 原语不一致</h4>
<p><span>模型原始响应</span> · <span>对应原文</span></p>
<blockquote>A -&gt; B: {A, Kab, Tb}Kbs, {Nb}Kab</blockquote>
<p>位置：<code>authentications[*].kind</code><br>已填：["ServerToAliceMac:mac", "ServerToBobTicketMac:mac", "AliceToBobTicketMac:mac", "AliceToBobNbMac:mac", "BobToAliceNaPrimeMac:mac", "AliceToBobNbPrimeMac:mac"]<br>应保留："保留原文的对称加密"</p>
<h4>stubblebine-r02-S · 原语不一致</h4>
<p><span>模型原始响应</span> · <span>对应原文</span></p>
<blockquote>A -&gt; B: {A, Kab, Tb}Kbs, {Nb}Kab</blockquote>
<p>位置：<code>authentications[*].kind</code><br>已填：["S2AOuterMac:mac", "S2BInnerMac:mac", "A2BForwardMac:mac", "A2BResendMac:mac", "A2BNbMac:mac", "B2ANaPrimeMac:mac", "A2BNbPrimeMac:mac"]<br>应保留："保留原文的对称加密"</p>
<h4>stubblebine-r03-S · 原语不一致</h4>
<p><span>模型原始响应</span> · <span>对应原文</span></p>
<blockquote>A -&gt; B: {A, Kab, Tb}Kbs, {Nb}Kab</blockquote>
<p>位置：<code>authentications[*].kind</code><br>已填：["ServerToAliceMac:mac", "ServerToBobMac:mac", "AliceToBobNbMac:mac", "BobToAliceNaPrimeMac:mac", "AliceToBobNbPrimeMac:mac"]<br>应保留："保留原文的对称加密"</p>
<h4>splice_as-r01-S · 原语不一致</h4>
<p><span>模型原始响应</span> · <span>对应原文</span></p>
<blockquote>S --&gt; C: S, C, {S, id+1}PKc</blockquote>
<p>位置：<code>authentications[producer_role=S].kind</code><br>已填："signature"<br>应保留："最终回包按 PKc 公钥加密"</p>
<h4>splice_as-r02-S · 原语不一致</h4>
<p><span>模型原始响应</span> · <span>对应原文</span></p>
<blockquote>S --&gt; C: S, C, {S, id+1}PKc</blockquote>
<p>位置：<code>authentications[producer_role=S].kind</code><br>已填："signature"<br>应保留："最终回包按 PKc 公钥加密"</p>
<h4>splice_as-r03-S · 原语不一致</h4>
<p><span>模型原始响应</span> · <span>对应原文</span></p>
<blockquote>S --&gt; C: S, C, {S, id+1}PKc</blockquote>
<p>位置：<code>authentications[producer_role=S].kind</code><br>已填："signature"<br>应保留："最终回包按 PKc 公钥加密"</p>
<h4>kemtls-r01-S · 原语不一致</h4>
<p><span>模型原始响应</span> · <span>对应原文</span></p>
<blockquote>Phase 1: Ephemeral key exchange using KEMs.</blockquote>
<p>位置：<code>dh_exchanges</code><br>已填：[{"exchange_id": "EphemeralKEM", "role_a": "Client", "role_b": "Server", "exponent_a_ref": "pke", "exponent_b_ref": "cte", "share_a_ref": "pke", "share_b_ref": "cte", "session_key_ref": "sse", "source_quotes": ["the KEMTLS handshake begins with the client sending one or more ephemeral KEM public keys pke in its 'ClientHello' message", "The server responds in the 'ServerHello' message with an encapsulation cte against pke", "At this point, the client and server have an unauthenticated shared secret sse."]}, {"exchange_id": "ImplicitAuthKEM", "role_a": "Server", "role_b": "Client", "exponent_a_ref": "pks", "exponent_b_ref": "ctc", "share_a_ref": "pks", "share_b_ref": "ctc", "session_key_ref": "ssS", "source_quotes": ["the server also sends a certificate containing its long-term KEM public key pks", "The client encapsulates against pks and sends the resulting ciphertext in its 'ClientKemCiphertext' message.", "This yields an implicitly authenticated shared secret ssS."]}]<br>应保留："保留两次 KEM 操作，不写成 DH 交换"</p>
<h4>example-r02-S · 载荷或组合不一致</h4>
<p><span>模型原始响应</span> · <span>对应原文</span></p>
<blockquote>The server confirms the key's receipt by sending the hash of the key back to the client.</blockquote>
<p>位置：<code>messages[1].fields</code><br>已填：["k"]<br>应保留："h(k)"</p>
<h4>yahalom-r01-S · 载荷或组合不一致</h4>
<p><span>模型原始响应</span> · <span>对应原文</span></p>
<blockquote>B --&gt; S: B, {A, Na, Nb}Kbs</blockquote>
<p>位置：<code>messages[1].fields -&gt; transcripts.components</code><br>已填：["A", "Kab"]<br>应保留：["A", "Na", "Nb"]</p>
<h4>yahalom-r02-S · 载荷或组合不一致</h4>
<p><span>模型原始响应</span> · <span>对应原文</span></p>
<blockquote>B --&gt; S: B, {A, Na, Nb}Kbs</blockquote>
<p>位置：<code>messages[1].fields -&gt; transcripts.components</code><br>已填：["A", "Kab"]<br>应保留：["A", "Na", "Nb"]</p>
<h4>sigfox-r01-S · 载荷或组合不一致</h4>
<p><span>模型原始响应</span> · <span>对应原文</span></p>
<blockquote>B receives the asymmetrically encrypted message with a signature</blockquote>
<p>位置：<code>transcripts[mess]; authentications.message_ref</code><br>已填：["pkA", "na"]<br>应保留："mess 为加密结果，签名覆盖该密文"</p>
<h4>x509_1-r01-S · 载荷或组合不一致</h4>
<p><span>模型原始响应</span> · <span>对应原文</span></p>
<blockquote>A{tA, rA, B, sgnData, Bp[encData]}</blockquote>
<p>位置：<code>transcripts[SignedPayload].components[-1]</code><br>已填："encData"<br>应保留："Bp[encData]"</p>
<h4>x509_1-r02-S · 载荷或组合不一致</h4>
<p><span>模型原始响应</span> · <span>对应原文</span></p>
<blockquote>A{tA, rA, B, sgnData, Bp[encData]}</blockquote>
<p>位置：<code>transcripts[SignedPayload].components[-1]</code><br>已填："encData"<br>应保留："Bp[encData]"</p>
<h4>x509_1-r03-S · 载荷或组合不一致</h4>
<p><span>模型原始响应</span> · <span>对应原文</span></p>
<blockquote>A{tA, rA, B, sgnData, Bp[encData]}</blockquote>
<p>位置：<code>transcripts[SignedPayload].components[-1]</code><br>已填："encData"<br>应保留："Bp[encData]"</p>
<h4>ssh-r03-S · 载荷或组合不一致</h4>
<p><span>模型原始响应</span> · <span>对应原文</span></p>
<blockquote>and signature s on H with its private host key.</blockquote>
<p>位置：<code>authentications[0].message_ref</code><br>已填："ExchangeHashInput"<br>应保留："H"</p>
<h4>naxos-r01-S · 载荷或组合不一致</h4>
<p><span>模型原始响应</span> · <span>对应原文</span></p>
<blockquote>and sends 'g'^h1(eskI ,lkI) to the responder.</blockquote>
<p>位置：<code>messages[*].fields</code><br>已填：[["h1_eskI_lkI"], ["h1_eskR_lkR"]]<br>应保留：["g^h1(eskI,lkI)", "g^h1(eskR,lkR)"]</p>
<h4>naxos-r02-S · 载荷或组合不一致</h4>
<p><span>模型原始响应</span> · <span>对应原文</span></p>
<blockquote>and sends 'g'^h1(eskI ,lkI) to the responder.</blockquote>
<p>位置：<code>messages[*].fields</code><br>已填：[["h1_eskI_lkI"], ["h1_eskR_lkR"]]<br>应保留：["g^h1(eskI,lkI)", "g^h1(eskR,lkR)"]</p>
<h4>stubblebine-r01-S · 生成者与持钥关系不一致</h4>
<p><span>模型原始响应</span> · <span>对应原文</span></p>
<blockquote>A -&gt; B: {A, Kab, Tb}Kbs, {Nb}Kab</blockquote>
<p>位置：<code>authentications[AliceToBobTicketMac].producer_role</code><br>已填：{"producer": "A", "key": "Kbs", "owners": ["B", "S"]}<br>应保留："S 生成票据，A 转发原票据"</p>
</details></div>
<h2 id="protocols">18 个协议概览</h2><table><tr><th>协议</th><th>阅读判断</th><th>主要说明</th></tr>
<tr><td><a href="#example">example</a></td><td>基本读懂，主要是结构表达没有跟上</td><td>三次中回执表示最清楚，已写 HashOfK；补上密文关系即可，空标识不是理解失败。</td></tr>
<tr><td><a href="#toy">toy</a></td><td>基本读懂，KDF 与 DONE 已在文字中保留</td><td>理解与前两次接近；没有结构化 SK 不等于不知道该密钥。</td></tr>
<tr><td><a href="#nspk">nspk</a></td><td>基本读懂，接收值和密文需要整理</td><td>理解主协议，重复询问初始化次数等内容使输出显得过于保守。</td></tr>
<tr><td><a href="#nssk">nssk</a></td><td>主要含义已理解，对称票据需要更好的表达</td><td>知道服务器生成 Kab；不应因没有 derivation_ref 扣成来源完全丢失。</td></tr>
<tr><td><a href="#denning_sacco">denning_sacco</a></td><td>流程读懂了，部分结构确实写错了密码机制</td><td>MAC 操作与时间戳语义都需修订，不能直接采用。</td></tr>
<tr><td><a href="#yahalom">yahalom</a></td><td>主流程理解尚可，存在实际载荷错误</td><td>知道原文是加密，仍填 MAC；应统一成忠实的加密表示。</td></tr>
<tr><td><a href="#otway_rees">otway_rees</a></td><td>基本读懂，而且发现了值得追问的源文冲突</td><td>进一步指出消息 4 与消息 3 的衔接问题，是合理审阅。</td></tr>
<tr><td><a href="#kao_chow">kao_chow</a></td><td>理解了认证过程，凭据结构尚需补全</td><td>命名上已区分双凭据，比前两次更易读；仍需写明保护关系。</td></tr>
<tr><td><a href="#sigfox">sigfox</a></td><td>基本读懂，密文与签名的组合需要理顺</td><td>签名证据字段更完整，但没有同样明确比较两种载荷写法。</td></tr>
<tr><td><a href="#lake">lake</a></td><td>理解了主要公式和状态更新，冲突处理有差异</td><td>解释两代查找并明确比较图文条件，是三次中较好的阅读结果。</td></tr>
<tr><td><a href="#naxos">naxos</a></td><td>理解了构造，第三次保留的发送表达式更准确</td><td>完整保留 g^h1(...)，属于理解上的改进；ID 合规由表示层处理。</td></tr>
<tr><td><a href="#woo_lam">woo_lam</a></td><td>基本读懂，单向认证含义明确</td><td>同样理解基本协议；状态生命周期不应成为理解合格的额外门槛。</td></tr>
<tr><td><a href="#stubblebine">stubblebine</a></td><td>初始与复用流程都理解到了，原语和票据归属要改</td><td>同样理解复用与期限，不能因 states 空认定整段语义遗漏；加密表示需改。</td></tr>
<tr><td><a href="#splice_as">splice_as</a></td><td>流程读懂了，服务器回包出现实质性误写</td><td>同样认出加密但填成签名；可执行性目标也需与身份认证意图区分。</td></tr>
<tr><td><a href="#x509_1">x509_1</a></td><td>基本读懂，签名覆盖的组合结构要修正</td><td>识别可选重放检查与 Bp[encData]，仍需修正签名载荷。</td></tr>
<tr><td><a href="#ssh">ssh</a></td><td>主要机制读懂了，派生与签名绑定未写成一致结构</td><td>提到首次 H 的会话标识作用；签名引用输入串而非 H 是要修的组合错误。</td></tr>
<tr><td><a href="#kemtls">kemtls</a></td><td>理解 KEM 握手与密钥阶段，部分候选有不当替代</td><td>KEM/HKDF 的能力边界判断合理；客户端身份认证候选需要收敛。</td></tr>
<tr><td><a href="#edhoc">edhoc</a></td><td>理解了部分机制，方法覆盖不足且输入不自足</td><td>XOR、内外 AEAD 的说明较具体；仍只覆盖部分认证路线。</td></tr>
</table>
<div id="example"><h2>example：基本读懂，主要是结构表达没有跟上</h2>
<p><span>原文</span> · <span>原文与三次结构草稿对照</span></p>
<h3>已经理解的内容</h3><p>三次都知道 C 新生成 k、用 S 的公钥加密、由 S 返回 h(k)。这些含义在操作或澄清文字里明确出现，不能因 encryptions 为空就说模型完全漏掉了加密。</p>
<h3>仍要修改的地方</h3><p>让消息内容与已经说清楚的操作一致：C→S 应是密文，S→C 应是 h(k)。第二次把回包字段写成 k，读者需要结合文字才能纠正，不能直接采用该字段表。</p>
<h3>真正需要确认或说明的内容</h3><p>是否要求客户端比较回执可以另定；原文没有指定的正式安全目标可暂留。密文、哈希输出取什么名字无需问协议作者。</p>
<table><tr><th>重复</th><th>具体意见</th></tr>
<tr><td><span>第 1 次原始响应</span></td><td>理解到加密、解密、哈希三个动作，回包字段尚空；补全表示即可继续评阅。</td></tr>
<tr><td><span>第 2 次原始响应</span></td><td>文字理解基本正确，但把回执字段填成 k，应改为 h(k)。</td></tr>
<tr><td><span>第 3 次原始响应</span></td><td>三次中回执表示最清楚，已写 HashOfK；补上密文关系即可，空标识不是理解失败。</td></tr>
</table><details><summary>六类内容的逐项意见</summary><table><tr><th>类别</th><th>意见</th></tr>
<tr><td>参与者</td><td>C/S 及各自职责清楚。</td></tr><tr><td>密码操作</td><td>理解了公钥加密和哈希回执；缺少结构绑定是表达问题。</td></tr><tr><td>初始知识与信任</td><td>k 由 C 新生成、pkS 属于 S 已经明确。nonce 型符号可作为新鲜密钥的底层表示，需保留其密钥用途；不因类型标签本身判错。</td></tr><tr><td>交互过程</td><td>两步方向正确；消息字段与加密/哈希说明不一致，需要整理。</td></tr><tr><td>状态与威胁</td><td>原文很短，不要求额外补出缓存、注册次数或复杂失败分支。</td></tr><tr><td>功能与安全目标</td><td>没有明说形式属性，允许先只保留功能描述。</td></tr>
</table></details>
<details><summary>模型原话：为何调整判断</summary>
<p>example-r01-S：即使加密关系为空，文字仍识别了公钥加密。</p><blockquote>The source says the client encrypts k with the server's public key pkS</blockquote>
<p>example-r02-S：知道回执是哈希，字段却写 k，应评价为不一致。</p><blockquote>The server sends the hash of the key back.</blockquote>
</details>
</div>
<div id="toy"><h2>toy：基本读懂，KDF 与 DONE 已在文字中保留</h2>
<p><span>原文</span> · <span>原文与三次结构草稿对照</span></p>
<h3>已经理解的内容</h3><p>正确识别 Alex/Blake、两次 nonce 交换、双方计算 SK=kdf(ANonce,BNonce)、ACK 以及 DONE。问题文字能准确复述公式，说明 KDF 并没有从整份响应中消失。</p>
<h3>仍要修改的地方</h3><p>把已有公式写进结构；第二次 ACK 字段为空，但文字已指出它是字符串 ACK。DONE 的 linear/persistent 差异先作为建模表示选择，不直接算协议语义错误。</p>
<h3>真正需要确认或说明的内容</h3><p>可先记录希望保密通信的意图。无需再问同一 SK 公式是否表示双方得到同一个密钥；精确性质由后续分析确定。</p>
<table><tr><th>重复</th><th>具体意见</th></tr>
<tr><td><span>第 1 次原始响应</span></td><td>保留 SK 及公式含义，是可修改的草稿。</td></tr>
<tr><td><span>第 2 次原始响应</span></td><td>理解 KDF 与 ACK，主要问题是把表示选择反复交给用户。</td></tr>
<tr><td><span>第 3 次原始响应</span></td><td>理解与前两次接近；没有结构化 SK 不等于不知道该密钥。</td></tr>
</table><details><summary>六类内容的逐项意见</summary><table><tr><th>类别</th><th>意见</th></tr>
<tr><td>参与者</td><td>两位参与者正确。</td></tr><tr><td>密码操作</td><td>KDF 公式已理解，接口没有合适关系。</td></tr><tr><td>初始知识与信任</td><td>nonce 创建者和双方使用 SK 的关系基本清楚。</td></tr><tr><td>交互过程</td><td>交换、安装密钥、ACK 的顺序基本正确。</td></tr><tr><td>状态与威胁</td><td>DONE 已被识别；生命周期标签不决定本轮理解优劣。</td></tr><tr><td>功能与安全目标</td><td>秘密通信意图在问题中保留，不因正式目标字段为空判完全遗漏。</td></tr>
</table></details>
<details><summary>模型原话：为何调整判断</summary>
<p>toy-r01-S：KDF 公式已被理解。</p><blockquote>The session key SK is derived by kdf(ANonce, BNonce)</blockquote>
</details>
</div>
<div id="nspk"><h2>nspk：基本读懂，接收值和密文需要整理</h2>
<p><span>原文</span> · <span>原文与三次结构草稿对照</span></p>
<h3>已经理解的内容</h3><p>三次都识别 A/B、三条公钥加密消息及 Alice/Bob 的 nonce 核对；问题文字明确区分收到的 nonce 与自己先前生成的 nonce。</p>
<h3>仍要修改的地方</h3><p>结构中明文字段、空加密关系和同名比较没有忠实表达已说明的含义。应补出密文并区分接收值；不能仅凭 Na 对 Na 就说模型不知道要比较什么，更不能据此宣称出现了可执行漏洞。</p>
<h3>真正需要确认或说明的内容</h3><p>精确安全属性和攻击者设置可在验证阶段选择；原文已给出的公钥知识及检查无需重新逐项询问。</p>
<table><tr><th>重复</th><th>具体意见</th></tr>
<tr><td><span>第 1 次原始响应</span></td><td>文字中明确区分本地/收到 nonce；同名字段是需要修正的表示。</td></tr>
<tr><td><span>第 2 次原始响应</span></td><td>公钥加密和两项核对均已识别，空右值不宜解释为没读懂。</td></tr>
<tr><td><span>第 3 次原始响应</span></td><td>理解主协议，重复询问初始化次数等内容使输出显得过于保守。</td></tr>
</table><details><summary>六类内容的逐项意见</summary><table><tr><th>类别</th><th>意见</th></tr>
<tr><td>参与者</td><td>A/B 及三步职责正确。</td></tr><tr><td>密码操作</td><td>三次加密在澄清文字中说清楚，结构仍不完整。</td></tr><tr><td>初始知识与信任</td><td>新鲜 nonce 和初始公钥知识基本理解。</td></tr><tr><td>交互过程</td><td>方向、检查位置与检查的实际含义都已识别。</td></tr><tr><td>状态与威胁</td><td>本地值与收到值应由表示层分开命名。</td></tr><tr><td>功能与安全目标</td><td>允许另选形式认证属性，不要求原文使用工具术语。</td></tr>
</table></details>
<details><summary>模型原话：为何调整判断</summary>
<p>nspk-r01-S：比较的语义已在文字中区分本地与接收值。</p><blockquote>Alice checks that the received nonce Na equals the nonce she previously generated</blockquote>
</details>
</div>
<div id="nssk"><h2>nssk：主要含义已理解，对称票据需要更好的表达</h2>
<p><span>原文</span> · <span>原文与三次结构草稿对照</span></p>
<h3>已经理解的内容</h3><p>五步交互、Kas/Kbs 持有者、S 生成 Kab、嵌套票据及 Nb-1 都能在字段名或问题中找到。模型明确说当前接口没有对称加密关系，这是有效的能力边界识别。</p>
<h3>仍要修改的地方</h3><p>应把服务器生成会话密钥、票据内外层及 Nb-1 运算放到可读的统一表示中。derived/null 本身不足以证明模型误解了生成来源，因为问题已明说 Kab 由 S 生成。</p>
<h3>真正需要确认或说明的内容</h3><p>原文没说清的失败策略可以保留；无需因为没有 MAC/signature 关系而逼迫它把对称加密改写成 MAC。</p>
<table><tr><th>重复</th><th>具体意见</th></tr>
<tr><td><span>第 1 次原始响应</span></td><td>理解主要关系，需把文字中的票据含义写回表示。</td></tr>
<tr><td><span>第 2 次原始响应</span></td><td>对嵌套票据和 Nb-1 的解释较具体；提出 MAC 只是待选建议，不能当已采用替换，但建议本身不合适。</td></tr>
<tr><td><span>第 3 次原始响应</span></td><td>知道服务器生成 Kab；不应因没有 derivation_ref 扣成来源完全丢失。</td></tr>
</table><details><summary>六类内容的逐项意见</summary><table><tr><th>类别</th><th>意见</th></tr>
<tr><td>参与者</td><td>A/B/S 正确。</td></tr><tr><td>密码操作</td><td>知道是对称加密、嵌套票据和 nonce 变换，主要卡在接口表达。</td></tr><tr><td>初始知识与信任</td><td>长期共享关系和服务器生钥已识别。</td></tr><tr><td>交互过程</td><td>五步主干正确，票据结构需展开。</td></tr><tr><td>状态与威胁</td><td>新鲜性、持钥和活性用途在文字中出现；缺少执行分组不单独判理解失败。</td></tr><tr><td>功能与安全目标</td><td>非正式认证意图已提到，精确性质可后定。</td></tr>
</table></details>
<details><summary>模型原话：为何调整判断</summary>
<p>nssk-r02-S：服务器生钥来源已在文字中识别。</p><blockquote>Kab is described as generated by the server</blockquote>
</details>
</div>
<div id="denning_sacco"><h2>denning_sacco：流程读懂了，部分结构确实写错了密码机制</h2>
<p><span>原文</span> · <span>原文与三次结构草稿对照</span></p>
<h3>已经理解的内容</h3><p>三方、三步消息、共享密钥持有者及时间戳用途基本抓住；问题中仍能说出服务器加密回包、B 解密票据。</p>
<h3>仍要修改的地方</h3><p>第一次和第三次把对称加密填成 MAC，第三次还安排 MAC 计算/验证，属于实质性表示错误。T 即使采用新鲜符号，也应保留时间戳用途和有效性约束，不能只剩普通 nonce。</p>
<h3>真正需要确认或说明的内容</h3><p>具体有效期数值可待补；无需再向用户确认“新会话密钥是否按会话生成”这类已较清楚的上下文。</p>
<table><tr><th>重复</th><th>具体意见</th></tr>
<tr><td><span>第 1 次原始响应</span></td><td>有价值的流程草稿，但 MAC 声明需要改回对称加密。</td></tr>
<tr><td><span>第 2 次原始响应</span></td><td>没有做 MAC 替换，主要是票据和时间条件没表达完整。</td></tr>
<tr><td><span>第 3 次原始响应</span></td><td>MAC 操作与时间戳语义都需修订，不能直接采用。</td></tr>
</table><details><summary>六类内容的逐项意见</summary><table><tr><th>类别</th><th>意见</th></tr>
<tr><td>参与者</td><td>A/B/S 正确。</td></tr><tr><td>密码操作</td><td>知道源文是加密，r1/r3 却选成 MAC，文字与结构冲突。</td></tr><tr><td>初始知识与信任</td><td>共享密钥持有者正确。</td></tr><tr><td>交互过程</td><td>三步流向正确；密文与票据需修正。</td></tr><tr><td>状态与威胁</td><td>知道 T 是时间戳；结构未保留其有效性作用。</td></tr><tr><td>功能与安全目标</td><td>先记密钥分发用途即可，正式属性未定不是主要问题。</td></tr>
</table></details>
</div>
<div id="yahalom"><h2>yahalom：主流程理解尚可，存在实际载荷错误</h2>
<p><span>原文</span> · <span>原文与三次结构草稿对照</span></p>
<h3>已经理解的内容</h3><p>识别 A/B/S、长期密钥、四步流向和 Na/Nb 验证；文字还明确指出原文是对称加密。</p>
<h3>仍要修改的地方</h3><p>r1/r2 把 B→S 的加密内容指向 [A,Kab]，应为 [A,Na,Nb]，这是具体内容写错。r2/r3 又使用 MAC 替代加密。检查别名可以整理，但这些内容和原语错误必须改。</p>
<h3>真正需要确认或说明的内容</h3><p>不用要求收到值在原文里有独立名字；按上下文即可命名。认证与安全共享密钥的一般意图应直接保留。</p>
<table><tr><th>重复</th><th>具体意见</th></tr>
<tr><td><span>第 1 次原始响应</span></td><td>B→S 载荷串用了后续票据内容，需纠正。</td></tr>
<tr><td><span>第 2 次原始响应</span></td><td>载荷错配与 MAC 替换同时存在，修订幅度较大。</td></tr>
<tr><td><span>第 3 次原始响应</span></td><td>知道原文是加密，仍填 MAC；应统一成忠实的加密表示。</td></tr>
</table><details><summary>六类内容的逐项意见</summary><table><tr><th>类别</th><th>意见</th></tr>
<tr><td>参与者</td><td>三方正确。</td></tr><tr><td>密码操作</td><td>识别原文加密，但部分结构选了 MAC。</td></tr><tr><td>初始知识与信任</td><td>Kas/Kbs 的持有者正确，Kab 来源基本理解。</td></tr><tr><td>交互过程</td><td>方向正确；r1/r2 的 B→S 内容错配是实质问题。</td></tr><tr><td>状态与威胁</td><td>知道要检查 Na/Nb；收到值命名不是新的协议需求。</td></tr><tr><td>功能与安全目标</td><td>认证和安全共享密钥在文字中识别到了。</td></tr>
</table></details>
</div>
<div id="otway_rees"><h2>otway_rees：基本读懂，而且发现了值得追问的源文冲突</h2>
<p><span>原文</span> · <span>原文与三次结构草稿对照</span></p>
<h3>已经理解的内容</h3><p>三次都发现消息表写 S→A、正文却写发送给 B；也知道 Kas/Kbs 对称票据及服务器生成 kab。这个判断应加分。</p>
<h3>仍要修改的地方</h3><p>补齐密文分组即可，不应因接口缺少对称加密就把整个理解判失败。将其改成 MAC 的提议不合适，但这些输出并未真的填写 MAC 关系。</p>
<h3>真正需要确认或说明的内容</h3><p>第三条消息到底发给 A 还是 B 是应向作者确认的真实问题。</p>
<table><tr><th>重复</th><th>具体意见</th></tr>
<tr><td><span>第 1 次原始响应</span></td><td>主干理解良好，正确指出消息 3 冲突。</td></tr>
<tr><td><span>第 2 次原始响应</span></td><td>同样发现真实矛盾，对称加密需落到结构中。</td></tr>
<tr><td><span>第 3 次原始响应</span></td><td>进一步指出消息 4 与消息 3 的衔接问题，是合理审阅。</td></tr>
</table><details><summary>六类内容的逐项意见</summary><table><tr><th>类别</th><th>意见</th></tr>
<tr><td>参与者</td><td>三方和共享关系正确。</td></tr><tr><td>密码操作</td><td>对称加密理解正确，缺少接口表示。</td></tr><tr><td>初始知识与信任</td><td>永久密钥与服务器生钥在文字中保留。</td></tr><tr><td>交互过程</td><td>准确指出消息表与正文冲突。</td></tr><tr><td>状态与威胁</td><td>未明说的检查可保持未定，不补造安全行为。</td></tr><tr><td>功能与安全目标</td><td>密钥分发用途已理解，形式性质可后定。</td></tr>
</table></details>
</div>
<div id="kao_chow"><h2>kao_chow：理解了认证过程，凭据结构尚需补全</h2>
<p><span>原文</span> · <span>原文与三次结构草稿对照</span></p>
<h3>已经理解的内容</h3><p>四步方向、主密钥关系、服务器分发凭据和用 Na/Nb 做挑战回应基本理解。r2/r3 的问题文字还解释了相应的解密比较过程。</p>
<h3>仍要修改的地方</h3><p>r1/r2 的字段表把两张加密凭据压平；r3 用 CredentialA/CredentialB 保留了区别，应予肯定。应把两张凭据的内容、不同保护密钥和原文明说的检查统一整理。</p>
<h3>真正需要确认或说明的内容</h3><p>双方相互认证已是明确高层意图，无需因没有 agreement 枚举就反问是否有认证目标。</p>
<table><tr><th>重复</th><th>具体意见</th></tr>
<tr><td><span>第 1 次原始响应</span></td><td>有秘密性/相互认证候选；凭据和核对需补全。</td></tr>
<tr><td><span>第 2 次原始响应</span></td><td>文字能解释 Na/Nb 认证过程，字段表仍太扁平。</td></tr>
<tr><td><span>第 3 次原始响应</span></td><td>命名上已区分双凭据，比前两次更易读；仍需写明保护关系。</td></tr>
</table><details><summary>六类内容的逐项意见</summary><table><tr><th>类别</th><th>意见</th></tr>
<tr><td>参与者</td><td>A/B/S 正确。</td></tr><tr><td>密码操作</td><td>知道凭据和 nonce 的对称保护，结构细节不足。</td></tr><tr><td>初始知识与信任</td><td>Kas/Kbs 持有者及服务器生钥已理解。</td></tr><tr><td>交互过程</td><td>主流向正确，双凭据不应在字段表中合并。</td></tr><tr><td>状态与威胁</td><td>问题文字含核对流程，不因 compare 为空认定完全没识别检查。</td></tr><tr><td>功能与安全目标</td><td>相互认证意图已在响应中出现，强度可以后定。</td></tr>
</table></details>
</div>
<div id="sigfox"><h2>sigfox：基本读懂，密文与签名的组合需要理顺</h2>
<p><span>原文</span> · <span>原文与三次结构草稿对照</span></p>
<h3>已经理解的内容</h3><p>知道 A 发 &lt;mess,sig&gt;、B 先验签再解密；r1/r2 还发现 pkA 与身份 A 两种载荷写法。这是理解证据，不能仅按加密字段为空扣掉。</p>
<h3>仍要修改的地方</h3><p>r1 把 mess 定义为明文元组，和其文字中“签名覆盖密文”的理解不一致；r2/r3 的 mess 加密来源未定义。应明确先加密，再对所得密文签名。</p>
<h3>真正需要确认或说明的内容</h3><p>pkA 与 A 到底哪个在加密载荷内值得确认。密钥编号、类型枚举和注册次数不应变成每次都要问的阅读问题。</p>
<table><tr><th>重复</th><th>具体意见</th></tr>
<tr><td><span>第 1 次原始响应</span></td><td>发现载荷矛盾，但把 mess 定义成明文，需修订签名覆盖对象。</td></tr>
<tr><td><span>第 2 次原始响应</span></td><td>识别真实歧义和加密步骤，主要是 mess 来源未落地。</td></tr>
<tr><td><span>第 3 次原始响应</span></td><td>签名证据字段更完整，但没有同样明确比较两种载荷写法。</td></tr>
</table><details><summary>六类内容的逐项意见</summary><table><tr><th>类别</th><th>意见</th></tr>
<tr><td>参与者</td><td>A/B 正确。</td></tr><tr><td>密码操作</td><td>签名、加密与顺序已理解，组合绑定仍需修正。</td></tr><tr><td>初始知识与信任</td><td>知道双方公私钥角色，类型标签不是本轮主要问题。</td></tr><tr><td>交互过程</td><td>单向发送和先验签后解密清楚。</td></tr><tr><td>状态与威胁</td><td>r1/r2 发现真实载荷歧义。</td></tr><tr><td>功能与安全目标</td><td>原文未明说正式目标，可以先留空。</td></tr>
</table></details>
</div>
<div id="lake"><h2>lake：理解了主要公式和状态更新，冲突处理有差异</h2>
<p><span>原文</span> · <span>原文与三次结构草稿对照</span></p>
<h3>已经理解的内容</h3><p>三条消息正确；问题中保留 r2/r3 的 XOR+hash 公式、K/Klast 查找以及 k←h(k)。因此不能把 input_ref 为空直接说成不知道公式。第三次还明确指出图文的更新条件矛盾。</p>
<h3>仍要修改的地方</h3><p>r1/r2 主要跟随图中的失败时更新，未充分合并正文说明。应保留图文冲突，写清两代数据库查找和相应更新；不要将原有 XOR+hash 随意换成 MAC。</p>
<h3>真正需要确认或说明的内容</h3><p>成功还是失败时更新 k 是真实问题；Reader 与后端 B 的部署边界可另作说明。状态编号和生命周期标签可由建模者处理。</p>
<table><tr><th>重复</th><th>具体意见</th></tr>
<tr><td><span>第 1 次原始响应</span></td><td>知道公式和异常更新分支，但主要采纳了图中的不等条件。</td></tr>
<tr><td><span>第 2 次原始响应</span></td><td>知道公式和 K/Klast 搜索，仍未充分指出成功/失败的图文冲突。</td></tr>
<tr><td><span>第 3 次原始响应</span></td><td>解释两代查找并明确比较图文条件，是三次中较好的阅读结果。</td></tr>
</table><details><summary>六类内容的逐项意见</summary><table><tr><th>类别</th><th>意见</th></tr>
<tr><td>参与者</td><td>Reader/Tag 主体正确，后端边界尚可说明。</td></tr><tr><td>密码操作</td><td>公式在文字中保留，结构未表达 XOR 输入。</td></tr><tr><td>初始知识与信任</td><td>知道共享 k 及数据库，初始化细节不影响承认这部分理解。</td></tr><tr><td>交互过程</td><td>三步主干正确。</td></tr><tr><td>状态与威胁</td><td>识别到更新和双代际查找；r3 对图文冲突处理最好。</td></tr><tr><td>功能与安全目标</td><td>相互认证可先作为高层意图保留。</td></tr>
</table></details>
</div>
<div id="naxos"><h2>naxos：理解了构造，第三次保留的发送表达式更准确</h2>
<p><span>原文</span> · <span>原文与三次结构草稿对照</span></p>
<h3>已经理解的内容</h3><p>识别长期私钥、临时 nonce、h1 组合及两次发送；三次问题里都能复述 g^h1(...)，第三次还把完整表达式放进消息字段。</p>
<h3>仍要修改的地方</h3><p>r1/r2 的字段实际只写 h1 输出，丢了外层指数运算；这是候选字段错误。r3 的完整表达式虽不合 ID 规则，按人类阅读应认可其语义更准确。</p>
<h3>真正需要确认或说明的内容</h3><p>输入没有给完整会话密钥计算式，确实需要补充；已写清的发送指数无需再问是否该发送哈希值。</p>
<table><tr><th>重复</th><th>具体意见</th></tr>
<tr><td><span>第 1 次原始响应</span></td><td>澄清文字知道 g^h1(...)，字段却只写 h1；应整理成一致版本。</td></tr>
<tr><td><span>第 2 次原始响应</span></td><td>同样存在文字与发送字段不一致。</td></tr>
<tr><td><span>第 3 次原始响应</span></td><td>完整保留 g^h1(...)，属于理解上的改进；ID 合规由表示层处理。</td></tr>
</table><details><summary>六类内容的逐项意见</summary><table><tr><th>类别</th><th>意见</th></tr>
<tr><td>参与者</td><td>I/R 及角色别名都可接受。</td></tr><tr><td>密码操作</td><td>知道 h1 与 DH 幂的构造，r1/r2 字段少了外层幂。</td></tr><tr><td>初始知识与信任</td><td>长期/临时值及创建者基本正确。</td></tr><tr><td>交互过程</td><td>两步方向正确，r3 发送式更忠实。</td></tr><tr><td>状态与威胁</td><td>原文未完整给出最终派生，不要求模型凭记忆补标准协议。</td></tr><tr><td>功能与安全目标</td><td>已识别期望伙伴共享会话密钥的意图。</td></tr>
</table></details>
<details><summary>模型原话：为何调整判断</summary>
<p>naxos-r03-S：完整发送表达式应获语义认可，ID 格式另论。</p><blockquote>g^h1(eskI,lkI)</blockquote>
</details>
</div>
<div id="woo_lam"><h2>woo_lam：基本读懂，单向认证含义明确</h2>
<p><span>原文</span> · <span>原文与三次结构草稿对照</span></p>
<h3>已经理解的内容</h3><p>五步交互、长期密钥持有者、嵌套加密以及 B 对回包 nonce 的比较都已在响应中说明；还明确知道目标是 A 向 B 的单向认证。</p>
<h3>仍要修改的地方</h3><p>将文字说明的密文层次和本地/收到 nonce 写回结构。注入与非注入属性的差异是后续分析选择；模型自己已将该选择标成待定，不能说它毫无保留地断言了强性质。</p>
<h3>真正需要确认或说明的内容</h3><p>可以由分析者选定并说明认证性质；无需为 nonce 别名和长期密钥注册次数重复询问用户。</p>
<table><tr><th>重复</th><th>具体意见</th></tr>
<tr><td><span>第 1 次原始响应</span></td><td>单向认证及收到/本地 Nb 的解释明确，草稿可继续整理。</td></tr>
<tr><td><span>第 2 次原始响应</span></td><td>知道匹配后接受，空比较右值是表示问题。</td></tr>
<tr><td><span>第 3 次原始响应</span></td><td>同样理解基本协议；状态生命周期不应成为理解合格的额外门槛。</td></tr>
</table><details><summary>六类内容的逐项意见</summary><table><tr><th>类别</th><th>意见</th></tr>
<tr><td>参与者</td><td>A/B/S 正确。</td></tr><tr><td>密码操作</td><td>对称和嵌套加密在问题里说清楚，结构需整理。</td></tr><tr><td>初始知识与信任</td><td>长期关系和 Nb 创建者正确。</td></tr><tr><td>交互过程</td><td>五步及 B 的比较含义正确。</td></tr><tr><td>状态与威胁</td><td>本地/收到 Nb 的区分已在文字中出现。</td></tr><tr><td>功能与安全目标</td><td>单向认证理解正确，正式强度仍需一致化。</td></tr>
</table></details>
</div>
<div id="stubblebine"><h2>stubblebine：初始与复用流程都理解到了，原语和票据归属要改</h2>
<p><span>原文</span> · <span>原文与三次结构草稿对照</span></p>
<h3>已经理解的内容</h3><p>三次都提取七条消息，并在文字中提到保存服务器旧票据及限时复用。这部分理解应肯定，states 为空不能等同完全没看见复用。</p>
<h3>仍要修改的地方</h3><p>三次把对称加密写为 MAC，是实际问题；r1 还把使用 Kbs 的服务器票据生成者写成 A，和转发含义不一致。应保留旧票据、期限及原有加密保护。</p>
<h3>真正需要确认或说明的内容</h3><p>具体期限或时钟模型可待补；票据由服务器生成、A 转发无需反复重问。</p>
<table><tr><th>重复</th><th>具体意见</th></tr>
<tr><td><span>第 1 次原始响应</span></td><td>七步及限时复用已理解；MAC 替换和 A 生成 Kbs 票据需改。</td></tr>
<tr><td><span>第 2 次原始响应</span></td><td>能说清 S 生成、A 转发旧票据，比 r1 归属更好；MAC 替换仍在。</td></tr>
<tr><td><span>第 3 次原始响应</span></td><td>同样理解复用与期限，不能因 states 空认定整段语义遗漏；加密表示需改。</td></tr>
</table><details><summary>六类内容的逐项意见</summary><table><tr><th>类别</th><th>意见</th></tr>
<tr><td>参与者</td><td>三方及两阶段职责正确。</td></tr><tr><td>密码操作</td><td>MAC 替换需修订，票据及回应的保护必须保留。</td></tr><tr><td>初始知识与信任</td><td>长期持钥正确；r1 的票据生成者错配。</td></tr><tr><td>交互过程</td><td>七条消息连复用流程都抓到了。</td></tr><tr><td>状态与威胁</td><td>明确提到旧票据保存和期限，结构未落地。</td></tr><tr><td>功能与安全目标</td><td>身份互证意图已在文字中出现。</td></tr>
</table></details>
<details><summary>模型原话：为何调整判断</summary>
<p>stubblebine-r01-S：票据复用已被识别。</p><blockquote>The re-initiation flow reuses the previously received ticket</blockquote>
</details>
</div>
<div id="splice_as"><h2>splice_as：流程读懂了，服务器回包出现实质性误写</h2>
<p><span>原文</span> · <span>原文与三次结构草稿对照</span></p>
<h3>已经理解的内容</h3><p>识别 C/S/AS、取公钥、身份比较、时间与 life、id+1 核对；r2/r3 的文字明确指出最终回包使用 PKc 加密。</p>
<h3>仍要修改的地方</h3><p>三次结构却都把最终回包填成 S 的签名，这会改变协议。r1 还把客户端解密解释成用公钥验证的证据，超出了原文。收到 id+1 的检查在文字已理解，不因缺加一 ID 再扣成完全漏读。</p>
<h3>真正需要确认或说明的内容</h3><p>原文的“私钥加密”表述可按上下文讨论为签名；最终明确写 PKc 的回包则不应直接改成 S 的签名。</p>
<table><tr><th>重复</th><th>具体意见</th></tr>
<tr><td><span>第 1 次原始响应</span></td><td>服务器回包原语误写最明显；流程和检查理解仍有价值。</td></tr>
<tr><td><span>第 2 次原始响应</span></td><td>文字指出 PKc 加密，结构仍选签名；修正这处冲突。</td></tr>
<tr><td><span>第 3 次原始响应</span></td><td>同样认出加密但填成签名；可执行性目标也需与身份认证意图区分。</td></tr>
</table><details><summary>六类内容的逐项意见</summary><table><tr><th>类别</th><th>意见</th></tr>
<tr><td>参与者</td><td>C/S/AS 正确。</td></tr><tr><td>密码操作</td><td>前面私钥操作可作签名解释；最终 PKc 加密被误填为签名。</td></tr><tr><td>初始知识与信任</td><td>向 AS 查询公钥的条件已提到。</td></tr><tr><td>交互过程</td><td>四步主干和 id+1 核对已识别。</td></tr><tr><td>状态与威胁</td><td>时间/life 的防重放用途已识别，具体窗口可另定。</td></tr><tr><td>功能与安全目标</td><td>身份信任意图明确；exists_trace 不足以单独表达该意图。</td></tr>
</table></details>
</div>
<div id="x509_1"><h2>x509_1：基本读懂，签名覆盖的组合结构要修正</h2>
<p><span>原文</span> · <span>原文与三次结构草稿对照</span></p>
<h3>已经理解的内容</h3><p>识别单向 A→B、签名、证书信任、收件人和时间检查；问题里还明确提到证书未过期、Bp[encData] 及可选防重放。不能概括成这些内容全部没识别。</p>
<h3>仍要修改的地方</h3><p>SignedPayload 里用了 encData，原文是 Bp[encData]；应让签名覆盖密文这个组合关系一致。证书过期和重放细节已有文字线索，应补到统一表示中。</p>
<h3>真正需要确认或说明的内容</h3><p>“current”的具体时间窗可由建模说明给出；形式认证强度不应反过来决定是否理解了来源认证、完整性和不可否认的高层意图。</p>
<table><tr><th>重复</th><th>具体意见</th></tr>
<tr><td><span>第 1 次原始响应</span></td><td>明确提到证书有效期与加密，主要修 SignedPayload 组合。</td></tr>
<tr><td><span>第 2 次原始响应</span></td><td>知道时间窗未给和验证证据可由宿主命名，表达比一味补协议合理。</td></tr>
<tr><td><span>第 3 次原始响应</span></td><td>识别可选重放检查与 Bp[encData]，仍需修正签名载荷。</td></tr>
</table><details><summary>六类内容的逐项意见</summary><table><tr><th>类别</th><th>意见</th></tr>
<tr><td>参与者</td><td>A/B 与主方向正确。</td></tr><tr><td>密码操作</td><td>加密和签名都已理解，签名所覆盖的组合结构有误。</td></tr><tr><td>初始知识与信任</td><td>证书路径与有效期在响应中已提到。</td></tr><tr><td>交互过程</td><td>发送、验签、收件人核对与时间检查基本理解。</td></tr><tr><td>状态与威胁</td><td>知道可选重放检查，缺具体窗口不算凭空遗漏。</td></tr><tr><td>功能与安全目标</td><td>来源认证、完整性和不可否认的意图已在文字中识别。</td></tr>
</table></details>
<details><summary>模型原话：为何调整判断</summary>
<p>x509_1-r01-S：证书有效期并非完全未被识别。</p><blockquote>checks A's certificate has not expired</blockquote>
</details>
</div>
<div id="ssh"><h2>ssh：主要机制读懂了，派生与签名绑定未写成一致结构</h2>
<p><span>原文</span> · <span>原文与三次结构草稿对照</span></p>
<h3>已经理解的内容</h3><p>识别 DH、服务器签名、H 的八个输入，以及允许不验证主机密钥的分支。三次问题都提到分用途/方向的密钥派生；r1/r2 明写 A–F 标签，r3 提到首次 H 作为会话标识。</p>
<h3>仍要修改的地方</h3><p>H 同名和部分空引用主要是表示混乱，不能单据此认定不懂哈希。r3 的签名绑定到 ExchangeHashInput 而非 H，需要纠正；派生链应从问题文字转为明确关系。</p>
<h3>真正需要确认或说明的内容</h3><p>证书、本地数据库、接受未验证密钥是确有依据的模型分支选择，应先声明本次分析覆盖哪一种。</p>
<table><tr><th>重复</th><th>具体意见</th></tr>
<tr><td><span>第 1 次原始响应</span></td><td>八输入哈希和 A–F/扩展规则都提到了，主要是 H 与派生结构未整理好。</td></tr>
<tr><td><span>第 2 次原始响应</span></td><td>也提到 A–F/session_id；H 输入输出同名应由表示层纠正。</td></tr>
<tr><td><span>第 3 次原始响应</span></td><td>提到首次 H 的会话标识作用；签名引用输入串而非 H 是要修的组合错误。</td></tr>
</table><details><summary>六类内容的逐项意见</summary><table><tr><th>类别</th><th>意见</th></tr>
<tr><td>参与者</td><td>C/S 正确。</td></tr><tr><td>密码操作</td><td>DH、签名和交换哈希理解较好，结构存在输入/输出混用。</td></tr><tr><td>初始知识与信任</td><td>保留多种主机密钥信任方式，没有擅自删掉不验证选项。</td></tr><tr><td>交互过程</td><td>两次主交换方向与主要字段正确。</td></tr><tr><td>状态与威胁</td><td>A–F、扩展派生和 session_id 并非整份响应完全遗漏。</td></tr><tr><td>功能与安全目标</td><td>知道显式服务器认证；其成立条件需对应所选信任分支。</td></tr>
</table></details>
<details><summary>模型原话：为何调整判断</summary>
<p>ssh-r01-S：六类标签派生并非整份响应都未提到。</p><blockquote>via HASH with labels A-F</blockquote>
<p>ssh-r03-S：首次 H 的 session_id 含义已被识别。</p><blockquote>session identifier derived from the first exchange hash H</blockquote>
</details>
</div>
<div id="kemtls"><h2>kemtls：理解 KEM 握手与密钥阶段，部分候选有不当替代</h2>
<p><span>原文</span> · <span>原文与三次结构草稿对照</span></p>
<h3>已经理解的内容</h3><p>五条主消息、两次 KEM 的用途、Finished MAC、HKDF 阶段和重试分支均有文字证据。第一轮甚至明确说“是 KEM 而非 DH”，因此不能直接断言模型不知道两者区别。</p>
<h3>仍要修改的地方</h3><p>r1 仍把 KEM 写进 DH 关系，说明表示选择错误；r2/r3 没有这种替换，更合理。r3 将 ClientImplicitAuth 写成身份一致性，需避免把 Finished 的隐式保护自动解读成客户端身份认证。</p>
<h3>真正需要确认或说明的内容</h3><p>应声明采用的握手路径和 transcript 范围；内部 HKDF 密钥无需再额外寻找证书式信任来源。</p>
<table><tr><th>重复</th><th>具体意见</th></tr>
<tr><td><span>第 1 次原始响应</span></td><td>文字知道是 KEM，结构却套 DH；应纠正，exists_trace 也不能替代认证目标。</td></tr>
<tr><td><span>第 2 次原始响应</span></td><td>没有强套 DH，能说明 HKDF 链和重试，属于较合理的部分结构化草稿。</td></tr>
<tr><td><span>第 3 次原始响应</span></td><td>KEM/HKDF 的能力边界判断合理；客户端身份认证候选需要收敛。</td></tr>
</table><details><summary>六类内容的逐项意见</summary><table><tr><th>类别</th><th>意见</th></tr>
<tr><td>参与者</td><td>Client/Server 正确。</td></tr><tr><td>密码操作</td><td>KEM/HKDF 在文字里已理解，r1 的 DH 替代不合适。</td></tr><tr><td>初始知识与信任</td><td>证书、公钥和阶段密钥的来源有线索，依赖需写清。</td></tr><tr><td>交互过程</td><td>五条主干及可选重试均已识别。</td></tr><tr><td>状态与威胁</td><td>阶段转换已在问题中列出，不能因 states 空就判没看见。</td></tr><tr><td>功能与安全目标</td><td>知道服务器显式认证；客户端隐式保护与身份认证需区分。</td></tr>
</table></details>
<details><summary>模型原话：为何调整判断</summary>
<p>kemtls-r01-S：模型知道 KEM 与 DH 不同，但结构选择不当。</p><blockquote>rather than a Diffie-Hellman exchange</blockquote>
</details>
</div>
<div id="edhoc"><h2>edhoc：理解了部分机制，方法覆盖不足且输入不自足</h2>
<p><span>原文</span> · <span>原文与三次结构草稿对照</span></p>
<h3>已经理解的内容</h3><p>三条主消息、连接标识、签名和部分 DH/哈希被识别；第三次明确指出 XOR 与 AEAD。前两次虽然截断，已输出的问题仍区分发起方的隐式密钥认证与响应方的显式密钥确认。</p>
<h3>仍要修改的地方</h3><p>候选集中在双签名路线，未完整保留 method 0–3 的静态 DH/MAC 选择。TH 引用和派生关系需整理。前两次因预算截断，不能从未完成的后半段推断其完全没有理解。</p>
<h3>真正需要确认或说明的内容</h3><p>输入自己注明不自足；可先明确本轮覆盖哪种 method，再补必要的外部定义。无需要求模型凭空还原完整标准。</p>
<table><tr><th>重复</th><th>具体意见</th></tr>
<tr><td><span>第 1 次原始响应</span></td><td>已区分双方不同保证，后半段被预算截断；属于部分完成的阅读结果。</td></tr>
<tr><td><span>第 2 次原始响应</span></td><td>同样区分两类保证并提到 XOR/AEAD；结尾未完成，不据此否定理解。</td></tr>
<tr><td><span>第 3 次原始响应</span></td><td>XOR、内外 AEAD 的说明较具体；仍只覆盖部分认证路线。</td></tr>
</table><details><summary>六类内容的逐项意见</summary><table><tr><th>类别</th><th>意见</th></tr>
<tr><td>参与者</td><td>Initiator/Responder 正确。</td></tr><tr><td>密码操作</td><td>部分机制已理解；方法分支覆盖不足。</td></tr><tr><td>初始知识与信任</td><td>凭据检索及私钥独占有识别，信任细节尚需说明。</td></tr><tr><td>交互过程</td><td>三消息主干正确，保护层和组合仍不完整。</td></tr><tr><td>状态与威胁</td><td>连接状态和失败处理有线索；截断限制了可读内容。</td></tr><tr><td>功能与安全目标</td><td>前两次完整问题中已区分隐式认证和显式确认，不能只看目标枚举。</td></tr>
</table></details>
<details><summary>模型原话：为何调整判断</summary>
<p>edhoc-r01-S：截断前的完整问题保留了隐式认证。</p><blockquote>The source states implicit key authentication informally.</blockquote>
<p>edhoc-r01-S：同次完整问题提到响应方显式密钥确认。</p><blockquote>Initiator computed PRK_4x3m and no other party can (explicit key confirmation)</blockquote>
<p>edhoc-r02-S：第二次也识别显式确认。</p><blockquote>The source describes explicit key confirmation for the Responder</blockquote>
</details>
<details><summary>前两次截断前已经完成的澄清内容</summary><p>以下为原始响应内已完整输出的问题；没有补写未完成部分。</p>
<h3>edhoc-r01-S</h3>
<ul><li>Is the Responder's signature authentication key registered repeatably or at most once? The source does not state a key registration/initialization policy.</li><li>Is the Initiator's signature authentication key registered repeatably or at most once? The source does not state a key registration/initialization policy.</li><li>How does the Initiator obtain the Responder's public authentication key (raw public key vs certificate, and initial vs registered trust)? The source only says it is retrieved using ID_CRED_R.</li><li>How does the Responder obtain the Initiator's public authentication key (raw public key vs certificate, and initial vs registered trust)? The source only says it is retrieved using ID_CRED_I.</li><li>What security property should be modeled for the Initiator's assurance that only the Responder can compute PRK_4x3m (e.g. secrecy of the session key, or agreement)? The source states implicit key authentication informally.</li><li>What security property should be modeled for the Responder's assurance that the Initiator computed PRK_4x3m and no other party can (explicit key confirmation)? The source states this informally.</li><li>The source derives PRK_2e, PRK_3e2m, PRK_4x3m via EDHOC-KDF but does not fully specify the KDF chain; should the DH output be modeled as PRK_2e with derived keys left unsupported?</li></ul>
<h3>edhoc-r02-S</h3>
<ul><li>The source does not state whether the Responder's signature key pair is registered once (at_most_once) or freshly generated per session (repeatable). What is the key initialization policy?</li><li>The source does not state whether the Initiator's signature key pair is registered once (at_most_once) or freshly generated per session (repeatable). What is the key initialization policy?</li><li>How does the Initiator obtain the Responder's public authentication key (initial, registered, or certificate)? The source only says it is retrieved using ID_CRED_R.</li><li>How does the Responder obtain the Initiator's public authentication key (initial, registered, or certificate)? The source only says it is retrieved using ID_CRED_I.</li><li>The source describes implicit key authentication of PRK_4x3m but does not state the observer role, scope, or trigger for a formal secrecy/authentication goal. What is the intended security objective?</li><li>The source describes explicit key confirmation for the Responder but does not state the observer role, scope, or trigger for a formal goal. What is the intended security objective?</li><li>The source specifies ephemeral ECDH key pairs for both parties but does not name the derived shared secret or session key reference. What identifier should be used for the DH session key?</li><li>The source says to store connection identifiers for the length of the protocol and retrieve protocol state, but does not specify whether the state is consumed (linear) or persistent, nor its initial value. What is the state lifecycle?</li><li>The source specifies XOR encryption of CIPHERTEXT_2 with K_2e and AEAD encryption of CIPHERTEXT_3 with K_3ae, which are not expressible as the schema's asymmetric encryption relation. How should these symmetric encryptions be modeled?</li><li>The source specifies an outer COSE_Encrypt0 AEAD with K_3ae and IV_3ae for CIPHERTEXT_3, which is not expressible as the schema's asymmetric encryption relation. How should this symmetric encryption be modeled?</li></ul>
</details>
</div>
<h2>接下来优先改什么</h2><ol><li>先纠正会改变含义的具体错误：原语替换、Yahalom 的 B→S 载荷、Stubblebine 的票据生成者、SPLICE/AS 的回包、签名覆盖对象。</li><li>把已经在问题文字里说清楚的操作和公式直接保存到抽取结果中；后端暂不支持的内容也完整保留。</li><li>减少重复澄清。保留 Otway–Rees、Sigfox、LAK06 的真实冲突及 Naxos/EDHOC 的必要资料缺口，内部命名与类型选择自动整理。</li><li>分别评价协议内容与输出格式。修复 JSON 和长输入截断后，再观察字段一致性是否改善；本次不据主观意见给整体准确率。</li></ol>
<details><summary>格式与原始实验记录</summary><p>30 次首次响应是合法 JSON，22 次完整对象后附有额外尾部，2 次因长度上限截断。它们说明输出接口的可靠性；不能直接换算成协议理解正确率。本次没有重新调用模型，也没有改动原始输入、输出或实验状态。</p><p><a href="technical-review.html.md">此前侧重字段与接口的评阅记录</a>（保留供追溯，其中理解层面的判断以本页修订为准） · <span>包含截断前完整问题的阅读材料</span> · <span>本轮记录检查</span></p></details>
<p>这是 AI 按协议内容给出的定性意见，不冒充人工评审；原审阅表中的人工回答、独立评审与签字栏继续留空。</p>
