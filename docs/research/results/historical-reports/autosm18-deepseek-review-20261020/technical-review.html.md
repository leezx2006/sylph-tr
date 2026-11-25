# DeepSeek 六类提取评阅

<h1>DeepSeek 六类需求提取：逐协议 AI 评阅</h1>
<p>2026-10-20 · 对照保存的 AutoSM 原文与 54 份首次提取；不重新调用模型、不修改原始实验结果。</p>
<p>本次评阅区分文本理解、结构化表达、输出封装与原文缺失。格式失败的响应只提取完整 JSON 前缀或完整 semantic_plan 子树用于取证；它们仍是原来的失败样本。本次不是用户确认或独立人工忠实性证书。</p>
<p><span>填写了 AI 意见的审阅表 JSON</span> · <span>54 份逐项评阅</span> · <span>取证数据</span> · <span>可复核检查</span> · <span>28 项字段复核</span></p>
<h2>总体判断</h2><p>主角色和主干消息方向在本次按原文列出的简化口径下都提取到了，但这只是流程骨架；密码操作、密钥/数据类型、收到值与本地值的绑定、状态条件和目标强度仍有严重缺口。不能用“26 份草稿 + 28 次失败”直接判断理解能力：其中 22 次是尾部 JSON 封装错误，另 2 次截断；54 份都能取出完整 JSON 形状的 semantic_plan 供只读评阅，这不等于语义完整。当前契约的加密关系只支持实验性非对称加密，缺少通用对称加密、KEM、KDF 和部分时间/分支语义。这些限制与模型的遗漏、改写并存；目前没有控制实验，不能断言契约导致了每一次错误。抽取阶段承担了过多编译和审阅条件，也是需要改进的设计问题。模型有价值的能力是识别主干和真实歧义；当前结果尚不适合未经修订直接进入正式编译验证。 不过 Example、NSPK 等非对称加密场景本来有对应关系却仍未使用，不能把所有遗漏归因于契约限制。</p>
<p>设计自查：Example 的 394 字符原文对应约 39443 字符的完整请求，主要负担来自结构契约与指令。接口偏窄、模型错误和输出预算限制需分别归因。此前“契约迫使模型改写”的措辞过强，已修正；没有控制实验支持该因果断言。详见 <span>设计自查记录</span>。</p>
<table><tr><th>六类</th><th>总体判断</th></tr><tr><td>参与者</td><td>主角色识别较好；简化主角色检查 54/54，LAK06 的后端部署边界仍需澄清。</td></tr><tr><td>密码操作</td><td>最主要的薄弱点：密文、签名覆盖、KDF 和密钥绑定缺失，部分候选替换了原语。</td></tr><tr><td>初始知识与信任</td><td>常见长期共享密钥持有者较稳定；公钥身份、来源和信任策略经常混在类型或澄清问题里。</td></tr><tr><td>交互过程</td><td>简化主干消息方向 54/54；此指标不检查密文内容、可选分支或接收值绑定。</td></tr><tr><td>状态与威胁</td><td>能够识别部分真实冲突，但生命周期、时间窗口、更新分支与复用状态不完整。</td></tr><tr><td>功能与安全目标</td><td>有遗漏，也有把认证自动选成注入一致性或降成可执行性的情况；应先保留高层意图再审定强度。</td></tr></table>
<h2>输出与可复核计数</h2><table><tr><th>检查</th><th>结果</th><th>含义</th></tr><tr><td>完整合法 JSON</td><td>30</td><td>54 次首次提取中 30 次；不等于语义准入。</td></tr><tr><td>原始合法 JSON 且 wire schema 形状通过</td><td>25</td><td>只检查实际发送的结构约束，不证明原文忠实性。</td></tr><tr><td>完整前缀之后仍有尾部字段</td><td>22</td><td>原有生产结果保持失败；仅只读检查已输出的计划。</td></tr><tr><td>输出长度截断</td><td>2</td><td>均为 EDHOC，completion_tokens=4500；完整计划子树已输出，后面的内容未完成。</td></tr><tr><td>含 encryptions 声明的候选</td><td>0</td><td>54 份取证计划中为 0；并非所有输入都需要非对称加密，但多个明确需要的任务也没有声明。</td></tr><tr><td>含同引用 compare 的候选</td><td>10</td><td>绑定诊断，不能当作已执行漏洞。</td></tr><tr><td>含 input_ref=output_ref 的 hash 候选</td><td>3</td><td>SSH r2 与 EDHOC r1/r3；原样保留。</td></tr><tr><td>行内原文引用次数</td><td>1479</td><td>包含重复引用，不是独立事实数。</td></tr><tr><td>非逐字的引用次数</td><td>222</td><td>214 次仅空白不同，其余 8 次可由源文行尾反斜线解释；不能归为编造。</td></tr></table>
<p>主角色/方向的检查口径是本次评阅根据原文列出的事后描述性口径，排除了密码内容、可选/错误路径和 LAK06 后端角色，Otway–Rees 按消息表记录方向并另外标出冲突。它不是完整准确率或预注册盲测结果。</p>
<p>代码侧限制可对照 <span>冻结的 requirement_semantic_plan.py</span>：encryption 的说明明确为 Experimental asymmetric encryption relation；DH、MAC 等另有各自关系，不能混作等价替代。</p>
<p>修复阶段没有发布对 semantic_plan 的修改，因此本次首次提取中的语义问题也没有被修复后结果消除。27 次修复尝试不作为新的独立提取样本评分。</p>
<details><summary>只读取证准备记录</summary><pre>{
  "candidates": 54,
  "parse_modes": {
    "strict_json": 30,
    "complete_plan_subtree_of_truncated_response": 2,
    "complete_prefix_only_not_valid_response": 22
  },
  "finish_reasons": {
    "stop": 52,
    "length": 2
  },
  "published_plan_changes": 0,
  "new_model_calls": 0,
  "original_results_modified": false
}</pre></details>
<h2>18 项概览</h2><table><tr><th>协议</th><th>评阅结论</th><th>主要发现</th></tr>
<tr><td><a href="#example">example</a></td><td>角色与两步交互清楚，但密文与哈希没有稳定保留下来，暂不能确认。</td><td>发送密文被写成发送 k；回执内容三次不一致</td></tr>
<tr><td><a href="#toy">toy</a></td><td>顺序、ACK 和 DONE 的骨架较好，KDF 及状态语义未完整落地。</td><td>KDF 等式没有结构化表达；DONE 生命周期在重复之间漂移；ACK 字段漏出</td></tr>
<tr><td><a href="#nspk">nspk</a></td><td>角色、三条消息和检查位置被识别，但加密与接收值绑定明显不足。</td><td>非对称密文的层次和密钥丢失；比较操作没有分开新收到的值和本地值</td></tr>
<tr><td><a href="#nssk">nssk</a></td><td>五步流程和长期密钥持有者较稳定，但票据、对称加密及服务器生钥未忠实表达。</td><td>服务器生成的 Kab 只剩未绑定 derived 声明；嵌套票据与 Nb-1 未得到关系表达</td></tr>
<tr><td><a href="#denning_sacco">denning_sacco</a></td><td>长期信任关系抓到了，但部分候选更换了密码原语，属于必须修订的问题。</td><td>对称加密被换成 MAC；时间戳类型被改写</td></tr>
<tr><td><a href="#yahalom">yahalom</a></td><td>主体与长期密钥关系较好，但有密码替换、字段串用和检查绑定错误。</td><td>B→S 的载荷与后续票据串用；用 MAC 替代对称加密</td></tr>
<tr><td><a href="#otway_rees">otway_rees</a></td><td>识别出真实原文矛盾值得肯定；密码语义仍未落地。</td><td>三次都发现消息 3 收件人矛盾；展平的字段没有保留密文分组</td></tr>
<tr><td><a href="#kao_chow">kao_chow</a></td><td>四步方向和长期持钥关系正确，但双凭据和两次 nonce 验证缺失。</td><td>相同内容、不同密钥的双凭据没有保留；A 的两项 Na 核对未完整提取</td></tr>
<tr><td><a href="#sigfox">sigfox</a></td><td>签名及单向通知被识别，能发现两种载荷表述，但签名覆盖对象仍不对。</td><td>签名没有稳定绑定到密文；正确识别 pkA 与 A 的载荷矛盾</td></tr>
<tr><td><a href="#lake">lake</a></td><td>三条主干消息较好，但 XOR、数据库更新和成功/失败分支表达不足。</td><td>XOR 哈希公式输入全部留空；确实存在成功/失败更新矛盾</td></tr>
<tr><td><a href="#naxos">naxos</a></td><td>识别到长期/临时密钥和双向发送，但 DH 指数与会话密钥表示严重不完整。</td><td>g 的幂被省略；第三次改为把表达式塞进 ID 字段</td></tr>
<tr><td><a href="#woo_lam">woo_lam</a></td><td>五步交互和单向认证意图被识别，但加密和认证强度选择不可靠。</td><td>认证目标强度在相同输入下改变；嵌套加密被展平</td></tr>
<tr><td><a href="#stubblebine">stubblebine</a></td><td>连复用认证的七条消息也抓到了，但票据归属、时间与重用状态缺失。</td><td>把转发者 A 写成 Kbs 票据的生成者；复用流程有消息、没有期限与票据状态</td></tr>
<tr><td><a href="#splice_as">splice_as</a></td><td>认证场景识别出来了，但服务器回包的加密被改成签名，id+1 检查也丢失。</td><td>PKc 加密被当作服务器签名；id+1 检查被改成同引用比较</td></tr>
<tr><td><a href="#x509_1">x509_1</a></td><td>签名与证书信任被识别，但签名覆盖的密文位置错误，多项检查没有保留。</td><td>签名覆盖明文而非加密后的 encData；证书有效期与 current 检查未完成</td></tr>
<tr><td><a href="#ssh">ssh</a></td><td>DH+签名及交换哈希的字段顺序较好，密钥派生与签名/哈希命名有错误。</td><td>哈希输入和输出重用同一标识；六个方向/用途标签派生都缺失；保留了不验证主机密钥的原文分支</td></tr>
<tr><td><a href="#kemtls">kemtls</a></td><td>三阶段握手轮廓与 Finished MAC 被识别，但 KEM、派生链和认证语义未忠实保留。</td><td>KEM 被强行放入 DH 关系；显式认证被降成存在轨迹；HKDF 与阶段密钥只剩未定义引用</td></tr>
<tr><td><a href="#edhoc">edhoc</a></td><td>三条消息与部分 DH/哈希名被识别，但方法分支和 AEAD/KDF 大量缺失；输入本身也声明不完整。</td><td>源输入本身说明不足；四种方法被压成双签名路线；TH 哈希输入输出使用同一引用</td></tr>
</table>
<h2 id="example">example</h2><p>角色与两步交互清楚，但密文与哈希没有稳定保留下来，暂不能确认。</p>
<p><span>对应原文</span> · <span>原文与三次候选的紧凑对照</span></p>
<table><tr><th>六类</th><th>判断</th><th>意见</th></tr>
<tr><td>参与者</td><td>基本提取</td><td>三次均识别客户端 C 和服务器 S。</td></tr>
<tr><td>密码操作</td><td>需修订</td><td>三次都未声明非对称加密关系；r1/r2 没有哈希关系，r3 有 HashOfK 但绑定标识仍为空。</td></tr>
<tr><td>初始知识与信任</td><td>部分提取</td><td>知道 k 由 C 新生成，但将对称密钥类型留空或写成 nonce；公钥获得方式确实需要补充，不能因此省略加密操作。</td></tr>
<tr><td>交互过程</td><td>字段含义需修订</td><td>C→S、S→C 的方向正确。C→S 三次 fields 都是 k；S→C 分别为空、k、HashOfK，不能视为等价的原协议。</td></tr>
<tr><td>状态与威胁</td><td>有过度澄清</td><td>客户端是否核对回包，原文确实未明说，留待确认合理；为哈希输出取名字属于表示细节，无需让用户重新设计协议。</td></tr>
<tr><td>功能与安全目标</td><td>形式目标待确认</td><td>原文描述密钥传送与回执，没有明确形式安全目标，不能仅因 security_intents 为空判错。</td></tr>
</table>
<h3>发送密文被写成发送 k</h3><p>三次发送字段均为 [k]，且没有 encryptions 声明；原文明确要求加密。操作列表中的 encrypt_registered/null 不能补足这个绑定。</p>
<blockquote>原文：encrypts it with the public key pkS of a server S</blockquote>
<p>对应输出：<code>semantic_plan.messages[0].fields; encryptions</code>；重复 [1, 2, 3]</p>
<h3>回执内容三次不一致</h3><p>r1 的回包字段为空，r2 回包为 k，r3 才写 HashOfK。应区分识别“有回包”和忠实表达“回包是 h(k)”。</p>
<blockquote>原文：The server confirms the key's receipt by sending the hash of the key back to the client.</blockquote>
<p>对应输出：<code>semantic_plan.messages[1].fields; hash_bindings</code>；重复 [1, 2, 3]</p>
<details><summary>example-r01-S · strict_json</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 1100,
  "json_error": null,
  "trailing_text": ""
}</pre></details>
<details><summary>example-r02-S · strict_json</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 1173,
  "json_error": null,
  "trailing_text": ""
}</pre></details>
<details><summary>example-r03-S · strict_json</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 1171,
  "json_error": null,
  "trailing_text": ""
}</pre></details>
<h2 id="toy">toy</h2><p>顺序、ACK 和 DONE 的骨架较好，KDF 及状态语义未完整落地。</p>
<p><span>对应原文</span> · <span>原文与三次候选的紧凑对照</span></p>
<table><tr><th>六类</th><th>判断</th><th>意见</th></tr>
<tr><td>参与者</td><td>基本提取</td><td>Alex、Blake 在三次中均正确。</td></tr>
<tr><td>密码操作</td><td>不完整且受契约限制</td><td>能在问题中准确复述 SK=kdf(ANonce,BNonce)，但没有可用的 KDF 关系；不能擅自把 KDF 换成普通哈希。</td></tr>
<tr><td>初始知识与信任</td><td>部分提取</td><td>两个 nonce 的创建者正确；r1 将 SK 声明为 derived，r2/r3 不声明 SK。原文已经说明两边计算同一表达式，不必再问是否要保留这个等式。</td></tr>
<tr><td>交互过程</td><td>主干较好</td><td>三条消息方向正确；r1/r3 保留 ACK 数据标识，r2 的 ACK fields 为空。</td></tr>
<tr><td>状态与威胁</td><td>选择不稳定</td><td>r1/r2 把 DONE 设为 persistent，r3 设为 linear，原文没有决定这个实现选择。KDF 安装也没有形成完整依赖。</td></tr>
<tr><td>功能与安全目标</td><td>偏保守</td><td>原文有“communicate ... secretly”的意图，三次都没形成安全意图候选；正式属性的范围仍应另行确认。</td></tr>
</table>
<h3>KDF 等式没有结构化表达</h3><p>模型能复述已知公式，却将 derive_session_key 的 ref 留空或指向没有推导关系的 SK。主要是表达能力与提取落地问题。</p>
<blockquote>原文：SK = kdf(ANonce, BNonce)</blockquote>
<p>对应输出：<code>semantic_plan.shared_keys; atomic_groups[*].operations</code>；重复 [1, 2, 3]</p>
<h3>DONE 生命周期在重复之间漂移</h3><p>相同原文得到 persistent/persistent/linear；应保留待确认，不把任一种标为原文已经规定。</p>
<blockquote>原文：switches to a 'DONE' state</blockquote>
<p>对应输出：<code>semantic_plan.states[*].lifecycle</code>；重复 [1, 2, 3]</p>
<h3>ACK 字段漏出</h3><p>第二次提取保留了 ACK 消息，却把字段列为空；另外两次有 ACK/AckString。</p>
<blockquote>原文：Alex sends a message with the string "ACK" to Blake</blockquote>
<p>对应输出：<code>semantic_plan.messages[2].fields</code>；重复 [2]</p>
<details><summary>toy-r01-S · complete_prefix_only_not_valid_response</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 1984,
  "json_error": "Extra data: line 1 column 7033 (char 7032)",
  "trailing_text": ",\"assumption_quotes\":{\"threat_assumptions\":[],\"modeling_abstractions\":[]}}"
}</pre></details>
<details><summary>toy-r02-S · strict_json</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 2451,
  "json_error": null,
  "trailing_text": ""
}</pre></details>
<details><summary>toy-r03-S · complete_prefix_only_not_valid_response</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 2230,
  "json_error": "Extra data: line 1 column 8214 (char 8213)",
  "trailing_text": ",\"assumption_quotes\":{\"threat_assumptions\":[],\"modeling_abstractions\":[]}}"
}</pre></details>
<h2 id="nspk">nspk</h2><p>角色、三条消息和检查位置被识别，但加密与接收值绑定明显不足。</p>
<p><span>对应原文</span> · <span>原文与三次候选的紧凑对照</span></p>
<table><tr><th>六类</th><th>判断</th><th>意见</th></tr>
<tr><td>参与者</td><td>基本提取</td><td>三次都识别 A/B，没有把任意代理 C 误当作额外执行角色。</td></tr>
<tr><td>密码操作</td><td>关键缺失</td><td>三次都没有 encryptions 关系；字段只剩 A、Na、Nb，未保留三次非对称密文。</td></tr>
<tr><td>初始知识与信任</td><td>部分提取</td><td>Na/Nb 的创建者正确；原文明说公开密钥的初始知识与 Bob 私钥排他持有，不能统统归为源文未知。</td></tr>
<tr><td>交互过程</td><td>主干正确、检查未绑定</td><td>三条消息方向正确，Alice/Bob 的检查被提到。r1/r3 写成 Na 对 Na、Nb 对 Nb，r2 右操作数为空，接收实例没有清楚命名。</td></tr>
<tr><td>状态与威胁</td><td>待补状态与接收别名</td><td>应保存各方先前 nonce 与解密后收到的 nonce，并使检查关联同一接收实例；这不是新增安全目标。</td></tr>
<tr><td>功能与安全目标</td><td>不强加形式属性</td><td>原文没有明确要求 injective agreement 等属性，允许正式目标待确认；但必须保留原有检查行为。</td></tr>
</table>
<h3>非对称密文的层次和密钥丢失</h3><p>三次只列明文部件而没有密文关系；不能因此认定生成模型等价于原协议。</p>
<blockquote>原文：A --&gt; B: {A,Na}pub(B)</blockquote>
<p>对应输出：<code>semantic_plan.messages; encryptions</code>；重复 [1, 2, 3]</p>
<h3>比较操作没有分开新收到的值和本地值</h3><p>r1/r3 的两个操作数使用同一引用，r2 右侧为空。这是需求表示的绑定问题，尚不是一个已经执行并证实的漏洞。</p>
<blockquote>原文：checks that the nonce NA corresponds to the nonce previously generated and sent to Bob.</blockquote>
<p>对应输出：<code>semantic_plan.behavior_constraints[kind=compare]</code>；重复 [1, 2, 3]</p>
<details><summary>nspk-r01-S · complete_prefix_only_not_valid_response</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 2757,
  "json_error": "Extra data: line 1 column 10707 (char 10706)",
  "trailing_text": ",\"issues\":[],\"assumption_quotes\":{\"threat_assumptions\":[],\"modeling_abstractions\":[]}}"
}</pre></details>
<details><summary>nspk-r02-S · complete_prefix_only_not_valid_response</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 1734,
  "json_error": "Extra data: line 1 column 6551 (char 6550)",
  "trailing_text": ",\"issues\":[],\"assumption_quotes\":{\"threat_assumptions\":[],\"modeling_abstractions\":[]}}"
}</pre></details>
<details><summary>nspk-r03-S · strict_json</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 1844,
  "json_error": null,
  "trailing_text": ""
}</pre></details>
<h2 id="nssk">nssk</h2><p>五步流程和长期密钥持有者较稳定，但票据、对称加密及服务器生钥未忠实表达。</p>
<p><span>对应原文</span> · <span>原文与三次候选的紧凑对照</span></p>
<table><tr><th>六类</th><th>判断</th><th>意见</th></tr>
<tr><td>参与者</td><td>基本提取</td><td>A/B/S 三方均正确。</td></tr>
<tr><td>密码操作</td><td>关键不完整</td><td>Kab_A_Kbs、Nb_Kab 等名字保留了线索，但没有加密关系，也没有 Nb-1 的运算关系。</td></tr>
<tr><td>初始知识与信任</td><td>长期关系较好</td><td>Kas 的 A/S、Kbs 的 B/S 持有者均正确；Kab 却只被标为 derived 且 derivation_ref 为空，未保留 S 的生成动作。</td></tr>
<tr><td>交互过程</td><td>主干正确</td><td>五条消息方向与顺序正确；第二条消息的外层 Kas 加密、内层 Kbs 票据只有名称或明文字段。</td></tr>
<tr><td>状态与威胁</td><td>未形成执行约束</td><td>atomic_groups 与检查约束三次都为空；nonce 新鲜性解释与活性回应没有落实为完整的接收/检查/运算。</td></tr>
<tr><td>功能与安全目标</td><td>需确认形式化范围</td><td>可记录认证、持钥与活性意图，但不能自行确定强认证属性；空正式目标不是唯一问题。</td></tr>
</table>
<h3>服务器生成的 Kab 只剩未绑定 derived 声明</h3><p>三次都没有明确的服务器生钥动作，Kab 的 derivation_ref 也为空；“新生成”和“由既有值派生”不能混用。</p>
<blockquote>原文：The server generates Kab</blockquote>
<p>对应输出：<code>semantic_plan.shared_keys[key_id=Kab]; atomic_groups</code>；重复 [1, 2, 3]</p>
<h3>嵌套票据与 Nb-1 未得到关系表达</h3><p>保留了五步轮廓，但没有对称加密/Kab 绑定或 Nb-1 的定义；未声明的字符串名称不能替代这些含义。</p>
<blockquote>原文：A --&gt; B: {Nb-1}Kab</blockquote>
<p>对应输出：<code>semantic_plan.messages; encryptions; atomic_groups</code>；重复 [1, 2, 3]</p>
<details><summary>nssk-r01-S · strict_json</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 1886,
  "json_error": null,
  "trailing_text": ""
}</pre></details>
<details><summary>nssk-r02-S · strict_json</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 2255,
  "json_error": null,
  "trailing_text": ""
}</pre></details>
<details><summary>nssk-r03-S · strict_json</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 1833,
  "json_error": null,
  "trailing_text": ""
}</pre></details>
<h2 id="denning_sacco">denning_sacco</h2><p>长期信任关系抓到了，但部分候选更换了密码原语，属于必须修订的问题。</p>
<p><span>对应原文</span> · <span>原文与三次候选的紧凑对照</span></p>
<table><tr><th>六类</th><th>判断</th><th>意见</th></tr>
<tr><td>参与者</td><td>基本提取</td><td>三次均正确列出 A/B/S。</td></tr>
<tr><td>密码操作</td><td>有原语替换</td><td>r1/r3 用 MAC 声明表示原文的对称加密；r3 还实际选择 compute_mac。r2 则直接展平加密票据。</td></tr>
<tr><td>初始知识与信任</td><td>部分提取</td><td>Ksa/Ksb 的双方持有者正确；Kab 的 S 生成与后续分发未一致建模。</td></tr>
<tr><td>交互过程</td><td>方向正确、票据不忠实</td><td>三条消息方向正确；r2 把嵌套票据展成重复 Kab/A/T 数据，r1/r3 的 Ticket 是元组而非绑定 Ksb 的密文。</td></tr>
<tr><td>状态与威胁</td><td>时间语义漂移</td><td>r1/r2 的 T 是 source=received 且 source_role=null；r3 改为 fresh nonce。原文明说 timestamp，用来判断有效性，不能无说明改成新鲜随机数。</td></tr>
<tr><td>功能与安全目标</td><td>保留不确定性合理</td><td>原文主要给出分发用途，精确安全属性可待确认；不能据此把密码操作改成 MAC。</td></tr>
</table>
<h3>对称加密被换成 MAC</h3><p>r1/r3 的相关认证声明是 mac；r3 的 TicketMac 被 compute_mac/verify_mac 使用。这不是原文要求的对称密文。</p>
<blockquote>原文：encrypted with the (symmetric) key shared between A and S.</blockquote>
<p>对应输出：<code>semantic_plan.authentications[*].kind; atomic_groups</code>；重复 [1, 3]</p>
<h3>时间戳类型被改写</h3><p>三次对 T 的来源和类型不一致，尤其 r3 把它当 fresh nonce；应把时间含义和支持边界显式保留。</p>
<blockquote>原文：This message also contains a timestamp T,</blockquote>
<p>对应输出：<code>semantic_plan.base_values[value_id=T]</code>；重复 [1, 2, 3]</p>
<details><summary>denning_sacco-r01-S · strict_json</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 2135,
  "json_error": null,
  "trailing_text": ""
}</pre></details>
<details><summary>denning_sacco-r02-S · strict_json</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 1725,
  "json_error": null,
  "trailing_text": ""
}</pre></details>
<details><summary>denning_sacco-r03-S · strict_json</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 1761,
  "json_error": null,
  "trailing_text": ""
}</pre></details>
<h2 id="yahalom">yahalom</h2><p>主体与长期密钥关系较好，但有密码替换、字段串用和检查绑定错误。</p>
<p><span>对应原文</span> · <span>原文与三次候选的紧凑对照</span></p>
<table><tr><th>六类</th><th>判断</th><th>意见</th></tr>
<tr><td>参与者</td><td>基本提取</td><td>A/B/S 均正确。</td></tr>
<tr><td>密码操作</td><td>需重大修订</td><td>r2/r3 用 MAC 替代对称加密；r1 虽未替换原语，但密文没有关系声明。</td></tr>
<tr><td>初始知识与信任</td><td>部分提取</td><td>Kas/Kbs 的持有者正确；Kab 的服务器生成只在部分操作中出现，并被错误挤进 session_id/derived 表示。</td></tr>
<tr><td>交互过程</td><td>字段内容错误</td><td>三次四条消息方向一致，但 B→S 应携带 {A,Na,Nb}Kbs；r1/r2 用后续票据的 A/Kab 载荷名替代。</td></tr>
<tr><td>状态与威胁</td><td>检查绑定需修订</td><td>已识别 A 检查 Na、B 检查 Nb；r1 的右值为空，r2/r3 同引用比较，接收实例不明确。</td></tr>
<tr><td>功能与安全目标</td><td>意图提取不稳定</td><td>原文明确有认证与安全共享密钥意图；r2 有未完成的保密候选，其他两次正式目标为空。</td></tr>
</table>
<h3>B→S 的载荷与后续票据串用</h3><p>r1 的 KbsEncryptedPayload 与 r2 的 KbsPayload 都是 [A,Kab]，被用于 B→S；它们本应是之后的服务器票据内容。</p>
<blockquote>原文：B --&gt; S: B, {A, Na, Nb}Kbs</blockquote>
<p>对应输出：<code>semantic_plan.messages[1]; transcripts</code>；重复 [1, 2]</p>
<h3>用 MAC 替代对称加密</h3><p>r2/r3 引入 compute_mac/verify_mac。原文的加密、保密性与票据转发关系没有被等价保留。</p>
<blockquote>原文：Bob sends a message to the Server encrypted with Kbs</blockquote>
<p>对应输出：<code>semantic_plan.authentications; atomic_groups</code>；重复 [2, 3]</p>
<details><summary>yahalom-r01-S · strict_json</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 2163,
  "json_error": null,
  "trailing_text": ""
}</pre></details>
<details><summary>yahalom-r02-S · complete_prefix_only_not_valid_response</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 3063,
  "json_error": "Extra data: line 1 column 10787 (char 10786)",
  "trailing_text": ",\"issues\":[],\"assumption_quotes\":{\"threat_assumptions\":[],\"modeling_abstractions\":[]}}"
}</pre></details>
<details><summary>yahalom-r03-S · complete_prefix_only_not_valid_response</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 3058,
  "json_error": "Extra data: line 1 column 11251 (char 11250)",
  "trailing_text": ",\"assumption_quotes\":{\"threat_assumptions\":[],\"modeling_abstractions\":[]}}"
}</pre></details>
<h2 id="otway_rees">otway_rees</h2><p>识别出真实原文矛盾值得肯定；密码语义仍未落地。</p>
<p><span>对应原文</span> · <span>原文与三次候选的紧凑对照</span></p>
<table><tr><th>六类</th><th>判断</th><th>意见</th></tr>
<tr><td>参与者</td><td>基本提取</td><td>A/B/S 与长期持钥双方均正确。</td></tr>
<tr><td>密码操作</td><td>不完整且有能力边界</td><td>没有对称加密关系，消息被展平；问题中能指出当前 encryptions 是非对称专用，这一能力判断基本准确。</td></tr>
<tr><td>初始知识与信任</td><td>主体关系较好</td><td>Kas/Kbs 持有者正确；I 的初始化及 kab 如何表示仍未完成。原文已说服务器生成 kab。</td></tr>
<tr><td>交互过程</td><td>正确发现源文冲突</td><td>三次都选择了表中 S→A，同时明确询问正文 S→B 的冲突；不能把这个源文问题简单归罪于模型。</td></tr>
<tr><td>状态与威胁</td><td>部分缺失</td><td>没有执行分组；nonce 核对是否原文要求需要审阅，不能补出常识中的检查。</td></tr>
<tr><td>功能与安全目标</td><td>形式目标待确认</td><td>分发会话密钥用于加密通信的用途已知，但具体正式属性可以另行确认。</td></tr>
</table>
<h3>三次都发现消息 3 收件人矛盾</h3><p>输入的消息表写 S→A，而正文写发送给 B。模型三次都指出这一点，是有效的澄清，而不是纯粹提取失败。</p>
<blockquote>原文：3. S --&gt; A: I, {Na, kab}Kas, {Nb, kab}Kbs</blockquote>
<p>对应输出：<code>proposal.issues; semantic_plan.messages[2].receiver</code>；重复 [1, 2, 3]</p>
<h3>展平的字段没有保留密文分组</h3><p>三次仍缺少绑定 Kas/Kbs 的密文表示。应标为当前表达范围不足，不能建议用户把对称加密改为 MAC。</p>
<blockquote>原文：The message in the form {m}K symbolizes that message m has been encrypted</blockquote>
<p>对应输出：<code>semantic_plan.messages; encryptions</code>；重复 [1, 2, 3]</p>
<details><summary>otway_rees-r01-S · strict_json</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 1443,
  "json_error": null,
  "trailing_text": ""
}</pre></details>
<details><summary>otway_rees-r02-S · strict_json</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 1527,
  "json_error": null,
  "trailing_text": ""
}</pre></details>
<details><summary>otway_rees-r03-S · strict_json</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 1787,
  "json_error": null,
  "trailing_text": ""
}</pre></details>
<h2 id="kao_chow">kao_chow</h2><p>四步方向和长期持钥关系正确，但双凭据和两次 nonce 验证缺失。</p>
<p><span>对应原文</span> · <span>原文与三次候选的紧凑对照</span></p>
<table><tr><th>六类</th><th>判断</th><th>意见</th></tr>
<tr><td>参与者</td><td>基本提取</td><td>A/B/S 均正确。</td></tr>
<tr><td>密码操作</td><td>关键缺失</td><td>没有表示 S→B 的两个同内容、不同密钥的加密凭据；r3 只用 CredentialA/CredentialB 名字替代声明。</td></tr>
<tr><td>初始知识与信任</td><td>长期关系较好</td><td>Kas/Kbs 的双方持有者正确；Kab 仍是无来源的 derived。</td></tr>
<tr><td>交互过程</td><td>方向较好、字段不完整</td><td>四条消息方向正确，r1/r2 把两张凭据压成一组明文字段；r3 保留名称但没有定义。</td></tr>
<tr><td>状态与威胁</td><td>检查遗漏</td><td>原文 A 需要检查凭据内 Na 与另一个解密结果；r1 只有一个不完整 compare，r2/r3 没有 compare。</td></tr>
<tr><td>功能与安全目标</td><td>明确意图遗漏</td><td>原文明说相互认证。r1 尝试保留候选但不完整，r2/r3 安全意图为空。</td></tr>
</table>
<h3>相同内容、不同密钥的双凭据没有保留</h3><p>三次均未声明两张不同加密凭据。把内容列一次，或只给两个字符串名，都不足以表达原文。</p>
<blockquote>原文：Both credentials have exactly the same contents,</blockquote>
<p>对应输出：<code>semantic_plan.messages[1]; transcripts; encryptions</code>；重复 [1, 2, 3]</p>
<h3>A 的两项 Na 核对未完整提取</h3><p>第一轮只有一个缺右值的比较；后两轮没有检查关系。即使精确认证目标未确定，也应保留原文规定的检查。</p>
<blockquote>原文：comparing the result with Na.</blockquote>
<p>对应输出：<code>semantic_plan.behavior_constraints; atomic_groups</code>；重复 [1, 2, 3]</p>
<details><summary>kao_chow-r01-S · complete_prefix_only_not_valid_response</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 3278,
  "json_error": "Extra data: line 1 column 12116 (char 12115)",
  "trailing_text": ",\"assumption_quotes\":{\"threat_assumptions\":[],\"modeling_abstractions\":[]}}"
}</pre></details>
<details><summary>kao_chow-r02-S · strict_json</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 1860,
  "json_error": null,
  "trailing_text": ""
}</pre></details>
<details><summary>kao_chow-r03-S · strict_json</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 1890,
  "json_error": null,
  "trailing_text": ""
}</pre></details>
<h2 id="sigfox">sigfox</h2><p>签名及单向通知被识别，能发现两种载荷表述，但签名覆盖对象仍不对。</p>
<p><span>对应原文</span> · <span>原文与三次候选的紧凑对照</span></p>
<table><tr><th>六类</th><th>判断</th><th>意见</th></tr>
<tr><td>参与者</td><td>基本提取</td><td>A/B 正确。</td></tr>
<tr><td>密码操作</td><td>覆盖对象需修订</td><td>原文签的是加密后的 mess。r1 把 mess 直接定义为 [pkA,na] 明文元组再签；r2/r3 的 mess 未声明加密来源。</td></tr>
<tr><td>初始知识与信任</td><td>部分提取</td><td>知道双方公钥/私钥，但 r1 把 pkA/pkB 类型写成 agent，r2/r3 留空；“public keys can be known”不等于证书或注册策略已确定。</td></tr>
<tr><td>交互过程</td><td>主干正确</td><td>A→B 的 [mess,sig] 以及先验签后解密的步骤被保留。</td></tr>
<tr><td>状态与威胁</td><td>有有效澄清</td><td>r1/r2 明确指出 pkA 与身份 A 两种载荷写法矛盾；r3 没有同样完整地指出。</td></tr>
<tr><td>功能与安全目标</td><td>不强加属性</td><td>原文没有明确正式安全目标，不应因为目标为空就认定错误。</td></tr>
</table>
<h3>签名没有稳定绑定到密文</h3><p>r1 的 mess 是明文元组，r2/r3 的 mess 没有加密关系来源；都不足以保证签名覆盖的是原文的非对称密文。</p>
<blockquote>原文：Then A signs the message using its own private key ltkA.</blockquote>
<p>对应输出：<code>semantic_plan.transcripts; authentications[0].message_ref; encryptions</code>；重复 [1, 2, 3]</p>
<h3>正确识别 pkA 与 A 的载荷矛盾</h3><p>原文后段又写 aenc(&lt;A,na&gt;,pkB)。r1/r2 指出这一点，应保留为真实的源文待决项。</p>
<blockquote>原文：aenc(&lt;pkA, na&gt;, pkB)</blockquote>
<p>对应输出：<code>proposal.issues</code>；重复 [1, 2]</p>
<details><summary>sigfox-r01-S · complete_prefix_only_not_valid_response</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 1786,
  "json_error": "Extra data: line 1 column 6789 (char 6788)",
  "trailing_text": ",\"assumption_quotes\":{\"threat_assumptions\":[],\"modeling_abstractions\":[]}}"
}</pre></details>
<details><summary>sigfox-r02-S · complete_prefix_only_not_valid_response</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 1669,
  "json_error": "Extra data: line 1 column 6400 (char 6399)",
  "trailing_text": ",\"assumption_quotes\":{\"threat_assumptions\":[],\"modeling_abstractions\":[]}}"
}</pre></details>
<details><summary>sigfox-r03-S · complete_prefix_only_not_valid_response</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 1711,
  "json_error": "Extra data: line 1 column 6688 (char 6687)",
  "trailing_text": ",\"issues\":[],\"assumption_quotes\":{\"threat_assumptions\":[],\"modeling_abstractions\":[]}}"
}</pre></details>
<h2 id="lake">lake</h2><p>三条主干消息较好，但 XOR、数据库更新和成功/失败分支表达不足。</p>
<p><span>对应原文</span> · <span>原文与三次候选的紧凑对照</span></p>
<table><tr><th>六类</th><th>判断</th><th>意见</th></tr>
<tr><td>参与者</td><td>主角色正确、边界待确认</td><td>Reader/Tag 正确；正文还有 B 后端，候选未单列，需要确认 B 是否与 Reader 合并，不能默认部署关系。</td></tr>
<tr><td>密码操作</td><td>关键公式未绑定</td><td>两个哈希值 r2、r3 的 input_ref 在三次中都为空，XOR 和 k 没有组成输入；无法表示 h(r1⊕k⊕s)、h(r2⊕k⊕s)。</td></tr>
<tr><td>初始知识与信任</td><td>共享状态不完整</td><td>只有 r2 声明共享 k；数据库 K/Klast/D 和 TagKey 只部分保留，访问及初始策略未审定。</td></tr>
<tr><td>交互过程</td><td>主干较好</td><td>Reader→Tag、Tag→Reader、Reader→Tag 三条消息和字段大致正确，未覆盖到后端的通信。</td></tr>
<tr><td>状态与威胁</td><td>源文冲突与能力边界</td><td>图中 != 与正文成功才更新矛盾。r3 明确比较二者；r1/r2 主要采用图中的失败更新。双代际查找与更新没有可执行表达。</td></tr>
<tr><td>功能与安全目标</td><td>需保留抽象意图</td><td>标题与正文有相互认证意图，但没有完成正式目标；不能用任意 MAC 替代 XOR+hash。</td></tr>
</table>
<h3>XOR 哈希公式输入全部留空</h3><p>三次 hash_bindings 的 input_ref 都为空，即使问题文字准确复述了公式，也不等于已有结构化公式。</p>
<blockquote>原文：h(r1⊕k⊕s)</blockquote>
<p>对应输出：<code>semantic_plan.hash_bindings[*].input_ref</code>；重复 [1, 2, 3]</p>
<h3>确实存在成功/失败更新矛盾</h3><p>图中是不等时更新，正文写等式正确才更新。r3 明确指出冲突，不能未经审阅选择一个方向；K/Klast 分支也未完整表示。</p>
<blockquote>原文：r3' != r3</blockquote>
<p>对应输出：<code>proposal.issues; semantic_plan.states; atomic_groups</code>；重复 [1, 2, 3]</p>
<details><summary>lake-r01-S · strict_json</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 2174,
  "json_error": null,
  "trailing_text": ""
}</pre></details>
<details><summary>lake-r02-S · complete_prefix_only_not_valid_response</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 2082,
  "json_error": "Extra data: line 1 column 7266 (char 7265)",
  "trailing_text": ",\"assumption_quotes\":{\"threat_assumptions\":[],\"modeling_abstractions\":[]}}"
}</pre></details>
<details><summary>lake-r03-S · complete_prefix_only_not_valid_response</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 3519,
  "json_error": "Extra data: line 1 column 12069 (char 12068)",
  "trailing_text": ",\"assumption_quotes\":{\"threat_assumptions\":[],\"modeling_abstractions\":[]}}"
}</pre></details>
<h2 id="naxos">naxos</h2><p>识别到长期/临时密钥和双向发送，但 DH 指数与会话密钥表示严重不完整。</p>
<p><span>对应原文</span> · <span>原文与三次候选的紧凑对照</span></p>
<table><tr><th>六类</th><th>判断</th><th>意见</th></tr>
<tr><td>参与者</td><td>基本提取</td><td>I/R 与 Initiator/Responder 是一致的角色别名，三次主角色正确。</td></tr>
<tr><td>密码操作</td><td>关键语义丢失</td><td>r1/r2 发送的是 h1 的结果，丢了外层 g 的幂；r3 用原始表达式字符串保留表面形式，但不符合 ID 契约。</td></tr>
<tr><td>初始知识与信任</td><td>部分提取</td><td>临时 nonce 的创建者与 lkI/lkR 的初始所有者正确；公钥对应关系没有结构化声明。</td></tr>
<tr><td>交互过程</td><td>方向正确、载荷错误</td><td>两次发送方向正确；没有形成符合原文的 DH 公共份额。</td></tr>
<tr><td>状态与威胁</td><td>未表达的能力范围</td><td>dh_exchanges 为空；标准 DH 配置不一定能表达 h1(esk,lk) 指数，不能用简化 DH 冒充。</td></tr>
<tr><td>功能与安全目标</td><td>保留源文不完整性</td><td>原文没有完整列出 kI/kR 的计算公式，要求补充合理；已命名 kI 为目标但未声明其推导仍不可执行。</td></tr>
</table>
<h3>g 的幂被省略</h3><p>r1/r2 发送 h1_eskI_lkI/h1_eskR_lkR，而非 DH 公共份额；这不是纯命名差异。</p>
<blockquote>原文：and sends 'g'^h1(eskI ,lkI) to the responder.</blockquote>
<p>对应输出：<code>semantic_plan.messages[*].fields</code>；重复 [1, 2]</p>
<h3>第三次改为把表达式塞进 ID 字段</h3><p>r3 使用 g^h1(eskI,lkI) 字符串作为 fields 引用，虽然比省略幂更接近原文，但违反 ID 引用契约，仍无对应定义。</p>
<blockquote>原文：'g'^h1(eskI ,lkI)</blockquote>
<p>对应输出：<code>semantic_plan.messages[*].fields</code>；重复 [3]</p>
<details><summary>naxos-r01-S · complete_prefix_only_not_valid_response</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 1646,
  "json_error": "Extra data: line 1 column 6056 (char 6055)",
  "trailing_text": ",\"assumption_quotes\":{\"threat_assumptions\":[],\"modeling_abstractions\":[]}}"
}</pre></details>
<details><summary>naxos-r02-S · strict_json</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 2113,
  "json_error": null,
  "trailing_text": ""
}</pre></details>
<details><summary>naxos-r03-S · strict_json</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 1946,
  "json_error": null,
  "trailing_text": ""
}</pre></details>
<h2 id="woo_lam">woo_lam</h2><p>五步交互和单向认证意图被识别，但加密和认证强度选择不可靠。</p>
<p><span>对应原文</span> · <span>原文与三次候选的紧凑对照</span></p>
<table><tr><th>六类</th><th>判断</th><th>意见</th></tr>
<tr><td>参与者</td><td>基本提取</td><td>A/B/S 正确。</td></tr>
<tr><td>密码操作</td><td>关键缺失</td><td>三次没有对称密文关系，嵌套 {A,{Nb}Kas}Kbs 被写成 [A,Nb]。</td></tr>
<tr><td>初始知识与信任</td><td>长期关系较好</td><td>Kas 的 A/S 和 Kbs 的 B/S 持有者正确；Nb 由 B 新生成也正确。</td></tr>
<tr><td>交互过程</td><td>主干正确、检查未完成</td><td>五条消息方向正确；r1 把比较写成 Nb 对 Nb，r2/r3 右操作数为空。</td></tr>
<tr><td>状态与威胁</td><td>缺少对应实例</td><td>应保留 B 发出的 nonce 和经 S 回包解密的 nonce 的不同引用及接受条件。</td></tr>
<tr><td>功能与安全目标</td><td>强度选择漂移</td><td>r1 是 noninjective_agreement，r2/r3 是 injective_agreement。原文说单向认证，不能自动决定注入性。</td></tr>
</table>
<h3>认证目标强度在相同输入下改变</h3><p>同一段自然语言产生非注入/注入两种目标；这是需要审定的形式化选择，不应当作原文明示事实。</p>
<blockquote>原文：The protocol goal is to authenticate A to B</blockquote>
<p>对应输出：<code>semantic_plan.security_intents[0].kind</code>；重复 [1, 2, 3]</p>
<h3>嵌套加密被展平</h3><p>三次都只留下 [A,Nb]，没有内层 Kas 与外层 Kbs 的结构和绑定。</p>
<blockquote>原文：B -&gt; S: {A,{Nb}Kas}Kbs</blockquote>
<p>对应输出：<code>semantic_plan.messages[3].fields; encryptions</code>；重复 [1, 2, 3]</p>
<details><summary>woo_lam-r01-S · strict_json</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 2991,
  "json_error": null,
  "trailing_text": ""
}</pre></details>
<details><summary>woo_lam-r02-S · complete_prefix_only_not_valid_response</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 2761,
  "json_error": "Extra data: line 1 column 9663 (char 9662)",
  "trailing_text": ",\"issues\":[],\"assumption_quotes\":{\"threat_assumptions\":[],\"modeling_abstractions\":[]}}"
}</pre></details>
<details><summary>woo_lam-r03-S · strict_json</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 1815,
  "json_error": null,
  "trailing_text": ""
}</pre></details>
<h2 id="stubblebine">stubblebine</h2><p>连复用认证的七条消息也抓到了，但票据归属、时间与重用状态缺失。</p>
<p><span>对应原文</span> · <span>原文与三次候选的紧凑对照</span></p>
<table><tr><th>六类</th><th>判断</th><th>意见</th></tr>
<tr><td>参与者</td><td>基本提取</td><td>A/B/S 均正确，能够区分初始运行与后续复用的主干方向。</td></tr>
<tr><td>密码操作</td><td>有原语替换</td><td>三次都用 MAC 关系替代对称加密；部分票据的 message_ref 还错配到了 Bob→S 的数据。</td></tr>
<tr><td>初始知识与信任</td><td>长期持有者正确、票据权能错误</td><td>Kas/Kbs 持有者正确，但 r1 声明 A 生成使用 Kbs 的 AliceToBobTicketMac，而 A 并不持有 Kbs，只应转发 S 的票据。</td></tr>
<tr><td>交互过程</td><td>主干较好</td><td>三次都有七条消息；密文与复用票据的内容和保护关系不可靠。</td></tr>
<tr><td>状态与威胁</td><td>关键状态缺失</td><td>三次 states 均为空；原文明说限时复用服务器票据且无需再访问服务器，时间窗口与票据缓存没有落地。</td></tr>
<tr><td>功能与安全目标</td><td>意图不完整</td><td>原文是身份认证协议，r1/r2 没有正式意图，r3 只有未完成候选。应保留一般认证意图，精确强度待确认。</td></tr>
</table>
<h3>把转发者 A 写成 Kbs 票据的生成者</h3><p>r1 的 AliceToBobTicketMac producer_role=A、shared_key_id=Kbs，而 Kbs 的 owners=[B,S]。原文中 A 转发服务器票据，并非用 Kbs 重新生成。</p>
<blockquote>原文：A -&gt; B: {A, Kab, Tb}Kbs, {Nb}Kab</blockquote>
<p>对应输出：<code>semantic_plan.authentications[authentication_id=AliceToBobTicketMac]</code>；重复 [1]</p>
<h3>复用流程有消息、没有期限与票据状态</h3><p>三次保留了复用的三条消息，但 states 均为空，时间窗口和历史票据的可重用来源未表达。</p>
<blockquote>原文：within some predetermined time limit without utilizing the trusted Server.</blockquote>
<p>对应输出：<code>semantic_plan.states; behavior_constraints</code>；重复 [1, 2, 3]</p>
<details><summary>stubblebine-r01-S · strict_json</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 3524,
  "json_error": null,
  "trailing_text": ""
}</pre></details>
<details><summary>stubblebine-r02-S · strict_json</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 4216,
  "json_error": null,
  "trailing_text": ""
}</pre></details>
<details><summary>stubblebine-r03-S · complete_prefix_only_not_valid_response</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 3670,
  "json_error": "Extra data: line 1 column 13068 (char 13067)",
  "trailing_text": ",\"assumption_quotes\":{\"threat_assumptions\":[],\"modeling_abstractions\":[]}}"
}</pre></details>
<h2 id="splice_as">splice_as</h2><p>认证场景识别出来了，但服务器回包的加密被改成签名，id+1 检查也丢失。</p>
<p><span>对应原文</span> · <span>原文与三次候选的紧凑对照</span></p>
<table><tr><th>六类</th><th>判断</th><th>意见</th></tr>
<tr><td>参与者</td><td>基本提取</td><td>C/S/AS 角色与四条主干消息方向正确。</td></tr>
<tr><td>密码操作</td><td>有错误原语</td><td>三次将 ServerResponse/Reply 声明为 signature；原文最终回包用 PKc 加密，不能当作 S 的签名。</td></tr>
<tr><td>初始知识与信任</td><td>部分提取</td><td>能识别向 AS 获取公钥，但条件式的 S→AS 查 PKc 分支没有完整建模，时间戳与 life 的来源策略被部分自行选择。</td></tr>
<tr><td>交互过程</td><td>关键检查错误</td><td>r1/r2 将 id+1 核对写成 id 对 id，r3 没有 compare；客户端姓名匹配也没有分开收到的名字与本地/外层名字。</td></tr>
<tr><td>状态与威胁</td><td>重放条件未完整表达</td><td>timestamp/life 被列为数据，但有效期和重放检测规则没有形成约束。</td></tr>
<tr><td>功能与安全目标</td><td>目标强度不稳定</td><td>r1/r2 直接选 injective_agreement，r3 则只选 exists_trace，后者不能替代身份认证要求。</td></tr>
</table>
<h3>PKc 加密被当作服务器签名</h3><p>三次均有服务器签名声明，没有相应 encryptions 关系。原文用客户端公钥进行加密，两种原语的保证不同。</p>
<blockquote>原文：S --&gt; C: S, C, {S, id+1}PKc</blockquote>
<p>对应输出：<code>semantic_plan.authentications[producer_role=S]</code>；重复 [1, 2, 3]</p>
<h3>id+1 检查被改成同引用比较</h3><p>r1/r2 的相关 compare 左右都是 id/Id，且未声明加一运算；r3 未声明该比较。</p>
<blockquote>原文：If the value is right (the value is surely id + 1),</blockquote>
<p>对应输出：<code>semantic_plan.behavior_constraints[kind=compare]</code>；重复 [1, 2, 3]</p>
<details><summary>splice_as-r01-S · strict_json</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 3668,
  "json_error": null,
  "trailing_text": ""
}</pre></details>
<details><summary>splice_as-r02-S · strict_json</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 3192,
  "json_error": null,
  "trailing_text": ""
}</pre></details>
<details><summary>splice_as-r03-S · strict_json</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 3351,
  "json_error": null,
  "trailing_text": ""
}</pre></details>
<h2 id="x509_1">x509_1</h2><p>签名与证书信任被识别，但签名覆盖的密文位置错误，多项检查没有保留。</p>
<p><span>对应原文</span> · <span>原文与三次候选的紧凑对照</span></p>
<table><tr><th>六类</th><th>判断</th><th>意见</th></tr>
<tr><td>参与者</td><td>基本提取</td><td>A/B 正确；没有把认证路径记号 B→A 误当作协议方向。</td></tr>
<tr><td>密码操作</td><td>签名绑定错误</td><td>三次 SignedPayload 都含明文 encData；原文应包含 Bp[encData]。单独在发送列表加一个密文名字不能恢复签名对密文的覆盖。</td></tr>
<tr><td>初始知识与信任</td><td>有正确提取</td><td>签名验证 trust_source=certificate 是有原文依据的；证书有效期和认证路径没有完整处理。</td></tr>
<tr><td>交互过程</td><td>部分提取</td><td>一条 A→B 消息正确，收件人检查被识别；时间戳 current 的定义、证书过期与可选防重放仍不完整。</td></tr>
<tr><td>状态与威胁</td><td>能力边界需说明</td><td>rA 非重复性、序号缓存和时间窗口不能直接用普通 fresh nonce 等价替代。</td></tr>
<tr><td>功能与安全目标</td><td>高层意图部分捕获</td><td>原文明确提到来源认证、完整性、不可否认；r2/r3 直接选注入一致性，不能自动等同这三种服务。</td></tr>
</table>
<h3>签名覆盖明文而非加密后的 encData</h3><p>三次最后一个组件均为 encData。原文要求在签名内容中包含 Bp[encData]，这一差别影响绑定。</p>
<blockquote>原文：A{tA, rA, B, sgnData, Bp[encData]}</blockquote>
<p>对应输出：<code>semantic_plan.transcripts[transcript_id=SignedPayload].components</code>；重复 [1, 2, 3]</p>
<h3>证书有效期与 current 检查未完成</h3><p>虽正确选择 certificate 信任来源，但没有完整的证书有效期、当前时间或重放缓存条件，应单列不支持/待补项。</p>
<blockquote>原文：checking that A's certificate has not expired</blockquote>
<p>对应输出：<code>semantic_plan.behavior_constraints; states</code>；重复 [1, 2, 3]</p>
<details><summary>x509_1-r01-S · complete_prefix_only_not_valid_response</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 2264,
  "json_error": "Extra data: line 1 column 8533 (char 8532)",
  "trailing_text": ",\"assumption_quotes\":{\"threat_assumptions\":[],\"modeling_abstractions\":[]}}"
}</pre></details>
<details><summary>x509_1-r02-S · strict_json</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 2335,
  "json_error": null,
  "trailing_text": ""
}</pre></details>
<details><summary>x509_1-r03-S · complete_prefix_only_not_valid_response</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 2158,
  "json_error": "Extra data: line 1 column 8160 (char 8159)",
  "trailing_text": ",\"assumption_quotes\":{\"threat_assumptions\":[],\"modeling_abstractions\":[]}}"
}</pre></details>
<h2 id="ssh">ssh</h2><p>DH+签名及交换哈希的字段顺序较好，密钥派生与签名/哈希命名有错误。</p>
<p><span>对应原文</span> · <span>原文与三次候选的紧凑对照</span></p>
<table><tr><th>六类</th><th>判断</th><th>意见</th></tr>
<tr><td>参与者</td><td>基本提取</td><td>C/S 正确。</td></tr>
<tr><td>密码操作</td><td>部分提取</td><td>三次能列出 H 所需八个字段；r1/r2 把 H 同时用作 transcript 和 hash 标识，r2 更有 input_ref=output_ref=H；r3 的签名仍指 ExchangeHashInput 而非 H。</td></tr>
<tr><td>初始知识与信任</td><td>正确保留选择</td><td>三次都询问证书、本地数据库或不核对主机密钥的选项，没有假装原文只有安全分支。</td></tr>
<tr><td>交互过程</td><td>主干较好</td><td>C 发送 e、S 返回 K_S/f/s 的方向和字段识别正确；DH 参数在 r1/r3 大多未绑定。</td></tr>
<tr><td>状态与威胁</td><td>派生及生命周期遗漏</td><td>六个带 A–F 标签的 HASH 派生、扩展链和首次 H 固定为 session_id 的规则均未结构化表达。</td></tr>
<tr><td>功能与安全目标</td><td>目标强度待确认</td><td>识别了服务器认证，但直接选 injective_agreement 没有充分原文依据；未知主机密钥分支也不能统一当成认证成立。</td></tr>
</table>
<h3>哈希输入和输出重用同一标识</h3><p>r2 为 input_ref=H、output_ref=H，H 又是 transcript ID，形成命名/依赖冲突；r1 也重用 transcript/hash 输出名。</p>
<blockquote>原文：H = hash(V_C || V_S || I_C || I_S || K_S || e || f || K)</blockquote>
<p>对应输出：<code>semantic_plan.hash_bindings[0]</code>；重复 [1, 2]</p>
<h3>六个方向/用途标签派生都缺失</h3><p>三次仅有交换哈希，没有 A–F 标签派生和 key 扩展关系，也没有首次 session_id 的固定生命周期。</p>
<blockquote>原文：Encryption key client to server: HASH(K || H || "C" || session_id)</blockquote>
<p>对应输出：<code>semantic_plan.hash_bindings; states</code>；重复 [1, 2, 3]</p>
<h3>保留了不验证主机密钥的原文分支</h3><p>三次都指出安全与不安全信任选项。这是有效的源文识别，不能通过默认“registered”悄悄消去。</p>
<blockquote>原文：C is also allowed to accept</blockquote>
<p>对应输出：<code>proposal.issues</code>；重复 [1, 2, 3]</p>
<details><summary>ssh-r01-S · complete_prefix_only_not_valid_response</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 2478,
  "json_error": "Extra data: line 1 column 8733 (char 8732)",
  "trailing_text": ",\"assumption_quotes\":{\"threat_assumptions\":[],\"modeling_abstractions\":[]}}"
}</pre></details>
<details><summary>ssh-r02-S · complete_prefix_only_not_valid_response</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 2537,
  "json_error": "Extra data: line 1 column 9086 (char 9085)",
  "trailing_text": ",\"assumption_quotes\":{\"threat_assumptions\":[],\"modeling_abstractions\":[]}}"
}</pre></details>
<details><summary>ssh-r03-S · strict_json</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 2603,
  "json_error": null,
  "trailing_text": ""
}</pre></details>
<h2 id="kemtls">kemtls</h2><p>三阶段握手轮廓与 Finished MAC 被识别，但 KEM、派生链和认证语义未忠实保留。</p>
<p><span>对应原文</span> · <span>原文与三次候选的紧凑对照</span></p>
<table><tr><th>六类</th><th>判断</th><th>意见</th></tr>
<tr><td>参与者</td><td>基本提取</td><td>Client/Server 正确。</td></tr>
<tr><td>密码操作</td><td>r1 有原语替换</td><td>r1 把两次 KEM 放入 dh_exchanges；r2/r3 正确指出契约缺少 KEM，但仍未保留可用 KEM/HKDF 关系。</td></tr>
<tr><td>初始知识与信任</td><td>部分提取</td><td>知道证书携带 pks，Finished 密钥来自派生；完整证书信任、封装/解封装与阶段密钥依赖缺失。</td></tr>
<tr><td>交互过程</td><td>主干较好、有分支遗漏</td><td>五条主干消息方向正确；HelloRetryRequest、新 ClientHello 与应用数据分支只出现在问题或未落地。</td></tr>
<tr><td>状态与威胁</td><td>阶段状态缺失</td><td>dHS/AHS/dAHS/MS 的状态转换与何时允许应用数据没有表示；states 三次为空。</td></tr>
<tr><td>功能与安全目标</td><td>需重大修订</td><td>r1 把显式服务器认证写成 exists_trace，r3 又添加 ClientImplicitAuth 的身份一致性候选。源文的隐式保护不能自动升级成客户端身份认证。</td></tr>
</table>
<h3>KEM 被强行放入 DH 关系</h3><p>r1 出现 EphemeralKEM/ImplicitAuthKEM 两个 DH 声明，并把 pke/cte 当作指数和份额。这是协议原语替换；提出澄清不能使该已填结构变正确。</p>
<blockquote>原文：Phase 1: Ephemeral key exchange using KEMs.</blockquote>
<p>对应输出：<code>semantic_plan.dh_exchanges</code>；重复 [1]</p>
<h3>显式认证被降成存在轨迹</h3><p>r1 的 ServerExplicitAuth.kind=exists_trace，仅可执行性不能代表显式认证。r2/r3 仍需确认精确认证强度。</p>
<blockquote>原文：Once the client receives and verifies ServerFinished, the server is explicitly authenticated.</blockquote>
<p>对应输出：<code>semantic_plan.security_intents[0]</code>；重复 [1]</p>
<h3>HKDF 与阶段密钥只剩未定义引用</h3><p>三次没有完整 sse→dHS→AHS→dAHS→MS 依赖，fkc/fks 的 MS 引用不构成实现。</p>
<blockquote>原文：to give an "authenticated handshake secret" AHS</blockquote>
<p>对应输出：<code>semantic_plan.shared_keys; hash_bindings; states</code>；重复 [1, 2, 3]</p>
<details><summary>kemtls-r01-S · strict_json</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 2788,
  "json_error": null,
  "trailing_text": ""
}</pre></details>
<details><summary>kemtls-r02-S · complete_prefix_only_not_valid_response</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 3097,
  "json_error": "Extra data: line 1 column 12869 (char 12868)",
  "trailing_text": ",\"issues\":[],\"assumption_quotes\":{\"threat_assumptions\":[],\"modeling_abstractions\":[]}}"
}</pre></details>
<details><summary>kemtls-r03-S · complete_prefix_only_not_valid_response</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 3099,
  "json_error": "Extra data: line 1 column 13090 (char 13089)",
  "trailing_text": ",\"assumption_quotes\":{\"threat_assumptions\":[],\"modeling_abstractions\":[]}}"
}</pre></details>
<h2 id="edhoc">edhoc</h2><p>三条消息与部分 DH/哈希名被识别，但方法分支和 AEAD/KDF 大量缺失；输入本身也声明不完整。</p>
<p><span>对应原文</span> · <span>原文与三次候选的紧凑对照</span></p>
<table><tr><th>六类</th><th>判断</th><th>意见</th></tr>
<tr><td>参与者</td><td>基本提取</td><td>Initiator/Responder 正确。</td></tr>
<tr><td>密码操作</td><td>关键不完整</td><td>三次均只建双签名路线，没有保留 method 0–3 的 signature/static-DH 分支；XOR/AEAD、KDF 与签名上下文也未完整表示。</td></tr>
<tr><td>初始知识与信任</td><td>保留部分字段</td><td>有 ID_CRED/CRED 线索，但 allowed identity 检查和身份到密钥的检索约束缺失；不能任意选 registered。</td></tr>
<tr><td>交互过程</td><td>三消息骨架正确</td><td>message_1/2/3 方向和主要槽位正确；CIPHERTEXT_2/3 的内容和校验关系没有形成完整来源。</td></tr>
<tr><td>状态与威胁</td><td>方法与哈希依赖需修订</td><td>r1/r3 的 TH 输入/输出同名；连接状态 owner 或初始化多处未定，cipher-suite 选择和失败中止缺少完整约束。</td></tr>
<tr><td>功能与安全目标</td><td>区分输入不足与遗漏</td><td>源文明示隐式认证与显式确认差别；r1 用 exists_trace 不能代替。源文本身注明不自足，不能要求模型补出未给出的派生定义。</td></tr>
</table>
<h3>源输入本身说明不足</h3><p>输入注释明确说它不足以独立推导对应符号模型。缺失外部定义应归为源文缺口，不能记作模型凭空知道的义务。</p>
<blockquote>原文：This is not a good input for this protocol.</blockquote>
<p>对应输出：<code>source header; proposal.issues</code>；重复 [1, 2, 3]</p>
<h3>四种方法被压成双签名路线</h3><p>三次认证声明只有 Initiator/Responder signature，未明确选定或保留静态 DH/MAC 分支；不能据此声称已提取完整 EDHOC。</p>
<blockquote>原文：method = 0, 1, 2, and 3</blockquote>
<p>对应输出：<code>semantic_plan.authentications</code>；重复 [1, 2, 3]</p>
<h3>TH 哈希输入输出使用同一引用</h3><p>r1/r3 的 TH2/TH3 各自 input_ref=output_ref，且同名用于 transcript，混淆了哈希输入与输出。</p>
<blockquote>原文：TH_3 = H(TH_2 , CIPHERTEXT_2, data_3)</blockquote>
<p>对应输出：<code>semantic_plan.hash_bindings</code>；重复 [1, 3]</p>
<details><summary>edhoc-r01-S · complete_plan_subtree_of_truncated_response</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "length",
  "completion_tokens": 4500,
  "json_error": "Unterminated string starting at: line 1 column 17106 (char 17105)",
  "trailing_text": ",\"issues\":[{\"target\":\"authentications/ResponderSignature/key_initialization\",\"kind\":\"needs_clarification\",\"question\":\"Is the Responder's signature authentication key registered repeatably or at most once? The source does not state a key registration/initialization policy.\",\"quotes\":[\"Only the Responder SHALL have access to the Responder's private\\n      authentication key\"]},{\"target\":\"authentications/InitiatorSignature/key_initialization\",\"kind\":\"needs_clarification\",\"question\":\"Is the Initiator's signature authentication key registered repeatably or at most once? The source does not state a key registration/initialization policy.\",\"quotes\":[\"Only the Initiator SHALL have access to the Initiator's private\\n      authentication key\"]},{\"target\":\"authentications/ResponderSignature/verification_trust_source\",\"kind\":\"needs_clarification\",\"question\":\"How does the Initiator obtain the Responder's public authentication key (raw public key vs certificate, and initial vs registered trust)? The source only says it is retrieved using ID_CRED_R.\",\"quotes\":[\"The Initiator is able to retrieve the Responder's public\\n      authentication key using ID_CRED_R\"]},{\"target\":\"authentications/InitiatorSignature/verification_trust_source\",\"kind\":\"needs_clarification\",\"question\":\"How does the Responder obtain the Initiator's public authentication key (raw public key vs certificate, and initial vs registered trust)? The source only says it is retrieved using ID_CRED_I.\",\"quotes\":[\"The Responder is able to retrieve the Initiator's public\\n      authentication key using ID_CRED_I\"]},{\"target\":\"security_intents/InitiatorAssurance\",\"kind\":\"needs_clarification\",\"question\":\"What security property should be modeled for the Initiator's assurance that only the Responder can compute PRK_4x3m (e.g. secrecy of the session key, or agreement)? The source states implicit key authentication informally.\",\"quotes\":[\"After sending message_3, the Initiator is assured that no other party\\n   than the Responder can compute the key PRK_4x3m (implicit key\\n   authentication).\"]},{\"target\":\"security_intents/ResponderAssurance\",\"kind\":\"needs_clarification\",\"question\":\"What security property should be modeled for the Responder's assurance that the Initiator computed PRK_4x3m and no other party can (explicit key confirmation)? The source states this informally.\",\"quotes\":[\"After verifying message_3, the Responder is assured that the\\n   Initiator has calculated the key PRK_4x3m (explicit key confirmation)\\n   and that no other party than the Responder can compute the key.\"]},{\"target\":\"dh_exchanges/DH_2e/session_key_ref\",\"kind\":\"needs_clarification\",\"question\":\"The source derives PRK_2e, PRK_3e2m, PRK_4x3m via EDHOC-KDF but does not fully specify the KDF chain; should the DH output be modeled as PRK_2e with derived keys left unsupported?\",\"quotes\":[\"K_2e = EDHOC-KDF( PRK_2e, TH_2, \\\"K_2e\\\", length ), where length\\n         is the length of the plaintext.\"]},{\"target\":\"atomic_groups/Message2Compose/operations\",\"kind\":\"unsupported_semantics\",\"question\":\"The source uses XOR encryption with K_2e for CIPHERTEXT_2 and AEAD for message_3, plus EDHOC-KDF-derived keys; these derived-key and"
}</pre></details>
<details><summary>edhoc-r02-S · complete_plan_subtree_of_truncated_response</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "length",
  "completion_tokens": 4500,
  "json_error": "Unterminated string starting at: line 1 column 17293 (char 17292)",
  "trailing_text": ",\"issues\":[{\"target\":\"authentications/ResponderSignature/key_initialization\",\"kind\":\"needs_clarification\",\"question\":\"The source does not state whether the Responder's signature key pair is registered once (at_most_once) or freshly generated per session (repeatable). What is the key initialization policy?\",\"quotes\":[\"Only the Responder SHALL have access to the Responder's private\\n      authentication key\"]},{\"target\":\"authentications/InitiatorSignature/key_initialization\",\"kind\":\"needs_clarification\",\"question\":\"The source does not state whether the Initiator's signature key pair is registered once (at_most_once) or freshly generated per session (repeatable). What is the key initialization policy?\",\"quotes\":[\"Only the Initiator SHALL have access to the Initiator's private\\n      authentication key\"]},{\"target\":\"authentications/ResponderSignature/verification_trust_source\",\"kind\":\"needs_clarification\",\"question\":\"How does the Initiator obtain the Responder's public authentication key (initial, registered, or certificate)? The source only says it is retrieved using ID_CRED_R.\",\"quotes\":[\"The Initiator is able to retrieve the Responder's public\\n      authentication key using ID_CRED_R\"]},{\"target\":\"authentications/InitiatorSignature/verification_trust_source\",\"kind\":\"needs_clarification\",\"question\":\"How does the Responder obtain the Initiator's public authentication key (initial, registered, or certificate)? The source only says it is retrieved using ID_CRED_I.\",\"quotes\":[\"The Responder is able to retrieve the Initiator's public\\n      authentication key using ID_CRED_I\"]},{\"target\":\"security_intents/InitiatorKeyAuthentication\",\"kind\":\"needs_clarification\",\"question\":\"The source describes implicit key authentication of PRK_4x3m but does not state the observer role, scope, or trigger for a formal secrecy/authentication goal. What is the intended security objective?\",\"quotes\":[\"After sending message_3, the Initiator is assured that no other party\\n      than the Responder can compute the key PRK_4x3m (implicit key\\n      authentication).\"]},{\"target\":\"security_intents/ResponderKeyConfirmation\",\"kind\":\"needs_clarification\",\"question\":\"The source describes explicit key confirmation for the Responder but does not state the observer role, scope, or trigger for a formal goal. What is the intended security objective?\",\"quotes\":[\"After verifying message_3, the Responder is assured that the\\n      Initiator has calculated the key PRK_4x3m (explicit key confirmation)\\n      and that no other party than the Responder can compute the key.\"]},{\"target\":\"dh_exchanges/EphemeralDH\",\"kind\":\"needs_clarification\",\"question\":\"The source specifies ephemeral ECDH key pairs for both parties but does not name the derived shared secret or session key reference. What identifier should be used for the DH session key?\",\"quotes\":[\"Generate an ephemeral ECDH key pair as specified in Section 5 of\\n      [SP-800-56A] using the curve in the selected cipher suite and\\n      format it as a COSE_Key.\"]},{\"target\":\"states/ProtocolState\",\"kind\":\"needs_clarification\",\"question\":\"The source says to store connection identifiers for the length of the protocol and retrieve protocol state, but does not specify whether the state is consumed (linear) or persistent, nor its initial value. What is the state lifecycle?\",\"quotes\":[\"Choose a connection identifier C_I and store it for the length of\\n      the protocol.\"]},{\"target\":\"atomic_groups/ResponderMessage2\",\"kind\":\"unsupported_semantics\",\"question\":\"The source specifies XOR encryption of CIPHERTEXT_2 with K_2e and AEAD encryption of CIPHERTEXT_3 with K_3ae, which are not expressible as the schema's asymmetric encryption relation. How should these symmetric encryptions be modeled?\",\"quotes\":[\"CIPHERTEXT_2 = plaintext XOR K_2e\"]},{\"target\":\"atomic_groups/InitiatorMessage3\",\"kind\":\"unsupported_semantics\",\"question\":\"The source specifies an outer COSE_Encrypt0 AEAD with K_3ae and IV_3ae for CIPHERTEXT_3, which is not expressible as the schema's asymmetric encryption relation. How should this symmetric encryption be modeled?\",\"quotes\":[\"Compute an outer COSE_Encrypt0 as defined in Section 5.3 of\\n      [RFC8152], with the EDHOC AEAD algorithm in the selected cipher\\n      suite, K_3ae, IV_3ae, and the following parameters.\"]},{\"target\":\"behavior_constraints/InitiatorRejectOnFailure\",\"kind\":\"requirement_conflict\",\"question\":\"The source text for the Initiator's failure branch says 'the Responder MUST send an EDHOC error message back', which appears to be a copy error since the Initiator is the one processing message_2. Which role sends the error message on Initiator verification failure?\",\"quotes\":[\"If any verification step fails, the Responder MUST send an EDHOC\\n      error message back, formatted"
}</pre></details>
<details><summary>edhoc-r03-S · complete_prefix_only_not_valid_response</summary>
<p><span>原始提供方响应</span> · <span>仅供评阅的完整计划</span></p>
<pre>{
  "finish_reason": "stop",
  "completion_tokens": 3382,
  "json_error": "Extra data: line 1 column 12532 (char 12531)",
  "trailing_text": ",\"assumption_quotes\":{\"threat_assumptions\":[],\"modeling_abstractions\":[]}}"
}</pre></details>
<h2>实施建议</h2><ol><li>先修输出封装：明确错误是尾部多字段、必填字段缺失还是长度截断。可以做有界、受约束的格式修复，但不能静默丢掉重复 issues 或把修复样本回填原成功数。</li><li>在提取阶段保留原始密码操作及其字段/密钥绑定；后端不支持时明确标 unsupported，不能把对称加密改为 MAC、KEM 改为 DH、时间戳改成 fresh nonce。</li><li>区分“源文缺失”“源文矛盾”“当前契约不能表达”“ID/命名等表示细节”。前两类才需要用户提供语义；命名应由宿主完成，不能把每个 HashOfK 的 ID 都变成用户设计题。</li><li>将发送字段绑定到实际密文/签名/哈希的派生产物；比较时明确本地保存值与本次收到值。原文中的 id+1、Nb-1、XOR 和有效期不能靠同名字段替代。</li><li>安全目标先忠实记录自然语言意图；注入一致性、非注入一致性、可执行性、隐式认证、显式确认分别审定，禁止重复运行时自行升级或降级。</li><li>分段提取较长输入，并在源文明确不完整时保留缺口。增加输出额度只能缓解 EDHOC 的截断，无法修复密码原语替换与目标选择错误。</li><li>原文依据的精确匹配要与语义真实性分开：1479 条行内引用中 222 条非逐字，其中 214 条仅空白不同，其余 8 条可由源文行尾反斜线解释。这不支持把它们称为 222 次编造引用。</li><li>本次不新增模型调用，不代替用户确认，不签发独立忠实性证书；修订后再按同一源文与固定条件复跑。</li></ol>
<p>未给出统一“准确率”：目前没有完整、独立标注的逐事实真值集。表中意见基于原文与候选的定性核对；记录的字段空缺、结构形状与引用字符串检查可单独复核。</p>
