"""Evaluate retained extraction responses as a protocol reader, separately from compiler admission."""
from __future__ import annotations

import hashlib
import html
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / 'artifacts/autosm18-deepseek-review-20261020'
RUN = ROOT / 'artifacts/autosm18-deepseek-project-20261019-run02'
LABELS = dict(participants='参与者', cryptography='密码操作', initial_trust='初始知识与信任',
              interaction='交互过程', state_and_threat='状态与威胁', goals='功能与安全目标')


def load(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def save(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding='utf-8')


CASES = {}


def case(cid, judgment, understood, revise, questions, sections, repeats):
    assert len(sections) == 6 and len(repeats) == 3
    CASES[cid] = dict(judgment=judgment, understood=understood, substantive_revision=revise,
                      source_questions=questions, sections=dict(zip(LABELS, sections)),
                      repeat_comments={str(i): x for i, x in enumerate(repeats, 1)})


case('example', '基本读懂，主要是结构表达没有跟上',
     '三次都知道 C 新生成 k、用 S 的公钥加密、由 S 返回 h(k)。这些含义在操作或澄清文字里明确出现，不能因 encryptions 为空就说模型完全漏掉了加密。',
     '让消息内容与已经说清楚的操作一致：C→S 应是密文，S→C 应是 h(k)。第二次把回包字段写成 k，读者需要结合文字才能纠正，不能直接采用该字段表。',
     '是否要求客户端比较回执可以另定；原文没有指定的正式安全目标可暂留。密文、哈希输出取什么名字无需问协议作者。',
     ['C/S 及各自职责清楚。', '理解了公钥加密和哈希回执；缺少结构绑定是表达问题。',
      'k 由 C 新生成、pkS 属于 S 已经明确。nonce 型符号可作为新鲜密钥的底层表示，需保留其密钥用途；不因类型标签本身判错。',
      '两步方向正确；消息字段与加密/哈希说明不一致，需要整理。',
      '原文很短，不要求额外补出缓存、注册次数或复杂失败分支。', '没有明说形式属性，允许先只保留功能描述。'],
     ['理解到加密、解密、哈希三个动作，回包字段尚空；补全表示即可继续评阅。',
      '文字理解基本正确，但把回执字段填成 k，应改为 h(k)。',
      '三次中回执表示最清楚，已写 HashOfK；补上密文关系即可，空标识不是理解失败。'])

case('toy', '基本读懂，KDF 与 DONE 已在文字中保留',
     '正确识别 Alex/Blake、两次 nonce 交换、双方计算 SK=kdf(ANonce,BNonce)、ACK 以及 DONE。问题文字能准确复述公式，说明 KDF 并没有从整份响应中消失。',
     '把已有公式写进结构；第二次 ACK 字段为空，但文字已指出它是字符串 ACK。DONE 的 linear/persistent 差异先作为建模表示选择，不直接算协议语义错误。',
     '可先记录希望保密通信的意图。无需再问同一 SK 公式是否表示双方得到同一个密钥；精确性质由后续分析确定。',
     ['两位参与者正确。', 'KDF 公式已理解，接口没有合适关系。', 'nonce 创建者和双方使用 SK 的关系基本清楚。',
      '交换、安装密钥、ACK 的顺序基本正确。', 'DONE 已被识别；生命周期标签不决定本轮理解优劣。',
      '秘密通信意图在问题中保留，不因正式目标字段为空判完全遗漏。'],
     ['保留 SK 及公式含义，是可修改的草稿。', '理解 KDF 与 ACK，主要问题是把表示选择反复交给用户。',
      '理解与前两次接近；没有结构化 SK 不等于不知道该密钥。'])

case('nspk', '基本读懂，接收值和密文需要整理',
     '三次都识别 A/B、三条公钥加密消息及 Alice/Bob 的 nonce 核对；问题文字明确区分收到的 nonce 与自己先前生成的 nonce。',
     '结构中明文字段、空加密关系和同名比较没有忠实表达已说明的含义。应补出密文并区分接收值；不能仅凭 Na 对 Na 就说模型不知道要比较什么，更不能据此宣称出现了可执行漏洞。',
     '精确安全属性和攻击者设置可在验证阶段选择；原文已给出的公钥知识及检查无需重新逐项询问。',
     ['A/B 及三步职责正确。', '三次加密在澄清文字中说清楚，结构仍不完整。', '新鲜 nonce 和初始公钥知识基本理解。',
      '方向、检查位置与检查的实际含义都已识别。', '本地值与收到值应由表示层分开命名。',
      '允许另选形式认证属性，不要求原文使用工具术语。'],
     ['文字中明确区分本地/收到 nonce；同名字段是需要修正的表示。',
      '公钥加密和两项核对均已识别，空右值不宜解释为没读懂。',
      '理解主协议，重复询问初始化次数等内容使输出显得过于保守。'])

case('nssk', '主要含义已理解，对称票据需要更好的表达',
     '五步交互、Kas/Kbs 持有者、S 生成 Kab、嵌套票据及 Nb-1 都能在字段名或问题中找到。模型明确说当前接口没有对称加密关系，这是有效的能力边界识别。',
     '应把服务器生成会话密钥、票据内外层及 Nb-1 运算放到可读的统一表示中。derived/null 本身不足以证明模型误解了生成来源，因为问题已明说 Kab 由 S 生成。',
     '原文没说清的失败策略可以保留；无需因为没有 MAC/signature 关系而逼迫它把对称加密改写成 MAC。',
     ['A/B/S 正确。', '知道是对称加密、嵌套票据和 nonce 变换，主要卡在接口表达。',
      '长期共享关系和服务器生钥已识别。', '五步主干正确，票据结构需展开。',
      '新鲜性、持钥和活性用途在文字中出现；缺少执行分组不单独判理解失败。',
      '非正式认证意图已提到，精确性质可后定。'],
     ['理解主要关系，需把文字中的票据含义写回表示。',
      '对嵌套票据和 Nb-1 的解释较具体；提出 MAC 只是待选建议，不能当已采用替换，但建议本身不合适。',
      '知道服务器生成 Kab；不应因没有 derivation_ref 扣成来源完全丢失。'])

case('denning_sacco', '流程读懂了，部分结构确实写错了密码机制',
     '三方、三步消息、共享密钥持有者及时间戳用途基本抓住；问题中仍能说出服务器加密回包、B 解密票据。',
     '第一次和第三次把对称加密填成 MAC，第三次还安排 MAC 计算/验证，属于实质性表示错误。T 即使采用新鲜符号，也应保留时间戳用途和有效性约束，不能只剩普通 nonce。',
     '具体有效期数值可待补；无需再向用户确认“新会话密钥是否按会话生成”这类已较清楚的上下文。',
     ['A/B/S 正确。', '知道源文是加密，r1/r3 却选成 MAC，文字与结构冲突。', '共享密钥持有者正确。',
      '三步流向正确；密文与票据需修正。', '知道 T 是时间戳；结构未保留其有效性作用。',
      '先记密钥分发用途即可，正式属性未定不是主要问题。'],
     ['有价值的流程草稿，但 MAC 声明需要改回对称加密。',
      '没有做 MAC 替换，主要是票据和时间条件没表达完整。',
      'MAC 操作与时间戳语义都需修订，不能直接采用。'])

case('yahalom', '主流程理解尚可，存在实际载荷错误',
     '识别 A/B/S、长期密钥、四步流向和 Na/Nb 验证；文字还明确指出原文是对称加密。',
     'r1/r2 把 B→S 的加密内容指向 [A,Kab]，应为 [A,Na,Nb]，这是具体内容写错。r2/r3 又使用 MAC 替代加密。检查别名可以整理，但这些内容和原语错误必须改。',
     '不用要求收到值在原文里有独立名字；按上下文即可命名。认证与安全共享密钥的一般意图应直接保留。',
     ['三方正确。', '识别原文加密，但部分结构选了 MAC。', 'Kas/Kbs 的持有者正确，Kab 来源基本理解。',
      '方向正确；r1/r2 的 B→S 内容错配是实质问题。', '知道要检查 Na/Nb；收到值命名不是新的协议需求。',
      '认证和安全共享密钥在文字中识别到了。'],
     ['B→S 载荷串用了后续票据内容，需纠正。',
      '载荷错配与 MAC 替换同时存在，修订幅度较大。',
      '知道原文是加密，仍填 MAC；应统一成忠实的加密表示。'])

case('otway_rees', '基本读懂，而且发现了值得追问的源文冲突',
     '三次都发现消息表写 S→A、正文却写发送给 B；也知道 Kas/Kbs 对称票据及服务器生成 kab。这个判断应加分。',
     '补齐密文分组即可，不应因接口缺少对称加密就把整个理解判失败。将其改成 MAC 的提议不合适，但这些输出并未真的填写 MAC 关系。',
     '第三条消息到底发给 A 还是 B 是应向作者确认的真实问题。',
     ['三方和共享关系正确。', '对称加密理解正确，缺少接口表示。', '永久密钥与服务器生钥在文字中保留。',
      '准确指出消息表与正文冲突。', '未明说的检查可保持未定，不补造安全行为。',
      '密钥分发用途已理解，形式性质可后定。'],
     ['主干理解良好，正确指出消息 3 冲突。', '同样发现真实矛盾，对称加密需落到结构中。',
      '进一步指出消息 4 与消息 3 的衔接问题，是合理审阅。'])

case('kao_chow', '理解了认证过程，凭据结构尚需补全',
     '四步方向、主密钥关系、服务器分发凭据和用 Na/Nb 做挑战回应基本理解。r2/r3 的问题文字还解释了相应的解密比较过程。',
     'r1/r2 的字段表把两张加密凭据压平；r3 用 CredentialA/CredentialB 保留了区别，应予肯定。应把两张凭据的内容、不同保护密钥和原文明说的检查统一整理。',
     '双方相互认证已是明确高层意图，无需因没有 agreement 枚举就反问是否有认证目标。',
     ['A/B/S 正确。', '知道凭据和 nonce 的对称保护，结构细节不足。', 'Kas/Kbs 持有者及服务器生钥已理解。',
      '主流向正确，双凭据不应在字段表中合并。', '问题文字含核对流程，不因 compare 为空认定完全没识别检查。',
      '相互认证意图已在响应中出现，强度可以后定。'],
     ['有秘密性/相互认证候选；凭据和核对需补全。',
      '文字能解释 Na/Nb 认证过程，字段表仍太扁平。',
      '命名上已区分双凭据，比前两次更易读；仍需写明保护关系。'])

case('sigfox', '基本读懂，密文与签名的组合需要理顺',
     '知道 A 发 <mess,sig>、B 先验签再解密；r1/r2 还发现 pkA 与身份 A 两种载荷写法。这是理解证据，不能仅按加密字段为空扣掉。',
     'r1 把 mess 定义为明文元组，和其文字中“签名覆盖密文”的理解不一致；r2/r3 的 mess 加密来源未定义。应明确先加密，再对所得密文签名。',
     'pkA 与 A 到底哪个在加密载荷内值得确认。密钥编号、类型枚举和注册次数不应变成每次都要问的阅读问题。',
     ['A/B 正确。', '签名、加密与顺序已理解，组合绑定仍需修正。', '知道双方公私钥角色，类型标签不是本轮主要问题。',
      '单向发送和先验签后解密清楚。', 'r1/r2 发现真实载荷歧义。', '原文未明说正式目标，可以先留空。'],
     ['发现载荷矛盾，但把 mess 定义成明文，需修订签名覆盖对象。',
      '识别真实歧义和加密步骤，主要是 mess 来源未落地。',
      '签名证据字段更完整，但没有同样明确比较两种载荷写法。'])

case('lake', '理解了主要公式和状态更新，冲突处理有差异',
     '三条消息正确；问题中保留 r2/r3 的 XOR+hash 公式、K/Klast 查找以及 k←h(k)。因此不能把 input_ref 为空直接说成不知道公式。第三次还明确指出图文的更新条件矛盾。',
     'r1/r2 主要跟随图中的失败时更新，未充分合并正文说明。应保留图文冲突，写清两代数据库查找和相应更新；不要将原有 XOR+hash 随意换成 MAC。',
     '成功还是失败时更新 k 是真实问题；Reader 与后端 B 的部署边界可另作说明。状态编号和生命周期标签可由建模者处理。',
     ['Reader/Tag 主体正确，后端边界尚可说明。', '公式在文字中保留，结构未表达 XOR 输入。',
      '知道共享 k 及数据库，初始化细节不影响承认这部分理解。', '三步主干正确。',
      '识别到更新和双代际查找；r3 对图文冲突处理最好。', '相互认证可先作为高层意图保留。'],
     ['知道公式和异常更新分支，但主要采纳了图中的不等条件。',
      '知道公式和 K/Klast 搜索，仍未充分指出成功/失败的图文冲突。',
      '解释两代查找并明确比较图文条件，是三次中较好的阅读结果。'])

case('naxos', '理解了构造，第三次保留的发送表达式更准确',
     '识别长期私钥、临时 nonce、h1 组合及两次发送；三次问题里都能复述 g^h1(...)，第三次还把完整表达式放进消息字段。',
     'r1/r2 的字段实际只写 h1 输出，丢了外层指数运算；这是候选字段错误。r3 的完整表达式虽不合 ID 规则，按人类阅读应认可其语义更准确。',
     '输入没有给完整会话密钥计算式，确实需要补充；已写清的发送指数无需再问是否该发送哈希值。',
     ['I/R 及角色别名都可接受。', '知道 h1 与 DH 幂的构造，r1/r2 字段少了外层幂。', '长期/临时值及创建者基本正确。',
      '两步方向正确，r3 发送式更忠实。', '原文未完整给出最终派生，不要求模型凭记忆补标准协议。',
      '已识别期望伙伴共享会话密钥的意图。'],
     ['澄清文字知道 g^h1(...)，字段却只写 h1；应整理成一致版本。',
      '同样存在文字与发送字段不一致。',
      '完整保留 g^h1(...)，属于理解上的改进；ID 合规由表示层处理。'])

case('woo_lam', '基本读懂，单向认证含义明确',
     '五步交互、长期密钥持有者、嵌套加密以及 B 对回包 nonce 的比较都已在响应中说明；还明确知道目标是 A 向 B 的单向认证。',
     '将文字说明的密文层次和本地/收到 nonce 写回结构。注入与非注入属性的差异是后续分析选择；模型自己已将该选择标成待定，不能说它毫无保留地断言了强性质。',
     '可以由分析者选定并说明认证性质；无需为 nonce 别名和长期密钥注册次数重复询问用户。',
     ['A/B/S 正确。', '对称和嵌套加密在问题里说清楚，结构需整理。', '长期关系和 Nb 创建者正确。',
      '五步及 B 的比较含义正确。', '本地/收到 Nb 的区分已在文字中出现。',
      '单向认证理解正确，正式强度仍需一致化。'],
     ['单向认证及收到/本地 Nb 的解释明确，草稿可继续整理。',
      '知道匹配后接受，空比较右值是表示问题。',
      '同样理解基本协议；状态生命周期不应成为理解合格的额外门槛。'])

case('stubblebine', '初始与复用流程都理解到了，原语和票据归属要改',
     '三次都提取七条消息，并在文字中提到保存服务器旧票据及限时复用。这部分理解应肯定，states 为空不能等同完全没看见复用。',
     '三次把对称加密写为 MAC，是实际问题；r1 还把使用 Kbs 的服务器票据生成者写成 A，和转发含义不一致。应保留旧票据、期限及原有加密保护。',
     '具体期限或时钟模型可待补；票据由服务器生成、A 转发无需反复重问。',
     ['三方及两阶段职责正确。', 'MAC 替换需修订，票据及回应的保护必须保留。', '长期持钥正确；r1 的票据生成者错配。',
      '七条消息连复用流程都抓到了。', '明确提到旧票据保存和期限，结构未落地。',
      '身份互证意图已在文字中出现。'],
     ['七步及限时复用已理解；MAC 替换和 A 生成 Kbs 票据需改。',
      '能说清 S 生成、A 转发旧票据，比 r1 归属更好；MAC 替换仍在。',
      '同样理解复用与期限，不能因 states 空认定整段语义遗漏；加密表示需改。'])

case('splice_as', '流程读懂了，服务器回包出现实质性误写',
     '识别 C/S/AS、取公钥、身份比较、时间与 life、id+1 核对；r2/r3 的文字明确指出最终回包使用 PKc 加密。',
     '三次结构却都把最终回包填成 S 的签名，这会改变协议。r1 还把客户端解密解释成用公钥验证的证据，超出了原文。收到 id+1 的检查在文字已理解，不因缺加一 ID 再扣成完全漏读。',
     '原文的“私钥加密”表述可按上下文讨论为签名；最终明确写 PKc 的回包则不应直接改成 S 的签名。',
     ['C/S/AS 正确。', '前面私钥操作可作签名解释；最终 PKc 加密被误填为签名。', '向 AS 查询公钥的条件已提到。',
      '四步主干和 id+1 核对已识别。', '时间/life 的防重放用途已识别，具体窗口可另定。',
      '身份信任意图明确；exists_trace 不足以单独表达该意图。'],
     ['服务器回包原语误写最明显；流程和检查理解仍有价值。',
      '文字指出 PKc 加密，结构仍选签名；修正这处冲突。',
      '同样认出加密但填成签名；可执行性目标也需与身份认证意图区分。'])

case('x509_1', '基本读懂，签名覆盖的组合结构要修正',
     '识别单向 A→B、签名、证书信任、收件人和时间检查；问题里还明确提到证书未过期、Bp[encData] 及可选防重放。不能概括成这些内容全部没识别。',
     'SignedPayload 里用了 encData，原文是 Bp[encData]；应让签名覆盖密文这个组合关系一致。证书过期和重放细节已有文字线索，应补到统一表示中。',
     '“current”的具体时间窗可由建模说明给出；形式认证强度不应反过来决定是否理解了来源认证、完整性和不可否认的高层意图。',
     ['A/B 与主方向正确。', '加密和签名都已理解，签名所覆盖的组合结构有误。', '证书路径与有效期在响应中已提到。',
      '发送、验签、收件人核对与时间检查基本理解。', '知道可选重放检查，缺具体窗口不算凭空遗漏。',
      '来源认证、完整性和不可否认的意图已在文字中识别。'],
     ['明确提到证书有效期与加密，主要修 SignedPayload 组合。',
      '知道时间窗未给和验证证据可由宿主命名，表达比一味补协议合理。',
      '识别可选重放检查与 Bp[encData]，仍需修正签名载荷。'])

case('ssh', '主要机制读懂了，派生与签名绑定未写成一致结构',
     '识别 DH、服务器签名、H 的八个输入，以及允许不验证主机密钥的分支。三次问题都提到分用途/方向的密钥派生；r1/r2 明写 A–F 标签，r3 提到首次 H 作为会话标识。',
     'H 同名和部分空引用主要是表示混乱，不能单据此认定不懂哈希。r3 的签名绑定到 ExchangeHashInput 而非 H，需要纠正；派生链应从问题文字转为明确关系。',
     '证书、本地数据库、接受未验证密钥是确有依据的模型分支选择，应先声明本次分析覆盖哪一种。',
     ['C/S 正确。', 'DH、签名和交换哈希理解较好，结构存在输入/输出混用。', '保留多种主机密钥信任方式，没有擅自删掉不验证选项。',
      '两次主交换方向与主要字段正确。', 'A–F、扩展派生和 session_id 并非整份响应完全遗漏。',
      '知道显式服务器认证；其成立条件需对应所选信任分支。'],
     ['八输入哈希和 A–F/扩展规则都提到了，主要是 H 与派生结构未整理好。',
      '也提到 A–F/session_id；H 输入输出同名应由表示层纠正。',
      '提到首次 H 的会话标识作用；签名引用输入串而非 H 是要修的组合错误。'])

case('kemtls', '理解 KEM 握手与密钥阶段，部分候选有不当替代',
     '五条主消息、两次 KEM 的用途、Finished MAC、HKDF 阶段和重试分支均有文字证据。第一轮甚至明确说“是 KEM 而非 DH”，因此不能直接断言模型不知道两者区别。',
     'r1 仍把 KEM 写进 DH 关系，说明表示选择错误；r2/r3 没有这种替换，更合理。r3 将 ClientImplicitAuth 写成身份一致性，需避免把 Finished 的隐式保护自动解读成客户端身份认证。',
     '应声明采用的握手路径和 transcript 范围；内部 HKDF 密钥无需再额外寻找证书式信任来源。',
     ['Client/Server 正确。', 'KEM/HKDF 在文字里已理解，r1 的 DH 替代不合适。', '证书、公钥和阶段密钥的来源有线索，依赖需写清。',
      '五条主干及可选重试均已识别。', '阶段转换已在问题中列出，不能因 states 空就判没看见。',
      '知道服务器显式认证；客户端隐式保护与身份认证需区分。'],
     ['文字知道是 KEM，结构却套 DH；应纠正，exists_trace 也不能替代认证目标。',
      '没有强套 DH，能说明 HKDF 链和重试，属于较合理的部分结构化草稿。',
      'KEM/HKDF 的能力边界判断合理；客户端身份认证候选需要收敛。'])

case('edhoc', '理解了部分机制，方法覆盖不足且输入不自足',
     '三条主消息、连接标识、签名和部分 DH/哈希被识别；第三次明确指出 XOR 与 AEAD。前两次虽然截断，已输出的问题仍区分发起方的隐式密钥认证与响应方的显式密钥确认。',
     '候选集中在双签名路线，未完整保留 method 0–3 的静态 DH/MAC 选择。TH 引用和派生关系需整理。前两次因预算截断，不能从未完成的后半段推断其完全没有理解。',
     '输入自己注明不自足；可先明确本轮覆盖哪种 method，再补必要的外部定义。无需要求模型凭空还原完整标准。',
     ['Initiator/Responder 正确。', '部分机制已理解；方法分支覆盖不足。', '凭据检索及私钥独占有识别，信任细节尚需说明。',
      '三消息主干正确，保护层和组合仍不完整。', '连接状态和失败处理有线索；截断限制了可读内容。',
      '前两次完整问题中已区分隐式认证和显式确认，不能只看目标枚举。'],
     ['已区分双方不同保证，后半段被预算截断；属于部分完成的阅读结果。',
      '同样区分两类保证并提到 XOR/AEAD；结尾未完成，不据此否定理解。',
      'XOR、内外 AEAD 的说明较具体；仍只覆盖部分认证路线。'])


OVERALL = ('DeepSeek 对多数协议的参与方、主流程和主要密码动作有实质理解，也能发现部分源文矛盾。'
           '目前更突出的缺点是把已理解的内容留在澄清问题中，结构字段却留空或填得不一致，且有些候选确实写错了原语和载荷。'
           '从阅读协议的角度，这批输出是有用、可以修订的草稿；不能用未通过接口校验、尚未编译来概括为没有读懂。'
           '这也不代表每个结构字段都可以直接采用，真正改变协议含义的地方仍要改正。')


def response_context(entry):
    raw = load(ROOT / entry['response_path'])['choices'][0]['message']['content']
    arrays = []
    decoder = json.JSONDecoder()
    for match in re.finditer(r'"issues"\s*:\s*\[', raw):
        pos = match.end()
        items = []
        while pos < len(raw):
            while pos < len(raw) and raw[pos] in ' \t\r\n,':
                pos += 1
            if pos == len(raw) or raw[pos] == ']':
                break
            try:
                item, end = decoder.raw_decode(raw, pos)
            except json.JSONDecodeError:
                break
            if not isinstance(item, dict):
                break
            items.append(item)
            pos = end
        arrays.append(dict(start=match.start(), complete_items=items,
                           unfinished_tail=raw[pos:] if pos == len(raw) or raw[pos] != ']' else ''))
    return dict(trial_id=entry['trial_id'], response_path=entry['response_path'],
                response_sha256=entry['response_sha256'], question_arrays=arrays,
                note='Reading aid only; arrays remain separate, unfinished fragments are not completed or submitted.')


WITNESSES = [
    ('example-r01-S', 'The source says the client encrypts k with the server\'s public key pkS',
     '即使加密关系为空，文字仍识别了公钥加密。'),
    ('example-r02-S', 'The server sends the hash of the key back.', '知道回执是哈希，字段却写 k，应评价为不一致。'),
    ('toy-r01-S', 'The session key SK is derived by kdf(ANonce, BNonce)', 'KDF 公式已被理解。'),
    ('nspk-r01-S', 'Alice checks that the received nonce Na equals the nonce she previously generated',
     '比较的语义已在文字中区分本地与接收值。'),
    ('nssk-r02-S', 'Kab is described as generated by the server', '服务器生钥来源已在文字中识别。'),
    ('naxos-r03-S', 'g^h1(eskI,lkI)', '完整发送表达式应获语义认可，ID 格式另论。'),
    ('ssh-r01-S', 'via HASH with labels A-F', '六类标签派生并非整份响应都未提到。'),
    ('ssh-r03-S', 'session identifier derived from the first exchange hash H', '首次 H 的 session_id 含义已被识别。'),
    ('stubblebine-r01-S', 'The re-initiation flow reuses the previously received ticket', '票据复用已被识别。'),
    ('kemtls-r01-S', 'rather than a Diffie-Hellman exchange', '模型知道 KEM 与 DH 不同，但结构选择不当。'),
    ('edhoc-r01-S', 'The source states implicit key authentication informally.', '截断前的完整问题保留了隐式认证。'),
    ('edhoc-r01-S', 'Initiator computed PRK_4x3m and no other party can (explicit key confirmation)',
     '同次完整问题提到响应方显式密钥确认。'),
    ('edhoc-r02-S', 'The source describes explicit key confirmation for the Responder', '第二次也识别显式确认。'),
    ('x509_1-r01-S', 'checks A\'s certificate has not expired', '证书有效期并非完全未被识别。'),
]


def render_reader_review(output):
    from analyze_autosm18_reader import build_analysis, render_analysis

    report = load(output / 'reader-review.json')
    entries = load(output / 'review-evidence.json')
    by_trial = {e['trial_id']: e for e in entries}
    contexts = [response_context(e) for e in entries]
    context_map = {c['trial_id']: c for c in contexts}
    witness_checks = []
    for trial, snippet, meaning in WITNESSES:
        raw = load(ROOT / by_trial[trial]['response_path'])['choices'][0]['message']['content']
        assert snippet in raw, (trial, snippet)
        witness_checks.append(dict(trial_id=trial, excerpt=snippet, interpretation=meaning,
                                   response_path=by_trial[trial]['response_path'], located=True))
    save(output / 'reader-response-context.json', contexts)
    save(output / 'reader-evidence-checks.json', witness_checks)
    analysis = build_analysis(output, entries, contexts)

    completed = load(RUN / 'review-template.json')
    completed.update(authority='AI review using protocol-reader criteria', reviewed_by='Codex（AI，按协议内容评阅）',
                     independent_reviewer=None, review_perspective=report['criteria'])
    candidates = []
    for row in completed['entries']:
        e = by_trial[row['trial_id']]
        a = report['protocols'][e['case_id']]
        comment = a['repeat_comments'][str(e['repeat'])]
        row.update(requirement_decision='AI内容意见：' + a['judgment'], requirement_notes=comment)
        for key, note in a['sections'].items():
            row['section_reviews'][key].update(decision='内容评阅', notes=note, correction='')
        row.update(independent_fidelity_decision=None, independent_fidelity_notes='')
        candidates.append(dict(trial_id=e['trial_id'], case_id=e['case_id'], repeat=e['repeat'],
                               judgment=a['judgment'], comment=comment, sections=a['sections'],
                               original_production_status=e['original_production_status'],
                               original_parse_mode=e['parse_mode']))
    save(output / 'review-completed.json', completed)
    save(output / 'candidate-reviews.json', candidates)

    esc = lambda v: html.escape(str(v))
    body = ['<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">',
            '<meta name="viewport" content="width=device-width, initial-scale=1">',
            '<title>DeepSeek 协议提取评审 · 按内容重新评价</title>',
            '<style>body{max-width:1180px;margin:32px auto;padding:0 24px 50px;font:16px/1.85 system-ui,"Microsoft YaHei",sans-serif;color:#243448;background:#fff}'
            'h1{font-size:30px;line-height:1.45}h2{margin-top:42px}h3{font-size:18px;margin-bottom:8px}'
            'a{color:#1a6281}table{border-collapse:collapse;width:100%;margin:18px 0}th,td{border:1px solid #d8e1e8;padding:12px 14px;text-align:left;vertical-align:top}'
            'th{background:#f0f5f7}td:first-child{min-width:95px}.lead{background:#eef7f3;border-left:4px solid #528e77;padding:18px 22px}'
            '.muted{color:#5c6b7c;font-size:14px}.section{padding-top:4px;border-top:1px solid #dae3e8;margin-top:32px}'
            'blockquote{margin:14px 0;padding:10px 18px;background:#f6f8fa;border-left:3px solid #92acbb;overflow-wrap:anywhere}'
            'details{border:1px solid #d8e1e8;border-radius:6px;padding:12px 16px;margin:16px 0}summary{cursor:pointer}'
            '.flow{display:flex;flex-wrap:wrap;align-items:center;gap:10px;margin:18px 0}.flow span{flex:1;min-width:150px;background:#f1f6f8;border:1px solid #d8e1e8;border-radius:6px;padding:10px 12px}.flow b{color:#668399}'
            'li{margin:9px 0}@media(max-width:700px){body{padding:0 12px;font-size:15px}td,th{padding:8px}h1{font-size:24px}}</style></head><body>',
            '<h1>DeepSeek 协议提取评审：按内容重新评价</h1>',
            '<p class="muted">2026-10-20 · AutoSM 18 个输入，每个 3 次，共 54 份首次响应 · AI 按协议读者的标准重新评阅</p>',
            '<div class="lead"><strong>总体意见</strong><p>'+esc(report['overall'])+'</p></div>',
            '<p>本轮将结构草稿、澄清文字和原始响应放在一起看。能够正确复述的内容计入理解表现；空字段、标识符、JSON 尾部错误另行记录。各条判断均限于已有输出，不推断模型没有展示的能力。</p>',
            '<p><a href="review-completed.json">更新后的逐项意见表</a> · <a href="reader-review.json">本轮完整评审记录</a> · <a href="reader-evidence-checks.json">关键重新判断的文字依据</a></p>',
            '<p><a href="#analysis">综合分析与复验建议</a> · <a href="#protocols">18 个协议逐项意见</a></p>',
            '<h2>怎么评价</h2><ul>'+''.join('<li>'+esc(x)+'</li>' for x in report['criteria'])+'</ul>',
            '<h2>之前哪些评价需要调整</h2><table><tr><th>先前着重点</th><th>本轮内容判断</th></tr>',
            ''.join('<tr><td>'+esc(a)+'</td><td>'+esc(b)+'</td></tr>' for a,b in report['corrections_to_previous_review']), '</table>',
            '<h2>六类内容的总体表现</h2><table><tr><th>类别</th><th>内容评价</th></tr>',
            ''.join('<tr><td>'+esc(LABELS[k])+'</td><td>'+esc(v)+'</td></tr>' for k,v in report['six_category_summary'].items()), '</table>',
            render_analysis(analysis),
            '<h2 id="protocols">18 个协议概览</h2><table><tr><th>协议</th><th>阅读判断</th><th>主要说明</th></tr>']
    for cid, a in report['protocols'].items():
        body.append('<tr><td><a href="#'+cid+'">'+esc(cid)+'</a></td><td>'+esc(a['judgment'])+'</td><td>'+esc(a['repeat_comments']['3'])+'</td></tr>')
    body.append('</table>')
    for cid, a in report['protocols'].items():
        body += ['<section class="section" id="'+cid+'"><h2>'+esc(cid)+'：'+esc(a['judgment'])+'</h2>',
                 '<p><a href="../autosm18-deepseek-project-20261019-run02/prepared-inputs/'+cid+'.txt">原文</a> · <a href="reading-views/'+cid+'.txt">原文与三次结构草稿对照</a></p>',
                 '<h3>已经理解的内容</h3><p>'+esc(a['understood'])+'</p>',
                 '<h3>仍要修改的地方</h3><p>'+esc(a['substantive_revision'])+'</p>',
                 '<h3>真正需要确认或说明的内容</h3><p>'+esc(a['source_questions'])+'</p>',
                 '<table><tr><th>重复</th><th>具体意见</th></tr>']
        for e in sorted([e for e in entries if e['case_id']==cid], key=lambda e:e['repeat']):
            body.append('<tr><td><a href="../../'+esc(e['response_path'])+'">第 '+str(e['repeat'])+' 次原始响应</a></td><td>'+esc(a['repeat_comments'][str(e['repeat'])])+'</td></tr>')
        body += ['</table><details><summary>六类内容的逐项意见</summary><table><tr><th>类别</th><th>意见</th></tr>',
                 ''.join('<tr><td>'+esc(LABELS[k])+'</td><td>'+esc(v)+'</td></tr>' for k,v in a['sections'].items()), '</table></details>']
        relevant = [w for w in witness_checks if by_trial[w['trial_id']]['case_id']==cid]
        if relevant:
            body += ['<details><summary>模型原话：为何调整判断</summary>']
            for w in relevant:
                body += ['<p>'+esc(w['trial_id'])+'：'+esc(w['interpretation'])+'</p><blockquote>'+esc(w['excerpt'])+'</blockquote>']
            body += ['</details>']
        if cid == 'edhoc':
            body += ['<details><summary>前两次截断前已经完成的澄清内容</summary><p>以下为原始响应内已完整输出的问题；没有补写未完成部分。</p>']
            for trial in ('edhoc-r01-S','edhoc-r02-S'):
                body += ['<h3>'+trial+'</h3>']
                for array in context_map[trial]['question_arrays']:
                    body += ['<ul>'+''.join('<li>'+esc(q.get('question',''))+'</li>' for q in array['complete_items'])+'</ul>']
            body += ['</details>']
        body += ['</section>']
    body += ['<h2>接下来优先改什么</h2><ol>'+''.join('<li>'+esc(x)+'</li>' for x in report['priorities'])+'</ol>',
             '<details><summary>格式与原始实验记录</summary><p>30 次首次响应是合法 JSON，22 次完整对象后附有额外尾部，2 次因长度上限截断。它们说明输出接口的可靠性；不能直接换算成协议理解正确率。'
             '本次没有重新调用模型，也没有改动原始输入、输出或实验状态。</p>'
             '<p><a href="technical-review.html">此前侧重字段与接口的评阅记录</a>（保留供追溯，其中理解层面的判断以本页修订为准） · '
             '<a href="reader-response-context.json">包含截断前完整问题的阅读材料</a> · '
             '<a href="reader-validation.json">本轮记录检查</a></p></details>',
             '<p class="muted">这是 AI 按协议内容给出的定性意见，不冒充人工评审；原审阅表中的人工回答、独立评审与签字栏继续留空。</p></body></html>']
    (output / 'report.html').write_text('\n'.join(body), encoding='utf-8')
    validate(output, entries, completed, candidates)


def validate(output, entries, completed, candidates):
    from html.parser import HTMLParser
    from urllib.parse import unquote, urlsplit

    class Links(HTMLParser):
        def __init__(self):
            super().__init__()
            self.hrefs, self.ids = [], set()

        def handle_starttag(self, tag, attrs):
            values = dict(attrs)
            if 'id' in values:
                self.ids.add(values['id'])
            if tag == 'a' and 'href' in values:
                self.hrefs.append(values['href'])

    assert len(entries) == 54 and len(CASES) == 18
    assert {e['case_id'] for e in entries} == set(CASES)
    assert len({e['trial_id'] for e in candidates}) == 54
    assert all({e['repeat'] for e in entries if e['case_id'] == cid} == {1, 2, 3} for cid in CASES)
    template = load(RUN / 'review-template.json')
    originals = {e['trial_id']: e for e in template['entries']}
    for row in completed['entries']:
        original = originals[row['trial_id']]
        assert row['answers'] == original['answers']
        assert row['independent_fidelity_decision'] == original['independent_fidelity_decision']
        assert row['draft_sha256'] == original['draft_sha256']
    assert completed['independent_reviewer'] is None
    hashes = []
    for entry in entries:
        for key in ('source', 'response'):
            relative = entry[key + '_path']
            actual = hashlib.sha256((ROOT / relative).read_bytes()).hexdigest()
            assert actual == entry[key + '_sha256'], relative
            hashes.append(dict(path=relative, sha256=actual, unchanged=True))
    # Create the link target before checking the report; the final content follows.
    save(output / 'reader-validation.json', dict(status='validating'))
    content = (output / 'report.html').read_text(encoding='utf-8')
    parser = Links()
    parser.feed(content)
    for href in parser.hrefs:
        parsed = urlsplit(href)
        assert not parsed.scheme, href
        if parsed.path:
            assert (output / unquote(parsed.path)).resolve().is_file(), href
        if not parsed.path and parsed.fragment:
            assert parsed.fragment in parser.ids, href
    assert '\ufffd' not in content
    analysis = load(output / 'reader-analysis.json')
    for request in analysis['request_evidence']:
        assert hashlib.sha256((ROOT / request['path']).read_bytes()).hexdigest() == request['sha256']
    assert analysis['measurements']['complete_clarification_items'] == 443
    assert analysis['measurements']['known_mismatch_category_occurrences'] == 22
    assert analysis['measurements']['known_mismatch_candidate_union'] == 20
    save(output / 'reader-validation.json', dict(status='passed', protocols=18, candidates=54,
        local_links_checked=len(parser.hrefs), located_evidence_excerpts=len(WITNESSES),
        retained_file_hash_checks=hashes, human_answers_unchanged=True, independent_review_fields_blank=True,
        report_sha256=hashlib.sha256((output / 'report.html').read_bytes()).hexdigest(), new_model_calls=0,
        request_hashes_checked=len(analysis['request_evidence']),
        complete_clarification_items=analysis['measurements']['complete_clarification_items'],
        verified_mismatch_category_records=len(analysis['mismatch_events']),
        analysis_sha256=hashlib.sha256((output / 'reader-analysis.json').read_bytes()).hexdigest(),
        original_experiment_data_modified=False))


def build(output):
    save(output / 'reader-review.json', dict(
        date='2026-10-20', reviewer='Codex (AI)', perspective='Protocol-reader review requested by the user',
        revision='reader-review-with-analysis/2', analysis_path='reader-analysis.json',
        overall=OVERALL, criteria=[
            '先看是否忠实理解协议：谁做什么、发什么、用什么密钥、如何检查；主流程和关键安全含义比字段填满更重要。',
            '整份输出一起读。正确说在澄清文字中的事实也计入理解；同时指出它与结构字段是否矛盾。',
            '接受常规别名、符号重命名与抽象表示；无证据时，不把底层类型标签或同名引用直接升级为协议理解错误。',
            '把换原语、写错消息内容、弄错票据生成者、改变签名覆盖对象列为实际要修的问题；问题中提出但尚未采用的选项与已填错的结构分开评价。',
            '只追问会改变协议含义的源文缺口或冲突。内部编号与格式枚举由表示层整理；密钥初始化、轮换等会影响分析结果的选择另作建模说明，无需让它们阻碍记录已经明确的事实。原文未用形式验证术语，不影响识别其普通语言意图。',
        ], corrections_to_previous_review=[
            ['encryptions 为空，等同于漏掉了加密理解', 'Example、NSPK 等问题文字已准确说明加密。应认可理解，同时指出结构字段没有保持一致。'],
            ['Toy KDF、SSH 派生、Stubblebine 复用都未落地', '它们没有完整写进结构，但已经在文字中出现。应评价为理解到了、表示不足。'],
            ['Naxos r3 把表达式放进 ID 字段，仍视为严重不完整', '完整 g^h1(...) 比 r1/r2 只写 h1 更忠实，应在内容评审中给予肯定。'],
            ['同引用比较/同名哈希意味着没有理解检查', 'NSPK/Woo–Lam 等文字已区分收到值与本地值，SSH 也说明 hash 的输入。优先定为绑定或命名问题，逐项看上下文。'],
            ['EDHOC 的目标和保护机制只看已取出的 semantic_plan', '两次截断前仍有完整澄清问题，包含隐式认证、显式确认和部分保护机制；这些也应纳入评阅。'],
            ['所有草稿统一建议修订后再确认', '改为分别说明理解表现、实际错误和三次差异，不用统一准入结论代替内容评价。'],
        ], six_category_summary=dict(
            participants='表现较好。常见二方、三方参与者及职责基本清楚；部署边界可以作说明。',
            cryptography='文字理解明显好于结构填写。多数能说出原有操作，但部分候选确实把加密写成 MAC、KEM 写进 DH，或弄错签名覆盖。',
            initial_trust='常见共享密钥持有者和新鲜值来源较稳。太多问题在问接口标签和注册细节，影响可读性，并非都是真实协议缺口。',
            interaction='主干顺序和方向是优点，也能发现原文冲突；不能因此忽略少数载荷错配。',
            state_and_threat='票据复用、更新、派生和可选分支常在文字中保留。结构不完整值得改进，不宜直接判为未理解；威胁模型选择可单独说明。',
            goals='通常能读出认证、保密或持钥意图。形式属性选择尚不稳定，部分是已标注的待选项；不要求原文直接说出 injective agreement。'),
        protocols=CASES, priorities=[
            '先纠正会改变含义的具体错误：原语替换、Yahalom 的 B→S 载荷、Stubblebine 的票据生成者、SPLICE/AS 的回包、签名覆盖对象。',
            '把已经在问题文字里说清楚的操作和公式直接保存到抽取结果中；后端暂不支持的内容也完整保留。',
            '减少重复澄清。保留 Otway–Rees、Sigfox、LAK06 的真实冲突及 Naxos/EDHOC 的必要资料缺口，内部命名与类型选择自动整理。',
            '分别评价协议内容与输出格式。修复 JSON 和长输入截断后，再观察字段一致性是否改善；本次不据主观意见给整体准确率。',
        ], original_experiment_data_modified=False, new_model_calls=0))
    render_reader_review(output)
    print(json.dumps(dict(protocols=len(CASES), candidates=54, perspective='protocol_reader', new_model_calls=0)))


if __name__ == '__main__':
    build(OUT)
