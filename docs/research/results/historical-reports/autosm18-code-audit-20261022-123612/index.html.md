# AutoSM18 · 本轮复核

<h1>AutoSM18 · 语法与语义复核</h1><p>新副本 · 直接编写的候选符号模型 · 历史数据保持</p><div><strong>4个模型已修正5处问题；真实Tamarin尚未运行。</strong><br>WSL管理服务卡在StopPending。以下结果来自有限离线检查，不是官方解析、安全证明或上游严格验收。</div><div><p><b>18 / 18</b><br>有限结构检查</p><p><b>64 / 64</b><br>有限公式检查</p><p><b>29 / 29</b><br>指定流程重放</p><p><b>47 + 12</b><br>回归测试＋合同检查</p></div><p><span>下载本轮完整包</span> · <a href="%E6%A0%B8%E9%AA%8C%E6%8A%A5%E5%91%8A.txt">详细报告</a> · <span>四模型差异</span> · <span>命令与日志索引</span></p><h2>本轮修正</h2><ul><li>NSSK：减一运算恢复公开逆操作；不再人为赋予单向性。</li><li>KEMTLS：修正两个分支绑定，已有兼容份额不能多余重试，不兼容份额不能直接接受选定 K 的回复。</li><li>SigFox：公钥载荷分支仅验签；移除原文未要求的解密接受条件，身份载荷分支保留解密。</li><li>X.509：认证接受绑定已签名的密文字段，移除额外解密前提；保留证书、签名、接收者、时间和可选重放检查。</li></ul><h2>18份代码与逐例证据</h2><table><thead><tr><th>模型</th><th>文件</th><th>本轮动作</th><th>公式数</th><th>重放数</th><th>官方验证</th></tr></thead><tbody><tr><td>denning_sacco</td><td><span>代码</span> · <span>原文</span> · <span>逐项审核</span></td><td>保持</td><td>3</td><td>2</td><td>未运行</td></tr><tr><td>edhoc</td><td><span>代码</span> · <span>原文</span> · <span>逐项审核</span></td><td>保持</td><td>5</td><td>2</td><td>未运行</td></tr><tr><td>example</td><td><span>代码</span> · <span>原文</span> · <span>逐项审核</span></td><td>保持</td><td>3</td><td>1</td><td>未运行</td></tr><tr><td>kao_chow</td><td><span>代码</span> · <span>原文</span> · <span>逐项审核</span></td><td>保持</td><td>2</td><td>1</td><td>未运行</td></tr><tr><td>kemtls</td><td><span>代码</span> · <span>原文</span> · <span>逐项审核</span></td><td>修正</td><td>5</td><td>2</td><td>未运行</td></tr><tr><td>lake</td><td><span>代码</span> · <span>原文</span> · <span>逐项审核</span></td><td>保持</td><td>6</td><td>4</td><td>未运行</td></tr><tr><td>naxos</td><td><span>代码</span> · <span>原文</span> · <span>逐项审核</span></td><td>保持</td><td>2</td><td>1</td><td>未运行</td></tr><tr><td>nspk</td><td><span>代码</span> · <span>原文</span> · <span>逐项审核</span></td><td>保持</td><td>3</td><td>1</td><td>未运行</td></tr><tr><td>nssk</td><td><span>代码</span> · <span>原文</span> · <span>逐项审核</span></td><td>修正</td><td>3</td><td>1</td><td>未运行</td></tr><tr><td>otway_rees</td><td><span>代码</span> · <span>原文</span> · <span>逐项审核</span></td><td>保持</td><td>2</td><td>1</td><td>未运行</td></tr><tr><td>sigfox</td><td><span>代码</span> · <span>原文</span> · <span>逐项审核</span></td><td>修正</td><td>4</td><td>2</td><td>未运行</td></tr><tr><td>splice_as</td><td><span>代码</span> · <span>原文</span> · <span>逐项审核</span></td><td>保持</td><td>5</td><td>3</td><td>未运行</td></tr><tr><td>ssh</td><td><span>代码</span> · <span>原文</span> · <span>逐项审核</span></td><td>保持</td><td>5</td><td>2</td><td>未运行</td></tr><tr><td>stubblebine</td><td><span>代码</span> · <span>原文</span> · <span>逐项审核</span></td><td>保持</td><td>3</td><td>1</td><td>未运行</td></tr><tr><td>toy</td><td><span>代码</span> · <span>原文</span> · <span>逐项审核</span></td><td>保持</td><td>3</td><td>1</td><td>未运行</td></tr><tr><td>woo_lam</td><td><span>代码</span> · <span>原文</span> · <span>逐项审核</span></td><td>保持</td><td>3</td><td>1</td><td>未运行</td></tr><tr><td>x509_1</td><td><span>代码</span> · <span>原文</span> · <span>逐项审核</span></td><td>修正</td><td>4</td><td>2</td><td>未运行</td></tr><tr><td>yahalom</td><td><span>代码</span> · <span>原文</span> · <span>逐项审核</span></td><td>保持</td><td>3</td><td>1</td><td>未运行</td></tr></tbody></table><h2>原始日志</h2><ul><li><span>static-final：退出码 0</span></li><li><span>static-mutations-final：退出码 0</span></li><li><span>formula-final：退出码 0</span></li><li><span>formula-mutations-final：退出码 0</span></li><li><span>classic-final：退出码 0</span></li><li><span>stateful-final：退出码 0</span></li><li><span>kemtls-final：退出码 0</span></li><li><span>bounded-final：退出码 0</span></li><li><span>replay-final：退出码 0</span></li></ul><h2>结论范围及未执行项</h2><pre>AutoSM 18 模型复核与修订报告
2026-10-22T12:54:33.858044+08:00

结论：修正4个模型中的5处具体建模问题。新的18份仍是直接编写的候选符号模型，尚无本轮真实 Tamarin 解析、可执行性或安全证明结果。

一、修正内容
NSSK：减一运算恢复公开逆操作；不再人为赋予单向性。
KEMTLS：修正两个分支绑定，已有兼容份额不能多余重试，不兼容份额不能直接接受选定 K 的回复。
SigFox：公钥载荷分支仅验签；移除原文未要求的解密接受条件，身份载荷分支保留解密。
X.509：认证接受绑定已签名的密文字段，移除额外解密前提；保留证书、签名、接收者、时间和可选重放检查。

X.509/SigFox 的错误输入前后对照为隔离的接收规则夹具；没有宣称这些异常签名载荷在当前固定诚实发送者配置中可达。KEMTLS 的两个负例使用离线可构造的公开网络输入。NSSK 只抽象公开互逆运算，不表达整数范围或溢出。

二、实际检查（仅属于本次冻结副本）
18/18：有限规则结构、变量、事实参数及生产者闭合检查。
64/64：18模型中的 lemma/restriction 经过有限公式语法、量词、作用域、事件参数和方程函数检查。
29/29：指定有界流程成功匹配；18模型全部覆盖，并在这些轨迹中匹配了29个既有存在性查询。它不是 Tamarin 的29条证明。
47/47：回归测试（结构9，公式15，经典6，KEMTLS5，有界重放12）。其中一个测试按29条路径执行子测试，不能把它们再次计入47。
12/12：额外状态协议来源合同检查；原冻结版11/12，修订版12/12。
正常分支、重试、重放策略、线性状态消耗、签名失败、不可构造的新鲜秘密、错nonce及删除发送的变异均有覆盖。
Toy 的公开KDF/伪造ACK、NSPK身份混淆、SPLICE公开回复配方在有限重放中保留。未把这些协议弱点修改成安全协议，也未以Tamarin攻击报告表述。

三、明确未执行
真实 Tamarin 调用0次：解析18项、存在性查询29项、安全性质查询7项均未执行。本机已有Ubuntu和Tamarin文件，但WSL管理服务仍为StopPending；vmcompute为Running。
没有调用真实模型/付费接口，没有下载/上传/训练，没有修改原历史模型、原实验数据或后端。没有重启Windows。
没有完整形式化等价证明、无限轨迹穷尽、通用自然语言蕴含证明或当前符号理论对实际实现的正确性证明。

四、保留的人工判断与支持边界
固定参与者、未建模的密钥泄露、时间戳的离散epoch近似、简化证书路径、DH/KDF和报文编码抽象仍须审核。
LAK文本/图示的相反更新条件、SigFox两种载荷、Otway-Rees消息3方向冲突分别保留变体或明确选定的解释，未宣称已消除原文歧义。
EDHOC限旧draft-02的指定配置；SSH限已声明的上下文和一次rekey；KEMTLS限指定KEM及一次HRR。逐例边界详见reviews/&lt;case&gt;.json与模型头注释。
12个模型没有安全性质命题，只有诊断存在性义务；其余6模型的7条安全命题为待查命题，可能失败。
有限检查器只覆盖记录的片段；共用冻结的表面规则读取器，并额外运行项、状态和公式检查，不能称为官方解析或完全独立的证明实现。
这些直接编写的模型不补授上游需求确认、解译成功、独立保真或严格验收资格。

五、本轮失败及处理
保留初次LAK重放结果：测试脚本误把“不等时更新”路径关联到“相等时保留”公式，修正脚本为独立分支事件断言，未修改模型或公式。见replay-initial-results.json。
保留首次有界测试失败：旧版SigFox规则名与新版不同，修正前后对照夹具的规则选择。见logs/bounded-tests-initial.log。
保留公式变异测试首次失败：检查器对超出片段的语法分类不准确，修正检查器，未放宽公式验收。见logs/formula-mutation-tests.log。
保留首次全组运行失败：冻结表面读取器后，子目录运行的检查脚本找不到该模块；修正本地导入路径。见validation-initial-summary.json与logs/stateful-final.log。
最终全组9/9退出码0，输入/模型/检查脚本前后摘要稳定。没有删除失败用例或添加skip/xfail。

六、复现和证据
在仓库根执行：.venv-vector/Scripts/python.exe -X utf8 artifacts/autosm18-code-audit-20261022-123612/run_validation.py
独立解压包可用Python 3.10+运行：python -X utf8 run_validation.py。只运行有限离线检查；不启动Tamarin。
逐项精确命令、工作目录、退出码、耗时、原始日志路径及哈希：validation-summary.json。
来源/原版/修订版摘要：baseline.json、case-summary.json、manifest.json；差异：model-diff.patch。
官方参考：https://tamarin-prover.com/manual/master/book/004_cryptographic-messages.html
官方参考：https://tamarin-prover.com/manual/master/book/005_protocol-specification-rules.html
官方参考：https://tamarin-prover.com/manual/master/book/007_property-specification.html
下一步需要WSL恢复后，对本次models/的精确哈希执行官方解析、存在轨迹和性质查询。官方结果返回前，不应标为“可保证无语法语义问题”或“安全通过”。</pre>
