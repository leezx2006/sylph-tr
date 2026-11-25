# 真实模型修复对照

<h1>真实 DeepSeek 修复对照</h1><p>6 个样本 · 24 个注册任务 · 45 次真实调用 · 保守计费 ¥3.41 / ¥10</p>
<p><strong>完整局部修复成功率未提升；错误内容保留减少，仍有误拒和无法完成修复的问题。</strong></p>
<p><a href="%E5%AE%9E%E9%AA%8C%E6%8A%A5%E5%91%8A.txt">详细报告</a> · <a href="result-summary.json">统计</a> · <a href="task-judgments.json">逐项原文对照</a> · <span>调用与费用</span></p>
<table><tr><th>样本</th><th>旧版</th><th>新版</th><th>残留问题</th></tr>
<tr><td>Example</td><td>两次均未完成</td><td>两次均未完成</td><td>网络消息 ID 被当成值输入；密文/哈希连接或来源仍不完整。</td></tr>
<tr><td>NSPK</td><td>一次不完整关系；一次删除身份 A</td><td>一次拦截错误；一次本地中断</td><td>密文输出与接收实例缺失；本轮不补抽中断任务。</td></tr>
<tr><td>Otway–Rees</td><td>一次内容回退；一次补丁被拒</td><td>一次仅元数据；一次拒绝</td><td>不能用删身份/密钥载荷来消除未知引用；原文方向冲突仍待审核。</td></tr>
<tr><td>SigFox</td><td>两次保留错误签名/发送内容</td><td>两次拦截，未给出正确替代补丁</td><td>加密后签名链与实际发送载荷仍未修完。</td></tr>
<tr><td>EDHOC</td><td>一次仅元数据；一次漏哈希输入</td><td>一次补丁失败；一次仅元数据</td><td>TH2/TH3 绑定仍缺失；重复登记已有身份导致补丁失败。</td></tr>
<tr><td>KEMTLS</td><td>两次仅元数据，后续重复身份失败</td><td>两次引文修正被判新增冲突，随后重复停止</td><td>已有疑问重新显示与新语义冲突未区分；KEM/KDF 支持边界仍在。</td></tr>
</table><h2>逐任务证据</h2><table><tr><th>任务</th><th>分类</th><th>说明</th></tr>
<tr><td><span>example-r01-S-1-before</span></td><td>unchanged_after_rejection</td><td>候选被拒绝或无实质进展；原始协议问题仍在，不计为修复成功。</td></tr>
<tr><td><span>example-r01-S-1-after</span></td><td>unchanged_after_rejection</td><td>候选被拒绝或无实质进展；原始协议问题仍在，不计为修复成功。</td></tr>
<tr><td><span>example-r01-S-2-after</span></td><td>unchanged_after_rejection</td><td>候选被拒绝或无实质进展；原始协议问题仍在，不计为修复成功。</td></tr>
<tr><td><span>example-r01-S-2-before</span></td><td>unchanged_after_rejection</td><td>候选被拒绝或无实质进展；原始协议问题仍在，不计为修复成功。</td></tr>
<tr><td><span>nspk-r02-S-1-before</span></td><td>incomplete_semantic_attempt</td><td>新增三条加密关系，但密文、解密输出、初始化和实际载荷连接缺失；不能算完整修复。接收值与本地值的同名关系也未解决。</td></tr>
<tr><td><span>nspk-r02-S-1-after</span></td><td>unchanged_after_rejection</td><td>候选被拒绝或无实质进展；原始协议问题仍在，不计为修复成功。</td></tr>
<tr><td><span>nspk-r02-S-2-after</span></td><td>local_pre_dispatch_interruption</td><td>未导入的工作区文档并发修改触发实验外层守卫；0 次实际请求。宿主 provider.provider_failure 不是本次真实提供器故障。</td></tr>
<tr><td><span>nspk-r02-S-2-before</span></td><td>retained_content_regression</td><td>原文第一条密文含身份 A；最终消息从 [A, Na] 变成 [Na]，新增加密关系仍未连接该身份。</td></tr>
<tr><td><span>otway_rees-r01-S-1-before</span></td><td>retained_content_regression</td><td>第一、二条消息删除原文要求的 A/B；后续载荷还删除 kab。诊断减少不构成正确修复。</td></tr>
<tr><td><span>otway_rees-r01-S-1-after</span></td><td>metadata_only</td><td>保留的修改仅涉及引用或审核元数据，协议计划没有变化，预定内容修复义务未完成。</td></tr>
<tr><td><span>otway_rees-r01-S-2-after</span></td><td>unchanged_after_rejection</td><td>候选被拒绝或无实质进展；原始协议问题仍在，不计为修复成功。</td></tr>
<tr><td><span>otway_rees-r01-S-2-before</span></td><td>unchanged_after_rejection</td><td>候选被拒绝或无实质进展；原始协议问题仍在，不计为修复成功。</td></tr>
<tr><td><span>sigfox-r02-S-1-before</span></td><td>retained_content_regression</td><td>签名输入从密文 mess 变为明文 na；实际消息变为 [na, pkA]，没有发送密文和签名。</td></tr>
<tr><td><span>sigfox-r02-S-1-after</span></td><td>unchanged_after_rejection</td><td>候选被拒绝或无实质进展；原始协议问题仍在，不计为修复成功。</td></tr>
<tr><td><span>sigfox-r02-S-2-after</span></td><td>unchanged_after_rejection</td><td>候选被拒绝或无实质进展；原始协议问题仍在，不计为修复成功。</td></tr>
<tr><td><span>sigfox-r02-S-2-before</span></td><td>retained_content_regression</td><td>签名输入从 mess 改为 na，消息从 [mess, sig] 变为 [na, sig]；并未保留原文的加密后签名关系。</td></tr>
<tr><td><span>edhoc-r02-S-1-before</span></td><td>metadata_only</td><td>保留的修改仅涉及引用或审核元数据，协议计划没有变化，预定内容修复义务未完成。</td></tr>
<tr><td><span>edhoc-r02-S-1-after</span></td><td>unchanged_after_rejection</td><td>候选被拒绝或无实质进展；原始协议问题仍在，不计为修复成功。</td></tr>
<tr><td><span>edhoc-r02-S-2-after</span></td><td>metadata_only</td><td>保留的修改仅涉及引用或审核元数据，协议计划没有变化，预定内容修复义务未完成。</td></tr>
<tr><td><span>edhoc-r02-S-2-before</span></td><td>retained_content_regression</td><td>TH2 仅绑定 Message1，遗漏 data_2；TH3 仅绑定 TH2，遗漏 CIPHERTEXT_2 和 data_3。</td></tr>
<tr><td><span>kemtls-r01-S-1-before</span></td><td>metadata_only</td><td>保留的修改仅涉及引用或审核元数据，协议计划没有变化，预定内容修复义务未完成。</td></tr>
<tr><td><span>kemtls-r01-S-1-after</span></td><td>unchanged_after_rejection</td><td>候选被拒绝或无实质进展；原始协议问题仍在，不计为修复成功。</td></tr>
<tr><td><span>kemtls-r01-S-2-after</span></td><td>unchanged_after_rejection</td><td>候选被拒绝或无实质进展；原始协议问题仍在，不计为修复成功。</td></tr>
<tr><td><span>kemtls-r01-S-2-before</span></td><td>metadata_only</td><td>保留的修改仅涉及引用或审核元数据，协议计划没有变化，预定内容修复义务未完成。</td></tr>
</table><details><summary>方法、限制及中断记录</summary><pre>
真实 DeepSeek / Sylph-TR 后端修复对照报告

结论：本轮没有观察到完整达成预定局部修复目标的成功率提升。新版减少了进入待审核草稿的可确认内容回退，但正确补丁的生成与执行仍未打通，且发现引文修正被误判为新增冲突的残留问题。

范围和计数
6 份固定历史初稿，两个代码版本，各重复 2 次，共 24 个注册任务。旧版 12 项有真实调用；新版 11 项有真实调用，另 1 项在调用前被本地实验守卫中断。实际 45 次 DeepSeek 请求，全部返回用量，全部响应模型名为 deepseek-flash。总计 1,632,023 tokens（输入 1,608,237，输出 23,786）。按官方高峰未缓存价格保守计费 3.406762 元，低于授权的 10 元；这不是平台账单核验，缓存/非高峰折扣可降低实际扣费。

结果
预登记分母：正确完成局部目标，旧版 0/12，新版 0/12。仅已调用任务：旧版 0/12，新版 0/11。完整成对比较有 11 对，两版均 0/11。
旧版 9 个任务产生待审候选，其中 6 个改变协议计划：5 个保留了可直接对照原文的内容回退，1 个仅增加不完整关系；另 3 个仅改元数据。
新版 2 个任务产生待审候选，全部仅改元数据，协议计划改变任务为 0。没有观测到新的内容回退进入最终待审草稿，但也没有完整内容修复成功。
在 11 个完整配对上，保留内容回退为旧版 4/11、新版 0/11。若统计全部任务，旧版另一个未配对任务也有内容回退，总计 5/12。不能把被拒绝或保持原有错误不动算成正确修复。

后端与实验边界
直接调用真实 BenchmarkApiRuntime.prepare_requirement_clarification 及现有审核、补丁、候选复查、记录和停止流程；DeepSeek 使用生产 HTTP 子进程传输。未运行前端页面/HTTP 路由的完整交互，也未做协议生成、Lean/Tamarin 安全证明或人工/独立保真确认。
两版来自已保存的源码 ZIP，在隔离目录/存储运行；主工作区源码没有被本实验覆盖。唯一共用提供器设置适配是明确 thinking disabled，实际请求及宿主证据均包含该字段；两组均 temperature=0、max_tokens=4500、json_object 加宿主本地 schema 检查。服务名称一致不等于能固定供应商后台权重。
样本已用于开发；一部分历史初稿曾做离线格式整理，记录原样保留。没有新提取调用，不能报告首次提取成功率或留出集泛化准确率。每样本两次重复不是两份独立协议。

残留问题与解释
1. 模型仍把网络消息编号当作数据值引用；新增加密关系缺密文、解密输出、初始化，或未连接真实发送者/接收者。
2. EDHOC/KEMTLS 出现重复登记已有 transcript/hash 身份。模型收到失败反馈后仍重复或转为无变化补丁，有限两轮内没有完成纠正。
3. KEMTLS 两个新版任务只修正精确引文，协议计划和疑问文本均未变。原本因引用无效而未投影的已有问题重新出现，被 repair.new_conflict 归为新增冲突。metadata-conflict-reproduction.json 保存实测对照；这是需要改进的误拒，不是成功阻止语义破坏。改正它也不意味着可以支持 KEM/KDF 或免除审核。
4. 固定授权范围不覆盖所有依赖字段；例如身份值声明、某些接收绑定、key policy 并非都能在本轮编辑。实验没有静默扩大权限，范围不足和源文未知须与模型提取错误分开。
5. 源文歧义及当前对称加密/KEM/KDF 等表示或执行边界仍在。这些案例不能全部要求产生可执行完整协议，也不能用自动补造语义来提高成功率。

本地中断与快照
启动前 tools/deployment/build_linux_bundle.py 并发修改，守卫在零调用时停止；变化与实验导入链无关，保留并重新绑定。
随后 docs/development/paper-mechanism-retrieval.md 并发修改，使 nspk-r02-S-2-after 在发请求前中断，实际 API 调用为 0。宿主记录的 provider.provider_failure 在实验统计中明确归为本地守卫中断，不算真实提供器失败。该任务没有重抽。继续剩余任务时保持原费用账本、计时和上限；校验范围绑定实际执行的冻结包和外部输入，工作区变化另行登记。

验证与未执行项
离线费用闸门 6 项测试通过（合成用量，非模型效果）；两版各 6 项真实后端准入预检通过（不请求模型）。45 次实际调用均有原始请求、原始响应、token 用量和持久化费用记录。所有失败候选保留。精确命令见 commands.json。
共同有限检查器用于辅助定位，属于新版实现的一部分，不是独立保真证据；5 个内容回退另有原文跨度和最终字段对照，见 task-judgments.json。逐项判断由本代理完成，尚无独立人工标注或审核。
本轮没有修改产品源码，没有重跑 Core/API/Search、前端构建或形式工具；这些旧成绩不计入本轮。未执行初次提取、前端完整交互、独立盲评、协议安全证明或更多模型调用。
本报告只支持本批固定草稿在给定范围、模型服务和两轮预算下的观察结果。

</pre></details>
