# 参照 ProtoCase 的修复策略改造

<h1>参照 ProtoCase 的修复策略改造</h1><p>2026-10-20 · 已接入解译草稿修复入口与控制台默认策略</p>
<p>改造目标：让原文已有依据的字段纠错能够形成待审草稿，并让失败反馈进入下一轮。原始实验的 26 个任务、27 次调用和零发布修改仍保留，不回填为新策略结果。</p>
<h2>从论文采用了什么</h2><table><tr><th>论文机制</th><th>项目实现</th></tr>
<tr><td>错误驱动检索与案例模板</td><td>八类通用修复案例，按错误和结构相似性选例，使用与草稿相同的字段格式；不导入待测协议的参考模型。</td></tr>
<tr><td>有限委派与反馈迭代</td><td>每轮请求有范围的补丁；补丁失败或产生冲突时保留父草稿，将实际拒绝原因和上次补丁送入下一轮。</td></tr>
<tr><td>确定性准备与清理</td><td>准备错误特征和依赖上下文；清理重复补丁，将仅空白不同的引文定位回原文，记录改动。</td></tr>
<tr><td>修复经验回存</td><td>通过完整结构检查并减少诊断的问题可保存为建议案例；排除同协议与相同源文。案例不被宣称为已证明的协议事实。</td></tr></table>
<h2>修正了哪些过度限制</h2><ul>
<li>允许针对选定的未确认字段，用明确原文提出纠错；不再要求先取得人工“提取遗漏”分类才可以尝试。</li>
<li>允许把合法但填错的载荷引用换成正确引用；不再把“原值是已声明符号”当作必须保留它的理由。</li>
<li>明确区分诊断减少与有依据的待审修改；有价值的草稿纠正不必等于诊断数量立即下降。</li>
<li>首次补丁被拒绝后可以在原预算内纠正；相同无效补丁重复、范围耗尽或预算用尽仍会停止。</li></ul>
<h2>旧补丁的离线回放</h2><p>重放了 22 个留下完整失败补丁的记录，保留每项父草稿、修改前后补丁和清理记录，没有新增 DeepSeek 调用。</p>
<table><tr><th>阶段</th><th>通过数</th><th>含义</th></tr>
<tr><td>原补丁的类型与依据校验</td><td>0</td><td>这批记录原本就是被拒绝的补丁。</td></tr>
<tr><td>确定性清理后的同项校验</td><td>3</td><td>仅说明跨过格式或引文障碍。</td></tr>
<tr><td>随后通过当前完整结构及变更检查</td><td>3</td><td>仍是待审候选，不代表语义已正确或安全属性已证明。</td></tr></table>
<p>这三份候选均只改善引文或元数据，协议结构没有改变；它们不解决前面评审指出的原语替换和载荷错误。</p>
<p>本回放不能检验新增的案例提示和第二轮反馈效果，因为没有重新采样模型。新旧策略的真实修复率需要另做同输入对照。</p>
<h2>逐项回放记录</h2><table><tr><th>候选</th><th>原补丁</th><th>清理后</th><th>完整检查</th></tr>
<tr><td><span>denning_sacco-r01-S</span></td><td>review.correction.evidence</td><td>review.correction.evidence</td><td>未进入</td></tr>
<tr><td><span>denning_sacco-r03-S</span></td><td>review.correction.evidence</td><td>review.correction.evidence</td><td>未进入</td></tr>
<tr><td><span>example-r02-S</span></td><td>review.correction.evidence</td><td>review.correction.evidence</td><td>未进入</td></tr>
<tr><td><span>example-r03-S</span></td><td>review.correction.evidence</td><td>review.correction.evidence</td><td>未进入</td></tr>
<tr><td><span>kao_chow-r02-S</span></td><td>review.correction.evidence</td><td>review.correction.evidence</td><td>未进入</td></tr>
<tr><td><span>kao_chow-r03-S</span></td><td>review.correction.evidence</td><td>review.correction.evidence</td><td>未进入</td></tr>
<tr><td><span>kemtls-r01-S</span></td><td>review.correction.evidence</td><td>typed_patch_passed</td><td>True</td></tr>
<tr><td><span>naxos-r03-S</span></td><td>review.correction.schema</td><td>review.correction.schema</td><td>未进入</td></tr>
<tr><td><span>nspk-r03-S</span></td><td>review.correction.evidence</td><td>review.correction.evidence</td><td>未进入</td></tr>
<tr><td><span>nssk-r02-S</span></td><td>review.correction.behavior_removal</td><td>review.correction.behavior_removal</td><td>未进入</td></tr>
<tr><td><span>nssk-r03-S</span></td><td>review.correction.evidence</td><td>review.correction.evidence</td><td>未进入</td></tr>
<tr><td><span>otway_rees-r01-S</span></td><td>review.correction.evidence</td><td>review.correction.evidence</td><td>未进入</td></tr>
<tr><td><span>otway_rees-r03-S</span></td><td>review.correction.evidence</td><td>typed_patch_passed</td><td>True</td></tr>
<tr><td><span>splice_as-r01-S</span></td><td>review.correction.behavior_removal</td><td>review.correction.behavior_removal</td><td>未进入</td></tr>
<tr><td><span>splice_as-r02-S</span></td><td>review.correction.evidence</td><td>review.correction.evidence</td><td>未进入</td></tr>
<tr><td><span>splice_as-r03-S</span></td><td>review.correction.schema</td><td>review.correction.schema</td><td>未进入</td></tr>
<tr><td><span>ssh-r03-S</span></td><td>review.correction.evidence</td><td>typed_patch_passed</td><td>True</td></tr>
<tr><td><span>stubblebine-r01-S</span></td><td>review.correction.evidence</td><td>review.correction.evidence</td><td>未进入</td></tr>
<tr><td><span>stubblebine-r02-S</span></td><td>review.correction.evidence</td><td>review.correction.evidence</td><td>未进入</td></tr>
<tr><td><span>woo_lam-r01-S</span></td><td>review.correction.evidence</td><td>review.correction.evidence</td><td>未进入</td></tr>
<tr><td><span>woo_lam-r03-S</span></td><td>review.correction.evidence</td><td>review.correction.evidence</td><td>未进入</td></tr>
<tr><td><span>yahalom-r01-S</span></td><td>review.correction.evidence</td><td>review.correction.evidence</td><td>未进入</td></tr>
</table><h2>相关测试</h2><p>后端 85 个用例、前端 15 个用例通过。覆盖字段纠错、失败反馈重试、冲突回退、引文清理、案例回存、同协议排除和原预算约束。测试使用固定响应及本地 HTTP，不是实际模型修复率。</p><p><span>测试范围与实现文件摘要</span></p>
<h2>与论文的边界</h2><p>论文主要修复 SAPIC+ 模型，本次先用于自然语言解译后的结构草稿。当前契约不支持的通用对称加密、KEM、KDF 不能靠修复策略本身获得编译支持。论文的 ESM 是事件结构启发式，也不等于我们的双向迹对应或编译器正确性证明。</p>
<p><span>完整回放数据及原记录摘要</span> · <a href="../../../../development/requirement-auto-repair.md">新版策略说明</a> · <a href="../autosm18-deepseek-review-20261020/report.html.md">原实验评审报告</a></p>
