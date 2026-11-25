# AutoSM 18：新版修复实验

<h1>AutoSM 18 × DeepSeek：修复机制对照实验</h1><p id="analysis-nav"><a href="analysis.html.md">最终分析报告</a> · <span>完整输入输出浏览页</span></p>
<p>同一批 54 份首次草稿，比较旧诊断修复与新版案例引导修复。所有新调用、补丁、失败反馈及修改前后草稿保留。结构变化和诊断减少分别统计，待审候选不直接记作语义正确。</p>
<p><span>实验注册</span> · <span>完整结果</span> · <span>模型输入输出索引</span> · <span>留空的人工审阅表</span></p>
<p>进度：finished_review_pending，完成 108/108 项。</p>
<table><tr><th>组别</th><th>已完成</th><th>有待审修改</th><th>协议结构有变化</th><th>模型调用</th></tr>
<tr><td>旧诊断修复</td><td>54</td><td>1</td><td>0</td><td>54</td></tr>
<tr><td>新版案例引导</td><td>54</td><td>15</td><td>7</td><td>134</td></tr>
</table><p>草稿整理对两组相同，不计为修复成果；不重新生成初稿，不导入参考协议模型或人工正确答案。每个样本独立案例库，本轮不评估跨样本回存的累积收益。</p>
<h2>逐项结果</h2><table><tr><th>输入</th><th>组别</th><th>停止原因</th><th>轮数 / 调用</th><th>结构变化</th><th>记录</th></tr>
<tr><td>denning_sacco-r01-S</td><td>case_guided</td><td>repeated_candidate_or_patch</td><td>3 / 3</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>denning_sacco-r01-S</td><td>diagnostic_only</td><td>patch_rejected</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>denning_sacco-r02-S</td><td>case_guided</td><td>repeated_candidate_or_patch</td><td>3 / 3</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>denning_sacco-r02-S</td><td>diagnostic_only</td><td>repair.new_conflict</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>denning_sacco-r03-S</td><td>case_guided</td><td>round_budget_exhausted</td><td>3 / 3</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>denning_sacco-r03-S</td><td>diagnostic_only</td><td>patch_rejected</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>edhoc-r01-S</td><td>case_guided</td><td>repeated_candidate_or_patch</td><td>2 / 2</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>edhoc-r01-S</td><td>diagnostic_only</td><td>patch_rejected</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>edhoc-r02-S</td><td>case_guided</td><td>round_budget_exhausted</td><td>3 / 3</td><td>True</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>edhoc-r02-S</td><td>diagnostic_only</td><td>patch_rejected</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>edhoc-r03-S</td><td>case_guided</td><td>repeated_candidate_or_patch</td><td>3 / 3</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>edhoc-r03-S</td><td>diagnostic_only</td><td>patch_rejected</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>example-r01-S</td><td>case_guided</td><td>repeated_candidate_or_patch</td><td>2 / 2</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>example-r01-S</td><td>diagnostic_only</td><td>human_review_required</td><td>0 / 0</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>example-r02-S</td><td>case_guided</td><td>repeated_candidate_or_patch</td><td>3 / 3</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>example-r02-S</td><td>diagnostic_only</td><td>repair.new_conflict</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>example-r03-S</td><td>case_guided</td><td>repeated_candidate_or_patch</td><td>3 / 3</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>example-r03-S</td><td>diagnostic_only</td><td>patch_rejected</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>kao_chow-r01-S</td><td>case_guided</td><td>repeated_candidate_or_patch</td><td>2 / 2</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>kao_chow-r01-S</td><td>diagnostic_only</td><td>patch_rejected</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>kao_chow-r02-S</td><td>case_guided</td><td>repeated_candidate_or_patch</td><td>3 / 3</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>kao_chow-r02-S</td><td>diagnostic_only</td><td>patch_rejected</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>kao_chow-r03-S</td><td>case_guided</td><td>repeated_candidate_or_patch</td><td>3 / 3</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>kao_chow-r03-S</td><td>diagnostic_only</td><td>patch_rejected</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>kemtls-r01-S</td><td>case_guided</td><td>repeated_candidate_or_patch</td><td>3 / 3</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>kemtls-r01-S</td><td>diagnostic_only</td><td>patch_rejected</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>kemtls-r02-S</td><td>case_guided</td><td>execution_failure</td><td>2 / 2</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>kemtls-r02-S</td><td>diagnostic_only</td><td>execution_failure</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>kemtls-r03-S</td><td>case_guided</td><td>repeated_candidate_or_patch</td><td>3 / 3</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>kemtls-r03-S</td><td>diagnostic_only</td><td>patch_rejected</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>lake-r01-S</td><td>case_guided</td><td>repeated_candidate_or_patch</td><td>2 / 2</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>lake-r01-S</td><td>diagnostic_only</td><td>repair.new_conflict</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>lake-r02-S</td><td>case_guided</td><td>repeated_candidate_or_patch</td><td>3 / 3</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>lake-r02-S</td><td>diagnostic_only</td><td>patch_rejected</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>lake-r03-S</td><td>case_guided</td><td>repeated_candidate_or_patch</td><td>2 / 2</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>lake-r03-S</td><td>diagnostic_only</td><td>repair.no_progress</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>naxos-r01-S</td><td>case_guided</td><td>repeated_candidate_or_patch</td><td>2 / 2</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>naxos-r01-S</td><td>diagnostic_only</td><td>patch_rejected</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>naxos-r02-S</td><td>case_guided</td><td>repeated_candidate_or_patch</td><td>2 / 2</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>naxos-r02-S</td><td>diagnostic_only</td><td>patch_rejected</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>naxos-r03-S</td><td>case_guided</td><td>execution_failure</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>naxos-r03-S</td><td>diagnostic_only</td><td>execution_failure</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>nspk-r01-S</td><td>case_guided</td><td>repeated_candidate_or_patch</td><td>3 / 3</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>nspk-r01-S</td><td>diagnostic_only</td><td>patch_rejected</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>nspk-r02-S</td><td>case_guided</td><td>round_budget_exhausted</td><td>3 / 3</td><td>True</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>nspk-r02-S</td><td>diagnostic_only</td><td>patch_rejected</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>nspk-r03-S</td><td>case_guided</td><td>round_budget_exhausted</td><td>3 / 3</td><td>True</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>nspk-r03-S</td><td>diagnostic_only</td><td>patch_rejected</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>nssk-r01-S</td><td>case_guided</td><td>repeated_candidate_or_patch</td><td>2 / 2</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>nssk-r01-S</td><td>diagnostic_only</td><td>repair.new_conflict</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>nssk-r02-S</td><td>case_guided</td><td>round_budget_exhausted</td><td>3 / 3</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>nssk-r02-S</td><td>diagnostic_only</td><td>patch_rejected</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>nssk-r03-S</td><td>case_guided</td><td>round_budget_exhausted</td><td>3 / 3</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>nssk-r03-S</td><td>diagnostic_only</td><td>patch_rejected</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>otway_rees-r01-S</td><td>case_guided</td><td>human_review_required</td><td>3 / 3</td><td>True</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>otway_rees-r01-S</td><td>diagnostic_only</td><td>patch_rejected</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>otway_rees-r02-S</td><td>case_guided</td><td>repeated_candidate_or_patch</td><td>2 / 2</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>otway_rees-r02-S</td><td>diagnostic_only</td><td>repeated_candidate_or_patch</td><td>2 / 2</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>otway_rees-r03-S</td><td>case_guided</td><td>execution_failure</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>otway_rees-r03-S</td><td>diagnostic_only</td><td>execution_failure</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>sigfox-r01-S</td><td>case_guided</td><td>execution_failure</td><td>2 / 2</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>sigfox-r01-S</td><td>diagnostic_only</td><td>repair.new_conflict</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>sigfox-r02-S</td><td>case_guided</td><td>round_budget_exhausted</td><td>3 / 3</td><td>True</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>sigfox-r02-S</td><td>diagnostic_only</td><td>repair.new_conflict</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>sigfox-r03-S</td><td>case_guided</td><td>repeated_candidate_or_patch</td><td>2 / 2</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>sigfox-r03-S</td><td>diagnostic_only</td><td>patch_rejected</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>splice_as-r01-S</td><td>case_guided</td><td>round_budget_exhausted</td><td>3 / 3</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>splice_as-r01-S</td><td>diagnostic_only</td><td>patch_rejected</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>splice_as-r02-S</td><td>case_guided</td><td>round_budget_exhausted</td><td>3 / 3</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>splice_as-r02-S</td><td>diagnostic_only</td><td>patch_rejected</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>splice_as-r03-S</td><td>case_guided</td><td>repeated_candidate_or_patch</td><td>2 / 2</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>splice_as-r03-S</td><td>diagnostic_only</td><td>patch_rejected</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>ssh-r01-S</td><td>case_guided</td><td>repeated_candidate_or_patch</td><td>2 / 2</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>ssh-r01-S</td><td>diagnostic_only</td><td>patch_rejected</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>ssh-r02-S</td><td>case_guided</td><td>round_budget_exhausted</td><td>3 / 3</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>ssh-r02-S</td><td>diagnostic_only</td><td>patch_rejected</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>ssh-r03-S</td><td>case_guided</td><td>round_budget_exhausted</td><td>3 / 3</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>ssh-r03-S</td><td>diagnostic_only</td><td>patch_rejected</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>stubblebine-r01-S</td><td>case_guided</td><td>repeated_candidate_or_patch</td><td>3 / 3</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>stubblebine-r01-S</td><td>diagnostic_only</td><td>patch_rejected</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>stubblebine-r02-S</td><td>case_guided</td><td>repeated_candidate_or_patch</td><td>3 / 3</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>stubblebine-r02-S</td><td>diagnostic_only</td><td>patch_rejected</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>stubblebine-r03-S</td><td>case_guided</td><td>execution_failure</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>stubblebine-r03-S</td><td>diagnostic_only</td><td>execution_failure</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>toy-r01-S</td><td>case_guided</td><td>repeated_candidate_or_patch</td><td>3 / 3</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>toy-r01-S</td><td>diagnostic_only</td><td>patch_rejected</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>toy-r02-S</td><td>case_guided</td><td>repeated_candidate_or_patch</td><td>2 / 2</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>toy-r02-S</td><td>diagnostic_only</td><td>patch_rejected</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>toy-r03-S</td><td>case_guided</td><td>repeated_candidate_or_patch</td><td>3 / 3</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>toy-r03-S</td><td>diagnostic_only</td><td>patch_rejected</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>woo_lam-r01-S</td><td>case_guided</td><td>round_budget_exhausted</td><td>3 / 3</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>woo_lam-r01-S</td><td>diagnostic_only</td><td>repair.new_conflict</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>woo_lam-r02-S</td><td>case_guided</td><td>repeated_candidate_or_patch</td><td>2 / 2</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>woo_lam-r02-S</td><td>diagnostic_only</td><td>patch_rejected</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>woo_lam-r03-S</td><td>case_guided</td><td>execution_failure</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>woo_lam-r03-S</td><td>diagnostic_only</td><td>execution_failure</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>x509_1-r01-S</td><td>case_guided</td><td>round_budget_exhausted</td><td>3 / 3</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>x509_1-r01-S</td><td>diagnostic_only</td><td>repair.new_conflict</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>x509_1-r02-S</td><td>case_guided</td><td>execution_failure</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>x509_1-r02-S</td><td>diagnostic_only</td><td>execution_failure</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>x509_1-r03-S</td><td>case_guided</td><td>round_budget_exhausted</td><td>3 / 3</td><td>True</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>x509_1-r03-S</td><td>diagnostic_only</td><td>patch_rejected</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>yahalom-r01-S</td><td>case_guided</td><td>repeated_candidate_or_patch</td><td>2 / 2</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>yahalom-r01-S</td><td>diagnostic_only</td><td>patch_rejected</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>yahalom-r02-S</td><td>case_guided</td><td>repeated_candidate_or_patch</td><td>2 / 2</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>yahalom-r02-S</td><td>diagnostic_only</td><td>patch_rejected</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>yahalom-r03-S</td><td>case_guided</td><td>round_budget_exhausted</td><td>3 / 3</td><td>True</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
<tr><td>yahalom-r03-S</td><td>diagnostic_only</td><td>patch_rejected</td><td>1 / 1</td><td>False</td><td><span>结果</span> · <span>最终草稿</span> · <span>修改对照</span></td></tr>
</table><details><summary>执行状态</summary><pre>{
  "status": "finished_review_pending",
  "started_utc": "2026-10-20T05:51:14.117863+00:00",
  "completed_tasks": 108,
  "registered_tasks": 108,
  "proof_calls": 0,
  "source_snapshot_unchanged": true,
  "elapsed_seconds": 1003.1,
  "finished_utc": "2026-10-20T06:07:57.139232+00:00",
  "actual_usage": {
    "provider_attempts": 188,
    "observed_tokens": 7971179,
    "missing_usage": 13,
    "returned_models": {
      "deepseek-flash": 175,
      "None": 13
    }
  }
}</pre></details>
<p>人工确认、独立忠实性评审与正式验证结果继续留空。本轮不自动将待审草稿送入证明流程。</p>
