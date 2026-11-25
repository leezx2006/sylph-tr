"""Render an interpretation report including the separate post-hoc format check."""
import argparse
import html
import json
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run', type=Path, required=True)
    args = parser.parse_args(); root = args.run.resolve()
    read = lambda p: json.loads((root / p).read_text(encoding='utf-8'))
    summary, results, supplemental = read('summary.json'), read('results.json'), read('supplemental-formatting/results.json')
    budget = results['execution_budget']
    parts = ['''<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>结构有效性实验报告</title>
<style>body{margin:40px auto;max-width:1080px;padding:0 24px;color:#172b43;font:16px/1.85 system-ui,"Microsoft YaHei",sans-serif}h1{font-size:30px;line-height:1.4}h2{font-size:22px;margin-top:32px}.lead{background:#edf3f9;padding:18px 22px;border-left:4px solid #356a9b}table{width:100%;border-collapse:collapse;font-size:14px}th,td{text-align:left;padding:10px;border-bottom:1px solid #dce4ed;overflow-wrap:anywhere}th{background:#edf3f9}a{color:#175d95}code{font-size:13px;overflow-wrap:anywhere}p{overflow-wrap:anywhere}@media(max-width:600px){body{padding:0 14px;margin:24px auto}th,td{padding:7px;font-size:12px}}</style></head><body>
<h1>SYLPH-TR 结构有效性实验报告</h1><p>2026-10-18 · run01 · 冻结配对消融 + 真实模型先导实验</p>
<p class="lead"><strong>已有机制层面的正证据：源码约束检查能过滤本面板的语义故障，transcript 诊断修复能恢复指定缺陷。当前数据尚不足以支持“整个架构提高模型建模质量”。</strong>模型先导样本很小，直接代码还受到有限解析器和源码绑定规范的影响。</p>''']
    def paragraph(value): parts.append('<p>' + html.escape(value) + '</p>')
    def table(headers, rows):
        parts.append('<table><thead><tr>' + ''.join('<th>'+html.escape(str(v))+'</th>' for v in headers) + '</tr></thead><tbody>')
        for row in rows: parts.append('<tr>' + ''.join('<td>'+html.escape(str(v))+'</td>' for v in row) + '</tr>')
        parts.append('</tbody></table>')
    parts.append('<h2>1. 约束校验是否有用</h2>')
    table(['相同候选的校验条件','语义故障错误接纳','无害控制误拒绝','执行错误'],
          [[r['arm'],f"{r['false_accepts']}/{r['semantic_faults']}",f"{r['false_rejects']}/{r['controls']}",r['execution_errors']] for r in summary['guard_arms']])
    paragraph('72 个候选各经过 3 种校验条件，共 216 次配对判定；候选字节、源码和需求哈希保持相同。候选包括 52 个语义故障、16 个无害控制及 4 个语法负对照。弱校验只用于离线观测，没有进入生产接受流程。')
    paragraph(f"其中 {summary['dynamic_witnesses']['observed']}/{summary['dynamic_witnesses']['registered']} 个动态故障由原始动作计划解释器与实际目标代码解释器找到具体分歧，提供了校验器以外的执行证据。两个解释器仍共享有限解析器和项规范化器。性质弱化与额外限制采用已登记的干预标签，没有声称获得官方 Tamarin 反例。")
    paragraph('本面板中，完整 Lean 检查相对源码语义检查额外检出的故障数为 0。它的形式保证与经验检出收益应分开说明；本实验没有观察到该层额外的检出率增益。')
    parts.append('<h2>2. 同输入诊断修复是否有用</h2>')
    pairs = summary['repair_pairs']
    table(['初始输入类型','关闭修复：恢复数','开启修复：恢复数'],
          [[label,sum(r['off_restored'] is True for r in pairs if r['mutation'] in kinds),sum(r['on_restored'] is True for r in pairs if r['mutation'] in kinds)]
           for label,kinds in [('缺少/颠倒 transcript 组件（8 个）',{'missing_component','swapped_components'}),('缺少签名验证（4 个）',{'missing_verification'}),('无害控制（4 个）',{'clean'})]])
    paragraph('12 个有缺陷输入的恢复数从 0/12 增加到 8/12；4 个无害控制全部保留，没有退化。每对实验复用同一初始输入和需求环境。恢复要求编译与源码约束通过，并在 9 种登记调度中与原计划具体行为一致；这不是任意输入上的恢复证明。')
    parts.append('<h2>3. 真实模型生成：尚不能证明整体收益</h2>')
    model_rows = []
    for r in summary['model_arms']:
        checked = sum(x.get('oracle') is not None for x in results['rows'] if x['group']=='generation-evaluation'
                      and x['representation']==r['representation'] and x['repair_enabled']==r['repair'])
        trace = f"{r['concrete_match']}/{checked}；{r['registered']-checked} 份未进入" if checked else '未执行（解析未通过）'
        model_rows.append([r['representation']+(' + 同样本修复' if r['repair'] else ''),f"{r['responses']}/{r['registered']}",f"{r['kernel_passed']}/{r['registered']}",trace])
    table(['表示条件','返回候选','完整检查通过','具体迹：未见分歧/已执行'],model_rows)
    paragraph('共 8 次真实生成：直接代码 4 次、结构化动作计划 4 次，均返回候选。两组使用相同模型配置、任务和每次 120 秒上限，执行顺序预先打乱。修复开启组复用 4 份结构化输出，没有额外模型采样。请求模型为 gpt-5.6-sol、low 推理档位；执行端未提供可核实的模型版本身份，模型采样种子也未受控。')
    paragraph('结构化组的 3 次失败均涉及 lifecycle.terminal_state_output：模型在仍有 PendingChallenge 状态输出的步骤使用 terminate。现有 transcript 修复模板没有修复这类生命周期错误，因此真实生成中未观察到修复增益。')
    parts.append('<h2>4. 排版敏感性复核（事后补充，单独保留）</h2>')
    paragraph('直接代码原始失败为多行公式和行内首个 let 绑定不符合有限解析器格式。观察到此问题后，先登记统一转换规则，再对全部 4 份输出复核：只合并公式行、将首个 let 绑定另起一行，并断言词法 token 序列和单引号常量保持相同。未改协议操作、公式或需求，未追加模型生成，也未修改原始实验结果。')
    table(['样本','排版后可解析','具体迹未发现分歧','完整检查通过'],
          [[r['trial_id'],r.get('surface_available',False),r.get('oracle')=='no_divergence_observed',r['kernel_checked']] for r in supplemental['rows']])
    paragraph('排版复核后 4/4 在登记的具体调度中未发现迹分歧，但都被源码事件编译绑定检查拒绝。该检查要求局部计算及成功验证守卫与源操作满足规范绑定；这类拒绝不能直接解释为协议行为错误。有限具体迹一致也不能证明完整语义等价或安全。模型原始 1/4 对 0/4 的差异不能据此写成整体建模准确率提升。')
    parts.append('<h2>5. 结论边界与后续实验</h2>')
    paragraph('4 个案例均为此前已见的同一 SignedChallenge 家族变体，人工故障围绕现有机制构造；不是 4 个独立协议，也不是隐藏测试集。不对这些相关样本做显著性或泛化断言。')
    paragraph('下一轮应先审计排版与局部变量绑定对等价代码的影响，明确 terminate 的生命周期约束，再冻结多协议家族、未见任务与等预算基线。只有在独立数据上重复观察到生成质量、修复成功率或成本优势，才能支持整体架构贡献。不得为提高通过率而放宽语义义务。')
    paragraph('本轮官方 Tamarin 证明调用为 0：此前运行环境未通过硬内存隔离预检，未绕过该门槛。完整编译器正确性、自然语言保真和协议安全的结论标志均保持 false。')
    paragraph(f"正式运行耗时 {budget['elapsed_seconds']:.1f} 秒，真实模型主机调用 {budget['host_model_calls']}/8，观测 token {budget['observed_provider_tokens']:,}/160,000，用量缺失调用 {budget['usage_missing_host_calls']}，真实 Lean 查询 {results['lean_process_calls_observed']} 次。100 个冻结源码文件在运行期间保持一致；89 项相关实现测试通过。独立核对了 268 行 JSON/CSV/JSONL 的一致性及配对输入哈希。")
    paragraph('另有 1 次连通性探针返回合法 JSON，观测 8,265 token 超过其预设 4,000 上限；超额原样保留，未算入有效性样本。正式实验预算在观察其结果前另行冻结。观测 token 上限不是调用前可保证的计费上限。排版补充使用 0 次模型调用、0 次实际 Lean 查询。')
    parts.append('''<h2>可追溯证据</h2><p><a href="report.html">自动生成的完整逐项报告</a> · <a href="frozen-manifest.json">冻结登记</a> · <a href="results.json">主实验原始结果</a> · <a href="measurements.csv">逐行数据</a> · <a href="supplemental-formatting/frozen-manifest.json">排版补充登记</a> · <a href="supplemental-formatting/results.json">排版补充结果</a> · <a href="artifact-validation.json">证据一致性核对</a> · <a href="implementation-validation.xml">实现测试</a> · <a href="connectivity-preflight/result.json">连通性探针及超额记录</a> · <a href="evidence.zip">完整证据包</a></p></body></html>''')
    (root / 'analysis.html').write_text('\n'.join(parts),encoding='utf-8')
    print(root / 'analysis.html')


if __name__ == '__main__':
    main()
