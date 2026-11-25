"""Read-only forensic preparation for an AI review of retained extraction outputs.

Recovered JSON prefixes are review material only. They never replace original
responses, production verdicts, user confirmations, or fidelity certificates.
"""
from __future__ import annotations

import argparse
from collections import Counter
from copy import deepcopy
import hashlib
import html
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
RUN = ROOT / 'artifacts/autosm18-deepseek-project-20261019-run02'
LABELS = {'participants':'参与者','cryptography':'密码操作','initial_trust':'初始知识与信任',
          'interaction':'交互过程','state_and_threat':'状态与威胁','goals':'功能与安全目标'}


def load(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding='utf-8')


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def strip_quotes(value):
    if isinstance(value, dict):
        return {key:strip_quotes(item) for key,item in value.items() if key != 'source_quotes'}
    if isinstance(value,list):
        return [strip_quotes(item) for item in value]
    return value


def recover(text):
    error = None
    try:
        parsed = json.loads(text)
        return parsed, 'strict_json', None, ''
    except json.JSONDecodeError as exc:
        error = str(exc)
    try:
        parsed, end = json.JSONDecoder().raw_decode(text)
        return parsed, 'complete_prefix_only_not_valid_response', error, text[end:]
    except json.JSONDecodeError:
        marker = re.search(r'"semantic_plan"\s*:\s*', text)
        if marker:
            try:
                plan, end = json.JSONDecoder().raw_decode(text[marker.end():])
                return {'semantic_plan':plan}, 'complete_plan_subtree_of_truncated_response', error, text[marker.end()+end:]
            except json.JSONDecodeError:
                pass
    return {}, 'unavailable', error, text


def prepare(output):
    output.mkdir(parents=True, exist_ok=False)
    entries = []
    for path in sorted((RUN/'trials').glob('*-S/draft-initial.json')):
        trial_id = path.parent.name
        initial, final = load(path), load(path.with_name('draft-final.json'))
        identity = initial['extraction']['model_call_identity']
        response_path = next((RUN/'backend/model-calls'/identity).glob('*/response.json'))
        response = load(response_path)
        choice = response['choices'][0]
        text = choice['message']['content']
        proposal, mode, error, suffix = recover(text)
        plan = proposal.get('semantic_plan', {})
        cid = trial_id.rsplit('-r',1)[0]
        source_path = RUN/'prepared-inputs'/(cid+'.txt')
        entry = dict(trial_id=trial_id,case_id=cid,repeat=int(trial_id.rsplit('-r',1)[1][:2]),
            original_production_status=initial['status'], final_production_status=final['status'],
            response_path=response_path.relative_to(ROOT).as_posix(),response_sha256=digest(response_path),
            source_path=source_path.relative_to(ROOT).as_posix(),source_sha256=digest(source_path),
            finish_reason=choice.get('finish_reason'),completion_tokens=response.get('usage',{}).get('completion_tokens'),
            parse_mode=mode,json_error=error,trailing_text=suffix,
            proposal=proposal,plan=plan,
            plan_changes_published=initial.get('semantic_plan') != final.get('semantic_plan'),
            initial_draft_sha256=initial.get('draft_sha256'),final_draft_sha256=final.get('draft_sha256'))
        save(output/'evidence'/trial_id/'forensic-plan.json',dict(
            authority='review_only_not_accepted_or_repaired_input',parse_mode=mode,
            original_response_sha256=digest(response_path),semantic_plan=plan))
        save(output/'evidence'/trial_id/'response-shape.json',{k:v for k,v in entry.items() if k not in {'plan','proposal'}})
        entries.append(entry)
    save(output/'review-evidence.json',entries)
    for cid in sorted({e['case_id'] for e in entries}):
        source = (RUN/'prepared-inputs'/(cid+'.txt')).read_text(encoding='utf-8')
        lines = ['SOURCE',source]
        for entry in (e for e in entries if e['case_id']==cid):
            lines += [entry['trial_id']+' '+entry['parse_mode'],json.dumps(strip_quotes(entry['proposal']),ensure_ascii=False)]
        target=output/'reading-views'/(cid+'.txt');target.parent.mkdir(parents=True,exist_ok=True)
        target.write_text('\n\n'.join(lines),encoding='utf-8')
    summary=dict(candidates=len(entries),parse_modes=dict(Counter(e['parse_mode'] for e in entries)),
        finish_reasons=dict(Counter(e['finish_reason'] for e in entries)),
        published_plan_changes=sum(e['plan_changes_published'] for e in entries),
        new_model_calls=0,original_results_modified=False)
    save(output/'preparation-summary.json',summary)
    print(json.dumps(summary,ensure_ascii=False))


def render(output):
    entries=load(output/'review-evidence.json')
    annotations=load(output/'annotations.json')
    template=load(RUN/'review-template.json')
    completed=deepcopy(template)
    completed.update(authority='AI review notes only; no backend confirmation or independent human fidelity certificate',
                     reviewed_by='Codex（AI评阅，2026-10-20）', independent_reviewer=None)
    verdicts=[]
    for row in completed['entries']:
        e=next(x for x in entries if x['trial_id']==row['trial_id'])
        a=annotations[e['case_id']]
        row['requirement_decision']='AI建议修订后再确认'
        row['requirement_notes']=a['assessment']+'；格式：'+e['parse_mode']
        for section in LABELS:
            row['section_reviews'][section].update(decision=a['sections'][section]['decision'],
                notes=a['sections'][section]['notes'],correction=a['sections'][section].get('correction',''))
        row['independent_fidelity_decision']=None
        row['independent_fidelity_notes']='本次为 AI 评阅，不能替代另行安排的独立评审。'
        verdicts.append(dict(trial_id=e['trial_id'],case_id=e['case_id'],repeat=e['repeat'],
            production_status=e['original_production_status'],parse_mode=e['parse_mode'],
            finish_reason=e['finish_reason'],assessment=a['assessment'],
            sections=deepcopy(a['sections']),findings=[f for f in a['findings'] if e['repeat'] in f.get('repeats',[1,2,3])]))
    save(output/'review-completed.json',completed)
    save(output/'candidate-reviews.json',verdicts)
    esc=lambda value:html.escape(str(value))
    summary=load(output/'preparation-summary.json')
    structural=load(output/'checks.json')['summary']
    shapes=load(output/'schema-shape-checks.json')
    text=['<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>DeepSeek 六类提取评阅</title>',
        '<style>body{max-width:1200px;margin:32px auto;padding:20px;font:16px/1.8 system-ui;color:#203047}table{border-collapse:collapse;width:100%;margin:20px 0}td,th{border:1px solid #ccd7e3;padding:10px;text-align:left;vertical-align:top}th{background:#eaf0f8}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f3f6fa;padding:16px}details{border:1px solid #ced8e0;padding:12px;margin:14px 0}.note{background:#fff1da;padding:18px}blockquote{border-left:3px solid #779bbb;padding-left:12px;margin-left:0}a{color:#17588e}</style>',
        '<h1>DeepSeek 六类需求提取：逐协议 AI 评阅</h1>',
        '<p>2026-10-20 · 对照保存的 AutoSM 原文与 54 份首次提取；不重新调用模型、不修改原始实验结果。</p>',
        '<p class="note">本次评阅区分文本理解、结构化表达、输出封装与原文缺失。格式失败的响应只提取完整 JSON 前缀或完整 semantic_plan 子树用于取证；它们仍是原来的失败样本。本次不是用户确认或独立人工忠实性证书。</p>',
        '<p><a href="review-completed.json">填写了 AI 意见的审阅表 JSON</a> · <a href="candidate-reviews.json">54 份逐项评阅</a> · <a href="review-evidence.json">取证数据</a> · <a href="checks.json">可复核检查</a> · <a href="witness-checks.json">28 项字段复核</a></p>',
        '<h2>总体判断</h2><p>'+esc(annotations['_overall'])+'</p>',
        '<p class="note">设计自查：Example 的 394 字符原文对应约 39443 字符的完整请求，主要负担来自结构契约与指令。接口偏窄、模型错误和输出预算限制需分别归因。此前“契约迫使模型改写”的措辞过强，已修正；没有控制实验支持该因果断言。详见 <a href="design-self-audit.json">设计自查记录</a>。</p>' if (output/'design-self-audit.json').exists() else '',
        '<table><tr><th>六类</th><th>总体判断</th></tr>'+''.join('<tr><td>'+label+'</td><td>'+note+'</td></tr>' for label,note in [
            ('参与者','主角色识别较好；简化主角色检查 54/54，LAK06 的后端部署边界仍需澄清。'),
            ('密码操作','最主要的薄弱点：密文、签名覆盖、KDF 和密钥绑定缺失，部分候选替换了原语。'),
            ('初始知识与信任','常见长期共享密钥持有者较稳定；公钥身份、来源和信任策略经常混在类型或澄清问题里。'),
            ('交互过程','简化主干消息方向 54/54；此指标不检查密文内容、可选分支或接收值绑定。'),
            ('状态与威胁','能够识别部分真实冲突，但生命周期、时间窗口、更新分支与复用状态不完整。'),
            ('功能与安全目标','有遗漏，也有把认证自动选成注入一致性或降成可执行性的情况；应先保留高层意图再审定强度。')])+'</table>',
        '<h2>输出与可复核计数</h2><table><tr><th>检查</th><th>结果</th><th>含义</th></tr>'+''.join('<tr><td>'+label+'</td><td>'+str(value)+'</td><td>'+note+'</td></tr>' for label,value,note in [
            ('完整合法 JSON',30,'54 次首次提取中 30 次；不等于语义准入。'),
            ('原始合法 JSON 且 wire schema 形状通过',sum(r['original_strict_json'] and r['forensic_object_shape_passed'] for r in shapes),'只检查实际发送的结构约束，不证明原文忠实性。'),
            ('完整前缀之后仍有尾部字段',22,'原有生产结果保持失败；仅只读检查已输出的计划。'),
            ('输出长度截断',2,'均为 EDHOC，completion_tokens=4500；完整计划子树已输出，后面的内容未完成。'),
            ('含 encryptions 声明的候选',structural['encryption_relation_present'],'54 份取证计划中为 0；并非所有输入都需要非对称加密，但多个明确需要的任务也没有声明。'),
            ('含同引用 compare 的候选',structural['candidates_with_same_ref_comparisons'],'绑定诊断，不能当作已执行漏洞。'),
            ('含 input_ref=output_ref 的 hash 候选',structural['candidates_with_self_referential_hashes'],'SSH r2 与 EDHOC r1/r3；原样保留。'),
            ('行内原文引用次数',structural['inline_quotes'],'包含重复引用，不是独立事实数。'),
            ('非逐字的引用次数',structural['inline_quotes_not_exact'],'214 次仅空白不同，其余 8 次可由源文行尾反斜线解释；不能归为编造。')])+'</table>',
        '<p>主角色/方向的检查口径是本次评阅根据原文列出的事后描述性口径，排除了密码内容、可选/错误路径和 LAK06 后端角色，Otway–Rees 按消息表记录方向并另外标出冲突。它不是完整准确率或预注册盲测结果。</p>',
        '<p>代码侧限制可对照 <a href="../autosm18-deepseek-project-20261019-run02/source-snapshot/src/sylph_tr/requirements/requirement_semantic_plan.py">冻结的 requirement_semantic_plan.py</a>：encryption 的说明明确为 Experimental asymmetric encryption relation；DH、MAC 等另有各自关系，不能混作等价替代。</p>',
        '<p>修复阶段没有发布对 semantic_plan 的修改，因此本次首次提取中的语义问题也没有被修复后结果消除。27 次修复尝试不作为新的独立提取样本评分。</p>',
        '<details><summary>只读取证准备记录</summary><pre>'+esc(json.dumps(summary,ensure_ascii=False,indent=2))+'</pre></details>',
        '<h2>18 项概览</h2><table><tr><th>协议</th><th>评阅结论</th><th>主要发现</th></tr>']
    for cid,a in annotations.items():
        if cid.startswith('_'):continue
        text.append('<tr><td><a href="#'+cid+'">'+esc(cid)+'</a></td><td>'+esc(a['assessment'])+'</td><td>'+esc('；'.join(f['title'] for f in a['findings']))+'</td></tr>')
    text.append('</table>')
    for cid,a in annotations.items():
        if cid.startswith('_'):continue
        text+=['<h2 id="'+cid+'">'+esc(cid)+'</h2><p>'+esc(a['assessment'])+'</p>',
               '<p><a href="../autosm18-deepseek-project-20261019-run02/prepared-inputs/'+cid+'.txt">对应原文</a> · <a href="reading-views/'+cid+'.txt">原文与三次候选的紧凑对照</a></p>',
               '<table><tr><th>六类</th><th>判断</th><th>意见</th></tr>']
        for section,label in LABELS.items():
            info=a['sections'][section]
            text.append('<tr><td>'+label+'</td><td>'+esc(info['decision'])+'</td><td>'+esc(info['notes'])+'</td></tr>')
        text.append('</table>')
        for finding in a['findings']:
            text+=['<h3>'+esc(finding['title'])+'</h3><p>'+esc(finding['explanation'])+'</p>',
                   '<blockquote>原文：'+esc(finding['source_quote'])+'</blockquote>',
                   '<p>对应输出：<code>'+esc(finding['output_path'])+'</code>；重复 '+esc(finding.get('repeats',[1,2,3]))+'</p>']
        for entry in (e for e in entries if e['case_id']==cid):
            trial=entry['trial_id'];path=entry['response_path']
            text+=['<details><summary>'+esc(trial)+' · '+esc(entry['parse_mode'])+'</summary>',
                   '<p><a href="../../'+path+'">原始提供方响应</a> · <a href="evidence/'+trial+'/forensic-plan.json">仅供评阅的完整计划</a></p>',
                   '<pre>'+esc(json.dumps({k:entry[k] for k in ('finish_reason','completion_tokens','json_error','trailing_text')},ensure_ascii=False,indent=2))+'</pre></details>']
    text+=['<h2>实施建议</h2><ol>'+''.join('<li>'+esc(x)+'</li>' for x in annotations['_recommendations'])+'</ol>',
           '<p>未给出统一“准确率”：目前没有完整、独立标注的逐事实真值集。表中意见基于原文与候选的定性核对；记录的字段空缺、结构形状与引用字符串检查可单独复核。</p></html>']
    destination = 'technical-review.html' if (output/'reader-review.json').exists() else 'report.html'
    (output/destination).write_text('\n'.join(text),encoding='utf-8')
    if (output/'reader-review.json').exists():
        from review_autosm18_reader import render_reader_review
        render_reader_review(output)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command',choices=['prepare','render'])
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    (prepare if args.command=='prepare' else render)(args.output.resolve())
