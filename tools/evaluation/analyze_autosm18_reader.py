"""Describe retained AutoSM extraction results without treating admission as comprehension."""
from __future__ import annotations

from collections import Counter
import hashlib
import html
import json
from pathlib import Path
import statistics

ROOT = Path(__file__).resolve().parents[2]


def read(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def build_analysis(output, entries, contexts):
    by_trial = {e['trial_id']: e for e in entries}
    annotations = read(output / 'annotations.json')
    events = []

    def event(trial, category, path, actual, expected, quote):
        entry = by_trial[trial]
        source = (ROOT / entry['source_path']).read_bytes().decode('utf-8')
        assert quote in source, (trial, quote)
        events.append(dict(trial_id=trial, case_id=entry['case_id'], category=category,
                           output_path=path, observed=actual, expected=expected, source_quote=quote,
                           source_path=entry['source_path'], response_path=entry['response_path']))

    for cid, repeats in [('denning_sacco', [1, 3]), ('yahalom', [2, 3]), ('stubblebine', [1, 2, 3])]:
        for repeat in repeats:
            trial = f'{cid}-r{repeat:02d}-S'
            auths = [a for a in by_trial[trial]['plan']['authentications'] if a.get('kind') == 'mac']
            assert auths
            quote = (annotations[cid]['findings'][0]['source_quote'] if cid != 'yahalom'
                     else annotations[cid]['findings'][1]['source_quote'])
            event(trial, '原语不一致', 'authentications[*].kind',
                  [a['authentication_id'] + ':mac' for a in auths], '保留原文的对称加密', quote)
    for repeat in (1, 2, 3):
        trial = f'splice_as-r{repeat:02d}-S'
        auths = [a for a in by_trial[trial]['plan']['authentications'] if a.get('producer_role') == 'S']
        assert auths and all(a['kind'] == 'signature' for a in auths)
        event(trial, '原语不一致', 'authentications[producer_role=S].kind', 'signature',
              '最终回包按 PKc 公钥加密', annotations['splice_as']['findings'][0]['source_quote'])
    trial = 'kemtls-r01-S'
    exchanges = by_trial[trial]['plan']['dh_exchanges']
    assert len(exchanges) == 2
    event(trial, '原语不一致', 'dh_exchanges', exchanges, '保留两次 KEM 操作，不写成 DH 交换',
          annotations['kemtls']['findings'][0]['source_quote'])

    trial = 'example-r02-S'
    fields = by_trial[trial]['plan']['messages'][1]['fields']
    assert fields == ['k']
    event(trial, '载荷或组合不一致', 'messages[1].fields', fields, 'h(k)',
          annotations['example']['findings'][1]['source_quote'])
    for repeat in (1, 2):
        trial = f'yahalom-r{repeat:02d}-S'
        plan = by_trial[trial]['plan']
        payload = plan['messages'][1]['fields'][1]
        transcript = next(t for t in plan['transcripts'] if t['transcript_id'] == payload)
        assert transcript['components'] == ['A', 'Kab']
        event(trial, '载荷或组合不一致', 'messages[1].fields -> transcripts.components',
              transcript['components'], ['A', 'Na', 'Nb'], annotations['yahalom']['findings'][0]['source_quote'])
    trial = 'sigfox-r01-S'
    transcript = next(t for t in by_trial[trial]['plan']['transcripts'] if t['transcript_id'] == 'mess')
    assert transcript['components'] == ['pkA', 'na']
    event(trial, '载荷或组合不一致', 'transcripts[mess]; authentications.message_ref',
          transcript['components'], 'mess 为加密结果，签名覆盖该密文',
          'B receives the asymmetrically encrypted message with a signature')
    for repeat in (1, 2, 3):
        trial = f'x509_1-r{repeat:02d}-S'
        transcript = next(t for t in by_trial[trial]['plan']['transcripts'] if t['transcript_id'] == 'SignedPayload')
        assert transcript['components'][-1] == 'encData'
        event(trial, '载荷或组合不一致', 'transcripts[SignedPayload].components[-1]', 'encData',
              'Bp[encData]', annotations['x509_1']['findings'][0]['source_quote'])
    trial = 'ssh-r03-S'
    plan = by_trial[trial]['plan']
    assert plan['authentications'][0]['message_ref'] == 'ExchangeHashInput'
    assert plan['hash_bindings'][0]['output_ref'] == 'H'
    event(trial, '载荷或组合不一致', 'authentications[0].message_ref', 'ExchangeHashInput', 'H',
          'and signature s on H with its private host key.')
    for repeat in (1, 2):
        trial = f'naxos-r{repeat:02d}-S'
        fields = [m['fields'] for m in by_trial[trial]['plan']['messages']]
        assert fields == [['h1_eskI_lkI'], ['h1_eskR_lkR']]
        event(trial, '载荷或组合不一致', 'messages[*].fields', fields,
              ['g^h1(eskI,lkI)', 'g^h1(eskR,lkR)'], annotations['naxos']['findings'][0]['source_quote'])
    trial = 'stubblebine-r01-S'
    plan = by_trial[trial]['plan']
    auth = next(a for a in plan['authentications'] if a['authentication_id'] == 'AliceToBobTicketMac')
    key = next(k for k in plan['shared_keys'] if k['key_id'] == 'Kbs')
    assert auth['producer_role'] == 'A' and auth['shared_key_id'] == 'Kbs' and set(key['owners']) == {'B', 'S'}
    event(trial, '生成者与持钥关系不一致', 'authentications[AliceToBobTicketMac].producer_role',
          dict(producer='A', key='Kbs', owners=key['owners']), 'S 生成票据，A 转发原票据',
          'A -> B: {A, Kab, Tb}Kbs, {Nb}Kab')

    counts = Counter(e['category'] for e in events)
    category_rows = []
    for category, count in counts.items():
        selected = [e for e in events if e['category'] == category]
        category_rows.append(dict(category=category, candidate_count=count,
            protocol_count=len({e['case_id'] for e in selected}),
            trial_ids=[e['trial_id'] for e in selected]))
    assert len({e['trial_id'] for e in events if e['category'] == '原语不一致'}) == 11

    context_map = {c['trial_id']: c for c in contexts}
    question_counts = {trial:sum(len(a['complete_items']) for a in c['question_arrays'])
                       for trial,c in context_map.items()}
    per_protocol = []
    model_names, settings = Counter(), Counter()
    token_usage = Counter()
    request_evidence = []
    for cid in annotations:
        if cid.startswith('_'):
            continue
        selected = sorted([e for e in entries if e['case_id'] == cid], key=lambda e:e['repeat'])
        fingerprints = []
        for entry in selected:
            response_path = ROOT / entry['response_path']
            response = read(response_path)
            request = read(response_path.with_name('request.json'))
            fingerprint = hashlib.sha256(json.dumps(request, ensure_ascii=False, sort_keys=True,
                separators=(',', ':')).encode('utf-8')).hexdigest()
            fingerprints.append(fingerprint)
            model_names[response.get('model')] += 1
            settings[(request.get('model'), request.get('temperature'), request.get('max_tokens'))] += 1
            for key in ('prompt_tokens', 'completion_tokens', 'total_tokens'):
                token_usage[key] += response.get('usage', {}).get(key, 0)
            request_evidence.append(dict(trial_id=entry['trial_id'],
                path=response_path.with_name('request.json').relative_to(ROOT).as_posix(),
                sha256=hashlib.sha256(response_path.with_name('request.json').read_bytes()).hexdigest(),
                normalized_body_sha256=fingerprint))
        per_protocol.append(dict(case_id=cid, complete_questions=[question_counts[e['trial_id']] for e in selected],
                                  identical_requests_across_repeats=len(set(fingerprints)) == 1))
    shapes = read(output / 'schema-shape-checks.json')
    summary = read(output / 'checks.json')['summary']
    values = list(question_counts.values())
    result = dict(
        date='2026-10-20', type='retrospective_AI_protocol_reader_analysis',
        scope=dict(protocols=18, first_responses=54, repeats_per_protocol=3, repaired_outputs_counted_as_new_samples=False),
        conclusion='流程和主要操作的阅读能力有明显价值；文字理解转成忠实结构的可靠性不足，且部分候选有实际语义偏差。优先改善事实保留和结构一致性。',
        measurements=dict(main_role_matches=summary['main_roles_match'], main_flow_matches=summary['main_message_directions_match'],
            strict_json=sum(e['parse_mode'] == 'strict_json' for e in entries),
            strict_json_and_schema_shape=sum(s['original_strict_json'] and s['forensic_object_shape_passed'] for s in shapes),
            extra_tail=sum(e['parse_mode'] == 'complete_prefix_only_not_valid_response' for e in entries),
            truncated=sum(e['finish_reason'] == 'length' for e in entries),
            complete_clarification_items=sum(values), mean_complete_clarification_items=statistics.mean(values),
            median_complete_clarification_items=statistics.median(values),
            complete_clarification_range=[min(values), max(values)],
            known_mismatch_candidate_union=len({e['trial_id'] for e in events}),
            known_mismatch_category_occurrences=len(events),
            initial_response_token_usage=dict(token_usage),
            identical_request_protocols=sum(p['identical_requests_across_repeats'] for p in per_protocol)),
        returned_models=dict(model_names),
        request_settings=[dict(model=m, temperature=t, max_tokens=n, responses=count) for (m,t,n),count in settings.items()],
        category_counts=category_rows, mismatch_events=events, per_protocol=per_protocol,
        measurement_notes=[
            '错误表只统计本轮已逐项核实的指定不一致，按“候选×类别”计数；类别可重叠，不是完整错误率，其余候选也不据此判为全部正确。',
            '443 条是可完整读取的澄清项，包含真实问题和表示问题；截断中的未完成项不计入，也没有把每个问题都判成无效。',
            '54/54 的角色和方向只覆盖主干，按既有事后检查口径统计；不能代表完整协议忠实性。',
            '已识别事实放在问题文字中，仍是理解证据；若与结构冲突，应分别评价文字理解和候选表示。',
        ],
        interpretation=[
            dict(topic='为什么看起来丢失很多', evidence='Example、NSPK、Toy、SSH、Stubblebine 的文字说明含有结构字段缺少的事实。',
                 inference='不少信息停留在澄清文字，主要表现为表达通道之间的不一致；整份响应的信息损失小于只看 semantic_plan 时的印象。',
                 action='已确定事实直接记为操作、公式和依赖；只把确实未定的分支留成问题。'),
            dict(topic='哪里确实写错了', evidence='11 份候选出现已核实的原语不一致，另外有载荷、签名覆盖及票据生成者问题。',
                 inference='只降低准入要求不会自动修好这些字段。文字知道原机制，也可能在选择结构类别时填错。',
                 action='逐项保持原有原语、密钥、载荷和生成/转发关系，不用另一种原语凑接口。'),
            dict(topic='项目设计是否增加了负担', evidence='抽取契约含编译与审阅字段；54 份响应有 443 条完整澄清项；接口缺少通用对称加密、KEM、KDF。',
                 inference='任务与接口耦合是有证据支持的改进方向；目前没有控制实验能把每次错误分配给模型、提示词或接口。',
                 action='事实层允许保留原操作与符号表达式；编译支持情况在下一步说明，命名自动整理。'),
            dict(topic='重复运行能否自然解决', evidence='18 个协议的三次实际请求正文各自相同，温度均为 0；候选仍有不同字段选择。',
                 inference='“第三次较好”是重复间差异，没有收到前次纠正，不是学习或修复成功。Stubblebine/SPLICE 的同类错误三次仍在，单纯重试也没有解决。',
                 action='使用多次输出检查稳定性，但按忠实性选取或修订，不默认最后一次最好。'),
        ],
        repeat_observations=[
            dict(case_id='naxos', observation='r1/r2 只在发送字段写 h1，r3 写完整 g^h1；应认可 r3 的语义更接近原文。'),
            dict(case_id='kemtls', observation='r1 把 KEM 放入 DH，r2/r3 未这样替换；说明结构选择不稳定。'),
            dict(case_id='denning_sacco', observation='r1/r3 有 MAC 替换，r2 没有；不能把第三次当成逐步收敛。'),
            dict(case_id='stubblebine', observation='三次都有 MAC 替换；r2 对服务器生成、A 转发的说明比 r1 清楚。'),
            dict(case_id='splice_as', observation='三次都把最终加密回包声明成签名，是重复保留的具体偏差。'),
            dict(case_id='lake', observation='r3 更明确地比较图文更新条件；r1/r2 主要跟随图。'),
        ],
        structure_utility=dict(
            supported='按原语、消息、持钥者、检查和状态列出的字段，确实让具体冲突可以定位和复核；六类框架也便于逐项阅读。',
            not_yet_measured='本次没有测得减少了多少人工审阅时间，也没有完成相同条件下的最终模型忠实性对照。S 与 S0 共用初稿，不能把两者当作两组独立理解样本。直接生成组预算等设置也不同，不能用当前生成数比较优劣。',
            next_evidence='比较改造前后的关键事实保留、结构与文字冲突、必要人工纠正和阅读用时，再在同一份审定输入上比较编译结果。'),
        next_experiment=dict(status='proposal_only_not_executed',
            cases=['example','yahalom','stubblebine','lake','kemtls','edhoc'], repeats=3,
            arms=[dict(name='现行方案', change='保留当前提示组织和契约，作为同步对照。'),
                  dict(name='减轻提示负担', change='保持原契约，去掉抽取时不必回答的编译/审阅问题，已知事实直接写出。'),
                  dict(name='事实表达方案', change='在第二组基础上允许直接记录对称加密、KEM、KDF、XOR 等操作及依赖，不改变原机制。')],
            model_calls=54,
            controls='三组使用同一来源材料、同一可用模型、相同且足够的输出预算和相同评阅事实；EDHOC 的截断先在统一预算下解决。',
            measures=['整份响应的关键事实保留', '结构中关键事实的保留', '文字与结构的具体矛盾', '改变协议含义的替换/误写', '真正需要人工回答的问题和审阅用时', '独立记录格式成功与截断'],
            purpose='先在六个代表协议上分清提示负担与表示能力的影响，再回到完整 18 项；该小集用于诊断，不代替总体评测。'),
        new_model_calls=0, original_experiment_data_modified=False,
        request_evidence=request_evidence)
    (output / 'reader-analysis.json').write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding='utf-8')
    return result


def render_analysis(data):
    esc = lambda x: html.escape(str(x))
    m = data['measurements']
    blocks = ['<section id="analysis"><h2>综合分析</h2><p><strong>'+esc(data['conclusion'])+'</strong></p>',
              '<p><a href="reader-analysis.json">分析数据与逐项依据</a> · 以下为同一批已保存响应的再分析，没有新增模型调用。</p>',
              ('<p class="lead">修复策略已参照 ProtoCase 改造。<a href="../protocase-repair-strategy-20261020/report.html">查看实现、离线回放和测试记录</a>。本页首次提取与旧修复结果仍按原实验口径保留。</p>'
               if (ROOT/'artifacts/protocase-repair-strategy-20261020/report.html').exists() else ''),
              '<div class="flow" aria-label="信息流分析"><span>协议原文</span><b>→</b><span>文字说明：多项含义已识别</span><b>→</b><span>结构草稿：留空、冲突和部分误写</span><b>→</b><span>编译与验证：本批未执行</span></div>',
              '<h3>可观察到的表现</h3><table><tr><th>观察</th><th>结果</th><th>如何理解</th></tr>',
              '<tr><td>主角色 / 主干流向</td><td>54/54 · 54/54</td><td>流程阅读是优点；这里未检查全部载荷、分支和后端角色。</td></tr>',
              '<tr><td>可完整读取的澄清项</td><td>'+str(m['complete_clarification_items'])+' 条，平均 '+format(m['mean_complete_clarification_items'], '.1f')+' 条/份</td><td>中位数 '+str(int(m['median_complete_clarification_items']))+'，每份 3–18 条，包含真实源文问题和表示选择；不能都算缺陷。</td></tr>',
              '<tr><td>格式</td><td>30 合法 JSON / 22 多尾部 / 2 截断</td><td>其中 25 份合法 JSON 同时通过结构形状检查；格式与内容分开评价。</td></tr>',
              '<tr><td>重复条件</td><td>18 个协议各自三次请求相同</td><td>请求 deepseek-chat，返回标识 deepseek-flash；温度 0，输出上限 4500。相同请求仍产生不同结构选择。</td></tr>',
              '<tr><td>本页涉及的首次抽取用量</td><td>'+format(m['initial_response_token_usage']['total_tokens'], ',')+' tokens</td><td>只计 54 次首次抽取，含输入和输出；不含修复及直接生成，也不换算费用。</td></tr></table>',
              '<h3>已经核实的具体不一致</h3><p>以下统计结构候选实际填出的不一致；某些响应在文字中也识别或质疑了该选择，理解证据仍予保留。</p>',
              '<table><tr><th>类型</th><th>涉及候选</th><th>涉及协议</th><th>例子与影响</th></tr>']
    explanations = {
        '原语不一致':'Denning–Sacco、Yahalom、Stubblebine 的加密写为 MAC；SPLICE/AS 的加密回包写为签名；KEMTLS r1 将 KEM 放入 DH。原有保密或认证关系会改变。',
        '载荷或组合不一致':'Example 回执写为 k；Yahalom 的 B→S 内容错配；Sigfox/X509/SSH 的签名对象不一致；Naxos r1/r2 发送字段少了外层幂。',
        '生成者与持钥关系不一致':'Stubblebine r1 将服务器生成、A 转发的 Kbs 票据声明为由 A 生成；与 Kbs 仅由 B/S 持有冲突。',
    }
    for row in data['category_counts']:
        blocks.append('<tr><td>'+esc(row['category'])+'</td><td>'+str(row['candidate_count'])+'</td><td>'+str(row['protocol_count'])+'</td><td>'+esc(explanations[row['category']])+'</td></tr>')
    blocks += ['</table><p>三类共 '+str(m['known_mismatch_category_occurrences'])+' 个“候选×类别”记录，合并涉及 '+str(m['known_mismatch_candidate_union'])+' 份候选。只统计已核实的指定问题，类别有重叠；不将其换算成整体错误率，也不据此把其余候选判为全对。</p>',
               '<h3>原因分析与处理方向</h3><table><tr><th>问题</th><th>观察与解释</th><th>处理方向</th></tr>']
    for row in data['interpretation']:
        blocks.append('<tr><td>'+esc(row['topic'])+'</td><td>'+esc(row['evidence'])+'<br><strong>分析：</strong>'+esc(row['inference'])+'</td><td>'+esc(row['action'])+'</td></tr>')
    blocks += ['</table><h3>重复之间说明了什么</h3><ul>'+''.join('<li><a href="#'+row['case_id']+'">'+esc(row['case_id'])+'</a>：'+esc(row['observation'])+'</li>' for row in data['repeat_observations'])+'</ul>',
               '<h3>对项目结构价值的判断</h3><p>'+esc(data['structure_utility']['supported'])+'</p>',
               '<p>'+esc(data['structure_utility']['not_yet_measured'])+'</p><p>'+esc(data['structure_utility']['next_evidence'])+'</p>',
               '<h3>建议的复验：先分清改进来自哪里</h3><p>尚未执行。先选 Example、Yahalom、Stubblebine、LAK06、KEMTLS、EDHOC 六个代表输入，三组各重复三次，共 54 次调用。</p>',
               '<table><tr><th>组别</th><th>变化</th></tr>'+''.join('<tr><td>'+esc(a['name'])+'</td><td>'+esc(a['change'])+'</td></tr>' for a in data['next_experiment']['arms'])+'</table>',
               '<p>'+esc(data['next_experiment']['controls'])+'</p><p>主要比较：'+esc('；'.join(data['next_experiment']['measures']))+'。</p>',
               '<p>'+esc(data['next_experiment']['purpose'])+'</p>',
               '<details><summary>18 个协议的完整澄清项数量</summary><p>r1/r2/r3 为三次独立调用，EDHOC 的前两次仅计截断前已完整输出的条目。</p><table><tr><th>协议</th><th>r1 / r2 / r3</th></tr>']
    for row in data['per_protocol']:
        blocks.append('<tr><td><a href="#'+row['case_id']+'">'+esc(row['case_id'])+'</a></td><td>'+esc(' / '.join(map(str,row['complete_questions'])))+'</td></tr>')
    blocks += ['</table></details><details><summary>22 个候选与类别记录：原文和输出对照</summary>']
    for event in data['mismatch_events']:
        blocks += ['<h4>'+esc(event['trial_id'])+' · '+esc(event['category'])+'</h4>',
                   '<p><a href="../../'+esc(event['response_path'])+'">模型原始响应</a> · <a href="../../'+esc(event['source_path'])+'">对应原文</a></p>',
                   '<blockquote>'+esc(event['source_quote'])+'</blockquote>',
                   '<p>位置：<code>'+esc(event['output_path'])+'</code><br>已填：'+esc(json.dumps(event['observed'],ensure_ascii=False))+'<br>应保留：'+esc(json.dumps(event['expected'],ensure_ascii=False))+'</p>']
    blocks += ['</details></section>']
    return '\n'.join(blocks)
