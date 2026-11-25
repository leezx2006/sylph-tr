"""Audit a completed paired repair run; keep human decisions blank."""
from collections import Counter
import hashlib
import html
import json
from pathlib import Path
import statistics
import sys
import shutil
from html.parser import HTMLParser
import zipfile

ROOT=Path(__file__).resolve().parents[2]
ARMS=('diagnostic_only','case_guided')
LABELS=dict(participants='参与者',cryptography='密码操作',initial_trust='初始知识与信任',
            interaction='交互过程',state_and_threat='状态与威胁',goals='功能与安全目标')
REASONS={'repeated_candidate_or_patch':'候选或补丁重复','round_budget_exhausted':'达到轮次预算',
    'patch_rejected':'补丁未通过格式或引文检查','human_review_required':'当前可自动修改的工作已结束',
    'repair.new_conflict':'引入新的结构冲突','repair.no_progress':'未观察到推进',
    'published_for_review':'产生待审修改','duplicate_identifier':'关系名称重复',
    'quotation_or_evidence_format':'引文或证据格式问题','new_blocking_diagnostic':'引入新的阻断诊断',
    'other_patch_or_schema_rejection':'其他补丁或类型问题','execution_failure':'接口或执行失败',
    'provider_or_execution_failure':'接口或执行失败'}


def reason_text(counts):
    return '；'.join(REASONS.get(k,k)+'：'+str(v) for k,v in counts.items())


def read(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def save(path,data):
    path.write_text(json.dumps(data,ensure_ascii=False,indent=2),encoding='utf-8')


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def failure_details(out, rows):
    """Describe host rejection reasons without treating them as semantic verdicts."""
    from sylph_tr.requirements.review_auto_repair import issue_key
    from sylph_tr.requirements.requirement_review_correction import correction_fields
    records=[]
    for row in rows:
        trial,arm=row['trial_id'],row['arm']
        parent=read(out/'inputs'/trial/'prepared-draft.json')
        job=read(out/'trials'/trial/arm/'repair-result.json')
        had_failure=False
        for rnd in job['rounds']:
            child=rnd.get('attempted_candidate',{})
            messages=[]
            if child.get('correction_failed'):
                messages=[i.get('question','') for i in child.get('issues',[])
                          if i.get('target')=='extraction']
            if rnd.get('reason'):messages.append(rnd['reason'])
            unexpected=[]
            if rnd.get('reason_code')=='repair.new_conflict':
                old={issue_key(i) for i in parent.get('issues',[]) if i.get('blocking',True)}
                unexpected=[dict(code=i.get('code'),target=i.get('target'),message=i.get('question'))
                    for i in child.get('issues',[]) if i.get('blocking',True) and issue_key(i) not in old
                    and i.get('kind')!='needs_clarification' and i.get('code') not in
                        ('review.source_gap_recheck_required','review.source_gap_answer_required')]
            text=' '.join(messages)
            missing_quotes=[]
            if 'every change requires fresh source or supplement quotes' in text:
                raw=child.get('failed_patch',{})
                fields={f['target']:f for f in correction_fields(parent)}
                for patch in raw.get('patches',[]) if isinstance(raw,dict) else []:
                    if not patch.get('source_quotes') and not patch.get('supplement_quotes'):
                        target=patch.get('target','')
                        spec=fields.get(target,{})
                        missing_quotes.append(dict(target=target,
                            metadata=target.startswith(('issues/','provenance/')),
                            value_unchanged=spec.get('operation')=='replace' and spec.get('value')==patch.get('value')))
            if rnd['outcome']=='proposed':category='published_for_review'
            elif rnd['outcome']=='execution_failure':category='provider_or_execution_failure'
            elif rnd['outcome']=='repeated_candidate_or_patch':category='repeated_candidate_or_patch'
            elif 'duplicate identifier' in text:category='duplicate_identifier'
            elif 'review.correction.evidence' in text or 'quote' in text.lower():category='quotation_or_evidence_format'
            elif rnd.get('reason_code')=='repair.new_conflict':category='new_blocking_diagnostic'
            elif rnd.get('reason_code'):category=rnd['reason_code']
            else:category='other_patch_or_schema_rejection'
            selected=rnd.get('retrieval',{}).get('selected')
            plan_changed=bool(child.get('semantic_plan') and child.get('semantic_plan')!=parent.get('semantic_plan'))
            records.append(dict(trial_id=trial,arm=arm,round=rnd['round_index'],outcome=rnd['outcome'],
                category=category,messages=messages,new_blocking_diagnostics=unexpected,
                patches_without_fresh_quotes=missing_quotes,
                missing_quotes_only_on_metadata=bool(missing_quotes) and all(p['metadata'] for p in missing_quotes),
                selected_case=selected.get('case_id') if isinstance(selected,dict) else None,
                typed_attempt_plan_changed=plan_changed,
                published_after_previous_failure=had_failure and rnd['outcome']=='proposed',
                evidence_path=f'trials/{trial}/{arm}/repair-result.json'))
            if rnd['outcome']=='proposed':parent=child
            else:had_failure=True
    summary={arm:dict(round_reason_categories=dict(Counter(r['category'] for r in records if r['arm']==arm)),
        selected_cases=dict(Counter(r['selected_case'] for r in records if r['arm']==arm and r['selected_case'])),
        first_round_published_inputs=sum(r['round']==1 and r['outcome']=='proposed' for r in records if r['arm']==arm),
        first_round_published_plan_changes=sum(r['round']==1 and r['outcome']=='proposed' and r['typed_attempt_plan_changed']
                                               for r in records if r['arm']==arm),
        published_after_failure_rounds=sum(r['published_after_previous_failure'] for r in records if r['arm']==arm),
        metadata_only_missing_quote_rejections=sum(r['missing_quotes_only_on_metadata'] for r in records if r['arm']==arm),
        plan_changed_typed_rejections=sum(r['typed_attempt_plan_changed'] and r['outcome']!='proposed'
                                           for r in records if r['arm']==arm)) for arm in ARMS}
    result=dict(classification='Mechanical grouping of host messages, not protocol correctness.',
                arms=summary,rounds=records)
    save(out/'failure-analysis.json',result)
    return result


def render_calls(out,calls):
    esc=lambda x:html.escape(str(x))
    lines=['<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">',
        '<title>真实模型调用输入输出</title><style>body{max-width:1300px;margin:30px auto;padding:18px;font:16px/1.7 system-ui;color:#24384a}table{width:100%;border-collapse:collapse}td,th{border:1px solid #d7e1e8;padding:10px;text-align:left}input{padding:12px;width:80%;margin:20px 0}a{color:#236b8b}th{background:#eef4f8}</style>',
        '<h1>真实 DeepSeek 调用：完整输入与输出</h1><p><a href="analysis.html">返回分析</a> · <a href="call-index.json">完整索引 JSON</a></p>',
        '<p>输入为实际发送的完整消息 JSON；输出包含原始响应与便于阅读的文本。失败调用和被拒绝的补丁同样保留。</p>',
        '<input id="q" placeholder="筛选协议名、组别或工作流" oninput="filterRows()"><table><thead><tr><th>输入 / 组别</th><th>实际输入输出</th><th>案例与反馈</th><th>返回模型 / token</th></tr></thead><tbody>']
    for c in sorted(calls,key=lambda x:(x['trial_id'],x['arm'],x['directory'])):
        d=c['directory'];usage=c.get('usage') or {}
        links=' · '.join('<a href="'+d+'/'+f+'">'+label+'</a>' for f,label in
            [('request.json','完整输入'),('response.json','原始响应'),('output.txt','输出文本'),('evidence.json','证据记录')]
            if (out/d/f).exists())
        lines.append('<tr data-search="'+esc(c['trial_id']+' '+c['arm']+' '+c['workflow_id'])+'"><td>'+esc(c['trial_id'])+'<br>'+esc(c['arm'])
            +'</td><td>'+links+'</td><td><a href="'+d+'/retrieval.json">案例与反馈</a><br>前轮失败反馈：'
            +str(c['previous_failure_delivered'])+'</td><td>'+(esc(c['model_returned'])+'<br>'+esc(usage.get('total_tokens'))
            if c['provider_succeeded'] else '接口失败 HTTP '+esc(c['http_status']))+'</td></tr>')
    lines.append('</tbody></table><script>function filterRows(){const q=document.getElementById("q").value.toLowerCase();document.querySelectorAll("tr[data-search]").forEach(r=>r.hidden=!r.dataset.search.toLowerCase().includes(q));}</script></html>')
    (out/'calls.html').write_text('\n'.join(lines),encoding='utf-8')


def source_reading_notes(out,rows):
    """Explicit AI reading notes, separate from unsigned human decisions."""
    notes=[]
    for row in rows:
        if not row['semantic_plan_changed']:continue
        trial=row['trial_id'];prefix=f'trials/{trial}/{row["arm"]}/'
        final=read(out/prefix/'draft-final.json')['semantic_plan']
        note=dict(trial_id=trial,arm=row['arm'],reviewer='Codex (AI)',
            authority='source_reading_commentary_not_human_confirmation_or_fidelity',
            source_path=f'inputs/{trial}/source.txt',diff_path=prefix+'semantic-diff.json')
        if trial in ('nspk-r02-S','nspk-r03-S'):
            assert len(final['encryptions'])==3 and all(e.get('ciphertext_ref') is None and e.get('decrypted_ref') is None for e in final['encryptions'])
            note.update(assessment='partial_materialization_with_incomplete_bindings',
                source_facts=['A --> B: {A,Na}pub(B)','B --> A: {Na,Nb}pub(A)','A --> B: {Nb}pub(B)'],
                improvement='把原先已在问题文字中理解到的三次公钥加密写入了 encryptions，发送方、接收方和公钥持有者方向与原文相符。',
                remaining='密文与解密结果仍为空；message_ref 指向网络消息编号，消息 fields 仍是未受保护值，尚未形成载荷、密文、发送与解密的完整连接。不能把三条空壳关系当作完整修复。',
                interpretation='部分结构化推进，未达到完整内容修复。')
            if trial=='nspk-r02-S':
                note['remaining']+=' Na/Nb 比较的 right_ref 被填成与 left_ref 同名；结合 input_message_id 可以看出检查意图，但收到实例与本地实例的绑定仍需明确，不能仅凭同名断言认证错误。'
        elif trial=='otway_rees-r01-S':
            messages={m['message_id']:m for m in final['messages']}
            assert messages['AtoB']['fields']==['I','Na'] and messages['BtoS']['fields']==['I','Na','Nb']
            note.update(assessment='payload_regression_despite_added_encryption_rows',
                source_facts=['1. A --> B: I, A, B, {Na, I, A, B}Kas',
                    '2. B --> S: I, A, B, {Na, I, A, B}Kas, {Nb, I, A, B}Kbs',
                    'B receives A’s message and adds his own message encrypted with the key Kbs before'],
                improvement='尝试把原文中由 Kas/Kbs 保护的片段显式列为加密关系。',
                remaining='前两条消息中的明文身份 A、B 被删除，且未在其他关系中补回；加密关系的密钥、密文和解密结果仍为空。B 转发 A 生成的 Kas 保护片段时，关系被写成由 B 生成，混淆了转发者与加密生成者。源文第三步的表格/叙述方向冲突仍保留为原有待审问题。',
                interpretation='存在可直接对照原文确认的载荷回退，不能算作修复收益。')
        elif trial=='edhoc-r02-S':
            hashes={b.get('output_ref'):b for b in final['hash_bindings']}
            assert hashes['TH2Hash']['input_ref']=='Message1' and hashes['TH3Hash']['input_ref']=='TH2'
            note.update(assessment='new_hash_bindings_omit_source_inputs',
                source_facts=['TH_2 = H(message_1, data_2)','TH_3 = H(TH_2 , CIPHERTEXT_2, data_3)'],
                improvement='尝试为 TH_2、TH_3 增加显式哈希绑定；原有 transcripts 中的多项组合仍被保留。',
                remaining='新增 TH2Hash 仅以 Message1 为输入，遗漏 data_2；新增 TH3Hash 仅以 TH2 为输入，遗漏 CIPHERTEXT_2、data_3。它们没有接到原有完整组合，也没有完成原先空绑定的修复。虽然输入说明不完整，但这两个公式在提供的原文中已经写清，不能归因于源文不足。',
                interpretation='新增关系的哈希输入与原文不符，不能算作内容修复。')
        elif trial=='yahalom-r03-S':
            messages={m['message_id']:m for m in final['messages']}
            assert messages['AToB_First']['fields']==['Na'] and messages['BToS']['fields']==['BToS_Payload']
            note.update(assessment='payload_regression_to_avoid_undeclared_role_values',
                source_facts=['A --> B: A, Na','B --> S: B, {A, Na, Nb}Kbs'],
                improvement='减少了与 A、B 消息引用有关的结构诊断。',
                remaining='原文第一条消息明确发送 A 和 Na，第二条明确发送明文 B；修改却删掉了这两个身份。初稿确有 references undeclared A/B 诊断，但解决办法应是表达这些身份值，不能删除原文要求发送的内容。原先对称加密的表示问题仍未解决。',
                interpretation='结构检查少报错，但消息内容发生回退，不能算作正确修复。')
        elif trial=='sigfox-r02-S':
            messages={m['message_id']:m for m in final['messages']}
            auth={a['authentication_id']:a for a in final['authentications']}
            assert messages['AToB']['fields']==['na','pkA'] and auth['ASignature']['message_ref']=='na'
            note.update(assessment='ciphertext_and_signature_replaced_by_plain_fields',
                source_facts=['aenc(<pkA, na>, pkB)','A sends the message along with its signature (<mess, sig>) to the device B.'],
                improvement='新增了 A 使用 B 公钥加密的关系，并为 Ciphertext 给出了名字。',
                remaining='加密输入只剩 na，没有组合 pkA/身份；签名对象从 mess 改成 na；实际消息从 mess、sig 改成明文 na、pkA，没有发送 Ciphertext 或签名证据。原文确有 pkA 与 A 的载荷表述冲突，但两种叙述都要求先加密再签名发送，不能支持这样的改动。',
                interpretation='密码操作和消息之间的连接被改错，不能算作内容修复。')
        elif trial=='x509_1-r03-S':
            messages={m['message_id']:m for m in final['messages']}
            assert messages['AToB']['fields']==['SignedPayload','encData']
            note.update(assessment='encrypted_data_reference_replaced_by_plaintext',
                source_facts=['B --> A, A{tA, rA, B, sgnData, Bp[encData]}.',
                    '(c) checks that B itself is the intended recipient;'],
                improvement='试图消除未声明的 encDataCiphertext 引用，并同步更新了接收字段。',
                remaining='将应指向密文的 encDataCiphertext 替换为明文 encData，没有增加加密连接；原先签名覆盖项与 Bp[encData] 不一致的问题仍未解决。接收者检查从 BName 对 B 改成 BName 对 BName，没有交代收到身份与本地身份的不同来源。不能仅凭同名断言检查失效，但这没有补齐原文要求的身份核验绑定。',
                interpretation='用已有明文值替代缺失密文引用，未形成忠实的内容修复。')
        else:
            note.update(assessment='source_review_pending',interpretation='该结构变化需要另外逐项对照原文，尚未作内容判断。')
        notes.append(note)
    result=dict(reviewer='Codex (AI)',human_review_filled=False,independent_fidelity_decision=None,
                observations=notes,coverage='All final plan-changing candidates in this run.',
                cautions=['Published candidates are compared as whole protocol drafts, not by filled-field count.',
                    'These observations are not an independently measured semantic success rate.'])
    save(out/'source-reading-notes.json',result)
    return result


def validate_reports(out):
    class Links(HTMLParser):
        def __init__(self):super().__init__();self.links=[];self.textareas=0
        def handle_starttag(self,tag,attrs):
            values=dict(attrs)
            if tag=='a' and values.get('href'):self.links.append(values['href'])
            if tag=='textarea':self.textareas+=1
    pages={}
    for name in ('analysis.html','report.html','review.html','calls.html'):
        parser=Links();parser.feed((out/name).read_text(encoding='utf8'))
        for href in parser.links:
            if not href.startswith(('http:','https:','#','blob:')):assert (out/href).exists(),(name,href)
        pages[name]=dict(local_links_checked=len(parser.links),textareas=parser.textareas,sha256=sha(out/name))
    review=read(out/'review-template.json')
    assert review['reviewed_by'] is None and review['independent_reviewer'] is None
    assert len(review['entries'])==54
    for r in review['entries']:
        assert all(r[f] is None for f in ('requirement_decision','requirement_notes','independent_fidelity_decision','independent_fidelity_notes'))
        assert all(v['decision'] is None and v['notes'] is None for v in r['section_reviews'].values())
        assert all(q['answer'] is None for q in r['answers'])
    save(out/'report-validation.json',dict(status='passed',pages=pages,manual_decisions_blank=True,
        blank_question_answers=sum(len(r['answers']) for r in review['entries']),review_entries=54))


def review_form(out, entries, rows):
    esc=lambda x:html.escape(str(x))
    template=dict(version='autosm18-case-repair-unsigned-review/1',reviewed_by=None,independent_reviewer=None,entries=[])
    body=['<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>修复结果待审阅</title>',
        '<style>body{max-width:1150px;margin:30px auto;padding:18px;font:16px/1.8 system-ui;color:#24384a}textarea{width:100%;box-sizing:border-box;min-height:65px;margin:8px 0}details{border:1px solid #d7e1e8;margin:15px 0;padding:12px}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f2f6f8;padding:15px}a{color:#236b8b}button{padding:12px}</style>',
        '<h1>新版修复实验：人工审阅留空表</h1><p>54 份新版结果与相同初稿、旧修复结果并列保存。页面只导出审阅笔记，不提交后端确认。</p>',
        '<p>模型的问题原样保留供参考。原文已经明确的内容可以直接指出；提问本身不表示原文缺失，也不要求评审人重新设计协议。</p>',
        '<p><a href="analysis.html">实验分析</a> · <a href="review-template.json">空白模板</a></p>',
        '<label>需求审阅人<textarea data-top="reviewed_by"></textarea></label><label>独立评审人<textarea data-top="independent_reviewer"></textarea></label>',
        '<button onclick="downloadReview()">导出审阅 JSON</button>']
    for i,entry in enumerate(sorted(entries,key=lambda e:e['trial_id'])):
        trial=entry['trial_id'];prefix='trials/'+trial
        parent=read(out/'inputs'/trial/'prepared-draft.json')
        final=read(out/prefix/'case_guided/draft-final.json')
        diff=read(out/prefix/'case_guided/semantic-diff.json')
        row=dict(trial_id=trial,source_sha256=final['source_sha256'],parent_draft_sha256=parent['draft_sha256'],
                 final_draft_sha256=final['draft_sha256'],requirement_decision=None,requirement_notes=None,
                 independent_fidelity_decision=None,independent_fidelity_notes=None,
                 section_reviews={k:dict(decision=None,notes=None) for k in LABELS},answers=[])
        for issue in final.get('proposal',{}).get('issues',[]):
            row['answers'].append(dict(target=issue.get('target'),kind=issue.get('kind'),
                                      question=issue.get('question'),quotes=issue.get('quotes',[]),answer=None))
        template['entries'].append(row)
        body += ['<details><summary>'+esc(trial)+' · '+str(len(diff))+' 个对象有变化</summary>',
                 '<p><a href="inputs/'+trial+'/source.txt">原文</a> · <a href="inputs/'+trial+'/original_response.json">原始首次响应</a> · <a href="inputs/'+trial+'/preparation.json">输入整理记录</a> · '
                 '<a href="inputs/'+trial+'/prepared-draft.json">共同初稿</a> · <a href="'+prefix+'/diagnostic_only/draft-final.json">旧策略结果</a> · <a href="'+prefix+'/case_guided/draft-final.json">新版结果</a></p>',
                 '<details><summary>协议原文</summary><pre>'+esc(parent['input']['natural_language'])+'</pre></details>',
                 '<details><summary>协议字段修改前后</summary><pre>'+esc(json.dumps(diff,ensure_ascii=False,indent=2))+'</pre></details>']
        for k,label in LABELS.items():
            section=final.get('sections',{}).get(k,{})
            body += ['<details><summary>'+label+'</summary><pre>'+esc(section.get('text',''))+'</pre>',
                '<label>本类结论<textarea data-row="'+str(i)+'" data-section="'+k+'" data-section-field="decision"></textarea></label>',
                '<label>本类意见<textarea data-row="'+str(i)+'" data-section="'+k+'" data-section-field="notes"></textarea></label></details>']
        for field,label in [('requirement_decision','需求审阅结论'),('requirement_notes','需要纠正的内容'),
                            ('independent_fidelity_decision','独立评审结论'),('independent_fidelity_notes','独立评审意见')]:
            body += ['<label>'+label+'<textarea data-row="'+str(i)+'" data-field="'+field+'"></textarea></label>']
        for n,q in enumerate(row['answers']):
            body += ['<p>'+esc(q['question'])+'</p><textarea data-row="'+str(i)+'" data-answer="'+str(n)+'"></textarea>']
        body += ['</details>']
    save(out/'review-template.json',template)
    data=json.dumps(template,ensure_ascii=False).replace('<',chr(92)+'u003c')
    body += ['<script>const template='+data+';function downloadReview(){const r=structuredClone(template);'
        'document.querySelectorAll("textarea").forEach(e=>{const v=e.value.trim()||null;'
        'if(e.dataset.top){r[e.dataset.top]=v;return;}const row=r.entries[Number(e.dataset.row)];'
        'if(e.dataset.section)row.section_reviews[e.dataset.section][e.dataset.sectionField]=v;'
        'else if(e.dataset.answer!==undefined)row.answers[Number(e.dataset.answer)].answer=v;else row[e.dataset.field]=v;});'
        'const a=document.createElement("a");a.href=URL.createObjectURL(new Blob([JSON.stringify(r,null,2)],{type:"application/json"}));'
        'a.download="autosm18-repair-review.json";a.click();URL.revokeObjectURL(a.href);}</script></html>']
    (out/'review.html').write_text('\n'.join(body),encoding='utf-8')


def audit(out):
    reg=read(out/'registration.json');rows=read(out/'results.json');status=read(out/'status.json')
    assert status['status']=='finished_review_pending' and len(rows)==108
    assert len({(r['trial_id'],r['arm']) for r in rows})==108
    assert all(r['status']=='finished' for r in rows), [r for r in rows if r['status']!='finished']
    sys.path.insert(0,str(out/'source-snapshot/src'))
    from sylph_tr.hashing import canonical_sha256
    from sylph_tr.verification.model_call_evidence import verify_model_call_directory
    from sylph_tr.requirements.requirement_review_correction import correction_fields
    original_checks=[]
    for entry in reg['inputs']:
        for kind,record in entry['originals'].items():
            original=ROOT/record['original_path']
            copied=out/'inputs'/entry['trial_id']/(kind+'.json' if kind!='source' else 'source.txt')
            assert sha(original)==sha(copied)==record['sha256']
            original_checks.append(dict(trial_id=entry['trial_id'],kind=kind,sha256=record['sha256'],unchanged=True))
    assert all(sha(out/'source-snapshot'/p)==s for p,s in reg['source_manifest'].items())
    modules=read(out/'loaded-module-paths.json')
    assert all(Path(p).resolve().is_relative_to((out/'source-snapshot').resolve()) for p in modules.values())
    for entry in reg['inputs']:
        expected=read(out/'inputs'/entry['trial_id']/'prepared-draft.json')
        for arm in ARMS:
            assert read(out/'trials'/entry['trial_id']/arm/'draft-initial.json')==expected
            final=read(out/'trials'/entry['trial_id']/arm/'draft-final.json')
            assert final['input']==expected['input'] and final['source_sha256']==expected['source_sha256']
            assert not final.get('accepted') and not final.get('semantic_fidelity_passed')
            assert not final.get('confirmation_records') and not final.get('resolution_sha256')
    call_index=[];checks=[]
    for p in sorted(out.glob('trials/*/backend/model-calls/*/*/evidence.json')):
        directory=p.parent;request=read(directory/'request.json');response=read(directory/'response.json')
        receipt=read(p);retrieval=read(directory/'retrieval.json')
        verification=verify_model_call_directory(directory)
        assert all(value for name,value in verification['checks'].items() if name=='record_chain' or name.endswith('_sha256'))
        workflow=directory.parent.name
        trial=p.relative_to(out).parts[1]
        arm=None
        for a in ARMS:
            jobpath=out/'trials'/trial/a/'repair-result.json'
            if jobpath.exists() and 'repair-'+read(jobpath)['clarification_id']==workflow:arm=a
        assert arm is not None
        payloads=[]
        for message in request['messages']:
            try:payload=json.loads(message['content'])
            except (json.JSONDecodeError,TypeError):continue
            if isinstance(payload,dict) and 'natural_language_requirement' in payload:payloads.append(payload)
        assert len(payloads)==1
        body=payloads[0];parent=read(out/'inputs'/trial/'prepared-draft.json')
        assert body['natural_language_requirement']==parent['input']['natural_language']
        selected=read(out/'inputs'/trial/'selected-targets.json')
        assert set(body['allowed_targets'])<=set(selected)
        guided=body.get('case_guidance')
        if arm=='case_guided':
            assert guided is not None
            assert canonical_sha256(guided)==canonical_sha256(retrieval)
            case=guided['retrieval']['selected']
            assert case is None or case['case_id'].startswith('generic-')
        content=response.get('choices',[{}])[0].get('message',{}).get('content')
        if isinstance(content,str):(directory/'output.txt').write_text(content,encoding='utf-8')
        call_index.append(dict(trial_id=trial,arm=arm,workflow_id=workflow,
            directory=directory.relative_to(out).as_posix(),model_requested=request.get('model'),
            model_returned=response.get('model'),temperature=request.get('temperature'),max_tokens=request.get('max_tokens'),
            usage=response.get('usage'),finish_reason=response.get('choices',[{}])[0].get('finish_reason'),
            provider_succeeded=isinstance(response.get('choices'),list) and bool(response['choices']),
            http_status=response.get('http_status'),error_type=response.get('error_type'),
            record_sha256=sha(p),case_guidance_delivered=guided is not None,
            previous_failure_delivered=bool(guided and guided.get('previous_failure')),
            prompt_message_characters=sum(len(m.get('content','')) for m in request['messages'])))
        checks.append(dict(path=p.relative_to(out).as_posix(),**verification))
    save(out/'call-index.json',call_index);save(out/'model-call-validation.json',checks)
    assert len(call_index)==sum(r.get('model_calls',0) for r in rows)
    summaries={}
    for arm in ARMS:
        subset=[r for r in rows if r['arm']==arm];calls=[c for c in call_index if c['arm']==arm]
        jobs=[read(out/'trials'/r['trial_id']/arm/'repair-result.json') for r in subset]
        rounds=[a for j in jobs for a in j['rounds']]
        diagnostic_before=Counter();diagnostic_after=Counter()
        for j in jobs:
            diagnostic_before.update(j.get('statistics',{}).get('starting_draft_diagnostics',{}))
            diagnostic_after.update(j.get('statistics',{}).get('current_draft_diagnostics',{}))
        prompt=[c['usage']['prompt_tokens'] for c in calls if isinstance(c.get('usage'),dict) and isinstance(c['usage'].get('prompt_tokens'),int)]
        summaries[arm]=dict(inputs=len(subset),inputs_with_calls=sum(r['model_calls']>0 for r in subset),
            calls=len(calls),rounds=len(rounds),published_inputs=sum(r['published_candidates']>0 for r in subset),
            successful_model_responses=sum(c['provider_succeeded'] for c in calls),
            failed_provider_requests=sum(not c['provider_succeeded'] for c in calls),
            http_error_statuses=dict(Counter(str(c['http_status']) for c in calls if c['http_status'])),
            inputs_stopped_on_execution_failure=sum(r['stop_reason']=='execution_failure' for r in subset),
            published_rounds=sum(r['published_candidates'] for r in subset),
            plan_changed_inputs=sum(r['semantic_plan_changed'] for r in subset),
            diagnostics_reduced_inputs=sum(r['diagnostics_after']<r['diagnostics_before'] for r in subset),
            extraction_invalid_reduced_inputs=sum(j.get('statistics',{}).get('current_draft_diagnostics',{}).get('extraction_invalid',0)
                <j.get('statistics',{}).get('starting_draft_diagnostics',{}).get('extraction_invalid',0) for j in jobs),
            diagnostic_kind_totals_before=dict(diagnostic_before),diagnostic_kind_totals_after=dict(diagnostic_after),
            stop_reasons=dict(Counter(r['stop_reason'] for r in subset)),round_outcomes=dict(Counter(a['outcome'] for a in rounds)),
            returned_models=dict(Counter(c['model_returned'] for c in calls)),
            requested_models=dict(Counter(c['model_requested'] for c in calls)),
            finish_reasons=dict(Counter(c['finish_reason'] for c in calls)),
            observed_tokens=sum(c.get('usage',{}).get('total_tokens',0) for c in calls if isinstance(c.get('usage'),dict)),
            missing_usage=sum(not isinstance(c.get('usage'),dict) for c in calls),
            median_prompt_tokens=statistics.median(prompt) if prompt else None,
            median_task_seconds=statistics.median(r['seconds'] for r in subset),
            failures_fed_back=sum(c['previous_failure_delivered'] for c in calls),
            retained_cases=sum(bool(a.get('retention',{}).get('retained')) for a in rounds))
    pairs=[]
    for entry in reg['inputs']:
        pair={arm:next(r for r in rows if r['trial_id']==entry['trial_id'] and r['arm']==arm) for arm in ARMS}
        pairs.append(dict(trial_id=entry['trial_id'],case_id=entry['case_id'],repeat=entry['repeat'],
            both_arms_without_execution_failure=all(pair[a]['stop_reason']!='execution_failure' for a in ARMS),
            old_plan_changed=pair['diagnostic_only']['semantic_plan_changed'],
            new_plan_changed=pair['case_guided']['semantic_plan_changed'],
            old_diagnostic_delta=pair['diagnostic_only']['diagnostics_after']-pair['diagnostic_only']['diagnostics_before'],
            new_diagnostic_delta=pair['case_guided']['diagnostics_after']-pair['case_guided']['diagnostics_before']))
    save(out/'paired-comparison.json',pairs)
    summary=dict(arms=summaries,paired_plan_changes=dict(new_only=sum(p['new_plan_changed'] and not p['old_plan_changed'] for p in pairs),
        old_only=sum(p['old_plan_changed'] and not p['new_plan_changed'] for p in pairs),
        both=sum(p['old_plan_changed'] and p['new_plan_changed'] for p in pairs),neither=sum(not p['old_plan_changed'] and not p['new_plan_changed'] for p in pairs)),
        total_calls=len(call_index),observed_tokens=sum(s['observed_tokens'] for s in summaries.values()),
        operationally_complete_pairs=sum(p['both_arms_without_execution_failure'] for p in pairs),
        successful_model_responses=sum(c['provider_succeeded'] for c in call_index),
        failed_provider_requests=sum(not c['provider_succeeded'] for c in call_index),
        original_checks=len(original_checks),frozen_source_files=len(reg['source_manifest']),
        all_call_hashes_valid=True,production_evidence_check_failures=dict(Counter(name for c in checks for name,v in c['checks'].items() if not v)),
        independent_semantic_success_rate=None,proof_calls=0,cost=None,
        limitations=['Same public 18-protocol suite previously used in development.',
                     'Source-preserving response preparation is shared by both arms; 28 inputs originally lacked a production typed draft.',
                     'Changed structure and fewer diagnostics are not independent semantic correctness.',
                     'Isolated cold-start case stores; cumulative retention benefit is not measured.',
                     'Provider-reported model identifier is not an immutable model revision.'])
    summary['failure_analysis']=failure_details(out,rows)['arms']
    summary['source_reading']=source_reading_notes(out,rows)
    assert all(n['assessment']!='source_review_pending' for n in summary['source_reading']['observations'])
    summary['ai_content_counts']=dict(partial_materialization=sum(n['assessment']=='partial_materialization_with_incomplete_bindings' for n in summary['source_reading']['observations']),
        changed_candidates_with_content_problems=sum(n['assessment']!='partial_materialization_with_incomplete_bindings' for n in summary['source_reading']['observations']))
    summary['protocols']={case:{arm:dict(inputs=sum(r['case_id']==case and r['arm']==arm for r in rows),
        published_inputs=sum(r['case_id']==case and r['arm']==arm and r['published_candidates']>0 for r in rows),
        plan_changed_inputs=sum(r['case_id']==case and r['arm']==arm and r['semantic_plan_changed'] for r in rows),
        calls=sum(r['model_calls'] for r in rows if r['case_id']==case and r['arm']==arm)) for arm in ARMS}
        for case in sorted({e['case_id'] for e in reg['inputs']})}
    save(out/'analysis.json',summary)
    save(out/'artifact-validation.json',dict(status='passed',original_inputs_unchanged=original_checks,
        scope='Input copies, frozen source, hash chains and explicit wire content checks; not full production evidence or semantic validation.',
        full_production_evidence_validation_passed=not bool(summary['production_evidence_check_failures']),
        production_evidence_check_failures=summary['production_evidence_check_failures'],
        source_snapshot_unchanged=True,loaded_modules_from_snapshot=len(modules),call_hash_checks=len(checks),prompts_match_original_source=True,
        cases_and_feedback_checked_on_wire=True,no_reference_models_in_case_templates=True,
        paired_prepared_inputs_identical=True,manual_review_fields_filled=False))
    review_form(out,reg['inputs'],rows)
    render_calls(out,call_index)
    render_analysis(out,summary,reg['inputs'],rows)
    report=(out/'report.html').read_text(encoding='utf8')
    nav='<p id="analysis-nav"><a href="analysis.html">最终分析报告</a> · <a href="calls.html">完整输入输出浏览页</a></p>'
    if 'id="analysis-nav"' not in report:
        (out/'report.html').write_text(report.replace('</h1>','</h1>'+nav,1),encoding='utf8')
    validate_reports(out)
    (out/'analysis-sources').mkdir(exist_ok=True)
    shutil.copyfile(__file__,out/'analysis-sources'/Path(__file__).name)
    print(json.dumps(summary,ensure_ascii=False),flush=True)


def render_analysis(out,summary,entries,rows):
    esc=lambda v:html.escape(str(v))
    titles={'diagnostic_only':'旧诊断修复','case_guided':'新版案例引导'}
    body=['<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>新版修复实验分析</title>',
        '<style>body{max-width:1200px;margin:30px auto;padding:18px;font:16px/1.85 system-ui;color:#24374a}table{border-collapse:collapse;width:100%;margin:20px 0}td,th{border:1px solid #d5e0e8;padding:11px;vertical-align:top;text-align:left}th{background:#eef4f8}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f4f7f9;padding:15px}details{margin:15px 0;padding:14px;border:1px solid #d5e0e8}a{color:#256b87}.lead{background:#eef7f1;padding:18px}</style>',
        '<h1>AutoSM 18：新版修复机制实验分析</h1>',
        '<p>54 份旧的首次解译响应，各运行旧诊断策略与新版案例引导策略，共 108 项。没有重新抽取协议。</p>',
        '<p><a href="report.html">逐项运行记录</a> · <a href="review.html">人工审阅留空表</a> · <a href="analysis.json">统计数据</a> · <a href="calls.html">全部模型输入输出</a> · <a href="artifact-validation.json">数据检查</a></p>',
        '<p class="lead">本页将待审修改、协议字段变化、诊断减少分开统计。实际内容是否纠正须对照原文；人工审阅和独立忠实性结论没有代填。</p>',
        '<p class="lead">运行已结束；其中 '+str(summary['failed_provider_requests'])+' 次请求由服务以 HTTP 402（余额不足）拒绝，不能当作模型修复失败或正常输出。正常响应 '+str(summary['successful_model_responses'])+' 次；两组均未遇到执行失败的完整配对为 '+str(summary['operationally_complete_pairs'])+'/54。未补跑失败任务。</p>',
        '<p class="lead">内容结论：新版产生更多待审修改，也减少了一部分结构、引文错误；但逐项对照原文，结构变化中 '+str(summary['ai_content_counts']['partial_materialization'])+' 份只是部分补全，另 '+str(summary['ai_content_counts']['changed_candidates_with_content_problems'])+' 份仍有新增错误或内容回退。本轮不能证明新版已经具有稳定的内容修复效果。</p>',
        '<h2>总体结果</h2><table><tr><th>观察</th><th>旧诊断修复</th><th>新版案例引导</th></tr>']
    for key,label in [('inputs','登记输入'),('inputs_with_calls','发生模型调用的输入'),('calls','实际模型调用'),
                      ('successful_model_responses','正常模型响应'),('failed_provider_requests','接口拒绝的请求'),
                      ('inputs_stopped_on_execution_failure','因接口失败停止的输入'),
                      ('published_inputs','产生待审修改的输入'),('published_rounds','发布的待审修改轮次'),
                      ('plan_changed_inputs','协议结构发生变化的输入'),('diagnostics_reduced_inputs','诊断数减少的输入'),
                      ('extraction_invalid_reduced_inputs','结构或引文类无效诊断减少的输入'),
                      ('failures_fed_back','向后续调用送入失败反馈'),('retained_cases','记录为建议的修复经验'),
                      ('median_task_seconds','每项任务耗时中位数（秒）'),
                      ('median_prompt_tokens','提示词 token 中位数'),('observed_tokens','观察到的总 token')]:
        body.append('<tr><td>'+label+'</td>'+''.join('<td>'+esc(summary['arms'][a][key])+'</td>' for a in ARMS)+'</tr>')
    body+=['</table><p>配对比较（协议结构变化）：仅新版 '+str(summary['paired_plan_changes']['new_only'])+'，仅旧版 '+str(summary['paired_plan_changes']['old_only'])+'，两组都有 '+str(summary['paired_plan_changes']['both'])+'，两组均无 '+str(summary['paired_plan_changes']['neither'])+'。这些是变化计数，不是正确率。</p>',
        '<p>分类诊断总量（前 → 后）：'+esc(json.dumps({a:dict(before=summary['arms'][a]['diagnostic_kind_totals_before'],after=summary['arms'][a]['diagnostic_kind_totals_after']) for a in ARMS},ensure_ascii=False))+'</p>',
        '<p>总诊断数可能因为新增待审关系或新澄清而增加。引文、结构错误减少与协议内容纠正分别评价，不能仅按总数判好坏。</p>',
        '<h2>如何理解本次结果</h2><ul>',
        '<li>本轮检验的是新策略能否让原文有依据的纠正进入待审草稿，以及失败反馈能否继续推进。案例检索、允许纠正未确认字段、引文整理和反馈重试作为一整套机制比较，不能单独归因给某个组件。</li>',
        '<li>模型可能在文字中知道正确机制，结构补丁仍不完整或相互冲突。字段改变本身不能证明修复成功；下面保留每个改变对象的修改前后，便于按协议含义审阅。</li>',
        '<li>两组输入相同、源文相同、修复范围相同，统一使用生产入口的温度 0、输出上限 4500 和最多三轮、三次调用预算。旧策略按自身规则较早停止，因此实际调用量不同；不能把最终差值解释为案例检索单一组件的因果收益。对照组是当前代码中的旧策略兼容分支，未重新使用历史运行结果充作本轮对照。</li>',
        '<li>每个样本从相同的八类通用案例起步；回存经验保存但不在其他样本中复用。本轮是通用模板的冷启动检验，没有复现 ProtoCase 的完整历史案例库，不能外推为论文方法的最终效果。本轮调用生产后端运行时与真实 DeepSeek，不经过持久 HTTP 服务。</li>',
        '<li>原始 JSON 格式失败仍保留原状态。共同准备恢复完整片段及已完成问题、补空的引文元数据和已有关系集合，未补写密码操作或人工决定。这些准备变化不记成修复成果。</li>',
        '<li>每份草稿最多选择 16 个字段，优先消息载荷、组合项、引用和可追加关系。未选中的字段不在本轮修复范围；例如 KEM 写入 DH 的操作类型、票据生成者，并不一定进入允许修改范围。不能据此宣称上次内容评审指出的问题已经逐一修过。</li>',
        '<li>通用对称加密、KEM、KDF 等接口支持问题不能仅靠修复策略解决。涉及这些机制时，必须检查是否忠实保留原意，而不是用其他原语凑字段。</li></ul>',
        '<h2>停止原因</h2><table><tr><th>组别</th><th>停止原因及数量</th></tr>']
    for arm in ARMS:body.append('<tr><td>'+titles[arm]+'</td><td>'+esc(reason_text(summary['arms'][arm]['stop_reasons']))+'</td></tr>')
    body+=['</table><h2>各轮补丁停在哪里</h2><p><a href="failure-analysis.json">每轮失败消息、引入的诊断与案例选择</a>。下表按程序返回消息归类；引文格式拒绝并不等于模型没有理解原文。</p>',
           '<table><tr><th>组别</th><th>各轮结果分类</th><th>首轮发布 / 首轮结构变化</th><th>前轮失败后仍发布的轮次</th></tr>']
    for arm in ARMS:
        f=summary['failure_analysis'][arm]
        body.append('<tr><td>'+titles[arm]+'</td><td>'+esc(reason_text(f['round_reason_categories']))+'</td><td>'
                    +str(f['first_round_published_inputs'])+' / '+str(f['first_round_published_plan_changes'])+'</td><td>'
                    +str(f['published_after_failure_rounds'])+'</td></tr>')
    body+=['</table><p>其中，因缺少新引文而被拒绝、且缺引文的补丁都指向问题或引文元数据的轮次：'
        +'旧策略 '+str(summary['failure_analysis']['diagnostic_only']['metadata_only_missing_quote_rejections'])
        +'，新版 '+str(summary['failure_analysis']['case_guided']['metadata_only_missing_quote_rejections'])
        +'。这是补丁接口负担的直接证据，不能据此认定协议内容没读懂；也不表示去掉该限制后整份补丁就一定正确。</p>']
    body+=['<h2>18 个协议分别如何</h2><table><tr><th>协议</th><th>旧策略：待审 / 结构变化 / 调用</th><th>新版：待审 / 结构变化 / 调用</th></tr>']
    for case,arms in summary['protocols'].items():
        body.append('<tr><td>'+esc(case)+'</td>'+''.join('<td>'+str(arms[a]['published_inputs'])+' / '
            +str(arms[a]['plan_changed_inputs'])+' / '+str(arms[a]['calls'])+'</td>' for a in ARMS)+'</tr>')
    body+=['</table><p>每个协议每组均为 3 份初稿。</p><h2>对照原文看，实际改得如何</h2>',
           '<p>以下是 AI 内容评阅，与仍留空的人工确认和独立评审分开保存。<a href="source-reading-notes.json">完整评阅记录</a></p>']
    for note in summary['source_reading']['observations']:
        body+=['<details open><summary>'+esc(note['trial_id'])+' · '+esc(note['interpretation'])+'</summary>',
               '<p>有用的变化：'+esc(note.get('improvement','尚未评价'))+'</p>',
               '<p>仍有的问题：'+esc(note.get('remaining','待逐项阅读'))+'</p>',
               '<p><a href="'+note['source_path']+'">协议原文</a> · <a href="'+note['diff_path']+'">实际字段变化</a></p></details>']
    body+=['<h2>这些结果指向哪些改进</h2><ol>',
        '<li>把内部地址、引文排版等元数据整理与协议内容补丁分开，并剔除值未变的修改。减少整包补丁因一个元数据引文缺失而失败；事实性修改仍应能追溯到原文。</li>',
        '<li>按依赖关系一起修复载荷、加密输出和发送引用，特别检查“组合中每一项是否保留”和“加密生成者是否与转发者混淆”。Yahalom、Otway–Rees 的身份 A/B 在初稿被报为未声明引用，之后被直接删除，说明修复需要补声明、补绑定，而不是只降低引用错误数。</li>',
        '<li>补齐对称加密、KEM、KDF 等表示能力，并使用经过内容核对的跨协议修复案例。通用模板提供方向，但不足以填补这些类型和语义缺口。</li>',
        '<li>下一轮固定新的代码版本，使用独立协议或留出协议族，并分别移除案例检索、失败反馈和引文整理做消融。当前两组只能评价整套策略的结果，不能给单模块作有效性结论。</li></ol>',
        '<p>本轮运行期间未根据中间结果修改待测修复器，也未追加调用补跑失败样本。上述是后续改进方向。</p>',
        '<h2>协议结构变化：原文与前后对照</h2>']
    for row in sorted([r for r in rows if r['semantic_plan_changed']],key=lambda r:(r['trial_id'],r['arm'])):
        prefix='trials/'+row['trial_id']+'/'+row['arm']+'/'
        diff=read(out/prefix/'semantic-diff.json')
        body+=['<details><summary>'+esc(row['trial_id'])+' · '+titles[row['arm']]+' · '+str(len(diff))+' 个对象</summary>',
            '<p><a href="inputs/'+row['trial_id']+'/source.txt">原文</a> · <a href="'+prefix+'repair-result.json">每轮输入与反馈记录</a> · <a href="'+prefix+'draft-final.json">最终草稿</a></p>',
            '<pre>'+esc(json.dumps(diff,ensure_ascii=False,indent=2))+'</pre></details>']
    body+=['<h2>可复核性与范围</h2><p>本轮实际调用 '+str(summary['total_calls'])+' 次，观察到 '+str(summary['observed_tokens'])+' tokens；费用未获得账单确认。原始输入输出摘要、请求记录链与源码快照均检查。源码快照 '+str(summary['frozen_source_files'])+' 个文件。</p>',
        '<p>模型请求标识与服务返回标识分别保存：'+esc(json.dumps({a:dict(requested=summary['arms'][a]['requested_models'],returned=summary['arms'][a]['returned_models']) for a in ARMS},ensure_ascii=False))+'。服务返回标识不代表固定模型版本，报告按实际响应记录。</p>',
        '<p>生产证据检查中未通过的项：'+esc(json.dumps(summary['production_evidence_check_failures'],ensure_ascii=False))+'。原记录和检查结果均保留；额外逐项核对了实际请求中的原文、案例和失败反馈，没有将检查失败改写成通过。</p>',
        '<p>具体原因是通用上下文提取器尚未识别本模块的 case_guidance 字段，派生的 context.json 为空；实际请求中案例和反馈有单独保存，并与 retrieval.json 逐项核对。额外检查只说明内容随请求送出，不说明模型已采用。该记录接口问题在本轮冻结代码中未改动。</p>',
        '<p><a href="REPRODUCE.txt">复核说明</a>。本目录另保存完整 evidence.zip 与 archive-validation.json。</p>',
        '<p>本轮没有执行原生编译、Lean 或 Tamarin 的安全证明；也没有用待测协议的参考模型引导修复。</p></html>']
    (out/'analysis.html').write_text('\n'.join(body),encoding='utf-8')


def package(out):
    selected=[]
    for p in sorted(out.rglob('*')):
        if not p.is_file() or p.suffix in ('.zip','.tmp','.pyc') or any(part.startswith('.') or part=='__pycache__' for part in p.relative_to(out).parts):continue
        if p.name in ('shareable-manifest.json','archive-validation.json'):continue
        if 'key' in p.name.lower() and p.suffix not in ('.py','.lean','.json','.html','.txt'):continue
        selected.append(p)
    manifest={p.relative_to(out).as_posix():sha(p) for p in selected}
    assert all('.host-evidence-key' not in name and not name.endswith(('/.env','/.env.local')) for name in manifest)
    save(out/'shareable-manifest.json',manifest)
    target=out/'evidence.zip'
    with zipfile.ZipFile(target,'w',zipfile.ZIP_DEFLATED) as z:
        for p in selected:z.write(p,p.relative_to(out).as_posix())
        z.write(out/'shareable-manifest.json','shareable-manifest.json')
    with zipfile.ZipFile(target) as z:
        assert z.testzip() is None
        for name,digest in manifest.items():assert hashlib.sha256(z.read(name)).hexdigest()==digest,name
    save(out/'archive-validation.json',dict(files=len(selected),bytes=target.stat().st_size,sha256=sha(target),
        crc_and_all_member_hashes_checked=True,host_secret_keys_excluded=True))


if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);p.add_argument('--package',action='store_true')
    a=p.parse_args();audit(a.output.resolve())
    if a.package:package(a.output.resolve())
