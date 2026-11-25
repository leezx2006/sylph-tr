"""Audit retained AutoSM inputs/outputs and prepare unsigned human review forms."""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import html
import json
import os
from pathlib import Path
import sys
import zipfile


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def write(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding='utf-8')


def prepare_review(output, rows, registration):
    labels = dict(participants='参与者', cryptography='密码操作', initial_trust='初始知识与信任',
                  interaction='交互过程', state_and_threat='状态与威胁', goals='功能与安全目标')
    statuses = dict(registered_not_started='尚未开始', draft_requires_correction='草稿需修正',
                    awaiting_review='待人工审阅', extraction_failed='未形成有效草稿', execution_error='执行异常')
    template = dict(schema_version='sylph-tr.autosm18-unsigned-review/1.0',
                    authority='unsigned review notes; not a backend confirmation or fidelity certificate',
                    reviewed_by=None, independent_reviewer=None, entries=[])
    esc = lambda value: html.escape(str(value))
    body = ['<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>AutoSM 18 待审阅材料</title>',
            '<style>body{max-width:1150px;margin:32px auto;padding:18px;font:15px/1.7 system-ui;color:#203047}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f3f6fa;padding:14px}label{display:block;margin:14px 0}textarea{display:block;box-sizing:border-box;width:100%;min-height:70px;padding:10px}details{margin:16px 0;border:1px solid #cbd6e0;padding:12px}summary{cursor:pointer;font-weight:bold}button{padding:10px 20px;margin:8px}blockquote{border-left:3px solid #7199bc;margin:10px 0;padding-left:14px}.pending{background:#fff3dd;padding:16px}a{color:#165d91}</style>',
            '<h1>AutoSM 18：需求与独立评审留空表</h1>',
            '<p class="pending">审阅人、逐类结论、澄清答案和独立评审意见均为空。可展开各协议与重复查看原文、六类草稿和阻塞问题。填写后点击导出保存 JSON。本页面不向后端提交确认，也不会改变原始实验结果。</p>',
            '<p><a href="review-template.json">下载空白审阅模板</a> · <a href="analysis.html">实验分析</a> · <a href="report.html">逐项运行记录</a></p>',
            '<label>需求审阅人（留空待填）<textarea data-field="reviewed_by"></textarea></label>',
            '<label>独立评审人（留空待填）<textarea data-field="independent_reviewer"></textarea></label>',
            '<button onclick="exportReview()">导出已填写的审阅 JSON</button><span id="save-status"></span>']
    for case in registration['cases']:
        cid = case['case_id']
        source = (output / 'prepared-inputs' / (cid + '.txt')).read_text(encoding='utf-8')
        body += [f'<h2>{esc(cid)} · {esc(case["filename"])}</h2>',
                 '<details><summary>协议原文与文件依据</summary>',
                 '<p>官方文件 SHA256：<code>' + esc(case['file_sha256']) + '</code></p>',
                 '<p>实际输入 SHA256：<code>' + esc(case.get('effective_text_sha256')) + '</code></p>',
                 '<pre>' + esc(source) + '</pre></details>']
        for row in sorted((r for r in rows if r['case_id'] == cid and r['arm'] == 'S'), key=lambda r: r['repeat']):
            trial_id = row['trial_id']
            path = output / 'trials' / trial_id / 'draft-final.json'
            draft = read(path) if path.exists() else {}
            entry = dict(trial_id=trial_id, clarification_id=draft.get('clarification_id'),
                         draft_sha256=draft.get('draft_sha256'), source_sha256=draft.get('source_sha256'),
                         requirement_decision=None, requirement_notes='',
                         section_reviews={key: dict(decision=None, correction='', notes='') for key in labels},
                         answers=[], independent_fidelity_decision=None, independent_fidelity_notes='')
            body += [f'<details><summary>重复 {row["repeat"]} · {esc(statuses.get(row["status"],row["status"]))} · {esc(row.get("issue_count", ""))} 个诊断</summary>',
                     f'<p><a href="trials/{trial_id}/input.json">调用输入</a> · <a href="trials/{trial_id}/draft-initial.json">首次草稿</a> · <a href="trials/{trial_id}/draft-final.json">最终草稿</a></p>',
                     '<p>草稿绑定：<code>' + esc(draft.get('draft_sha256', '未形成有效草稿')) + '</code></p>']
            direct_id = f'{cid}-r{row["repeat"]:02}-D'
            direct_links = [f'<a href="trials/{direct_id}/{name}">{label}</a>' for name, label in
                            [('input.json','直接生成输入'),('response.json','直接生成原始响应'),('model.spthy','直接生成模型')]
                            if (output/'trials'/direct_id/name).exists()]
            if direct_links:
                body.append('<p>' + ' · '.join(direct_links) + '</p>')
            initial_path = output / 'trials' / trial_id / 'draft-initial.json'
            initial = read(initial_path) if initial_path.exists() else {}
            identities = {x.get('extraction',{}).get('model_call_identity') for x in (initial, draft)} - {None}
            wire_links = []
            for identity in sorted(identities):
                for response_path in sorted((output/'backend/model-calls'/identity).glob('*/response.json')):
                    for name, label in [('request.json','实际发送请求'),('response.json','完整提供方响应')]:
                        relative = (response_path.parent/name).relative_to(output).as_posix()
                        wire_links.append(f'<a href="{relative}">{label} {esc(response_path.parent.name[:8])}</a>')
            if wire_links:
                body.append('<p>' + ' · '.join(wire_links) + '</p>')
            for key, label in labels.items():
                section = draft.get('sections', {}).get(key, {})
                body += ['<h3>' + esc(label) + '</h3>', '<pre>' + esc(section.get('text', '本次未形成该类可审阅草稿，请查看原始响应与执行诊断。')) + '</pre>']
                quotes = list(dict.fromkeys(x.get('quote', '') for x in section.get('source_spans', []) if x.get('quote')))
                if quotes:
                    body += ['<details><summary>原文依据（仅定位，仍需核对含义）</summary>' +
                             ''.join('<blockquote>' + esc(q) + '</blockquote>' for q in quotes) + '</details>']
                body.append(f'<label>{esc(label)}审阅结论 / 修改意见（留空）<textarea data-trial="{trial_id}" data-section="{key}"></textarea></label>')
            body += ['<h3>待澄清与诊断</h3>']
            for index, issue in enumerate(draft.get('issues', [])):
                question = dict(index=index, diagnostic_id=issue.get('diagnostic_id'), target=issue.get('target'),
                                code=issue.get('code'), question=issue.get('question'), answer=None,
                                source_gap_classification=None, proposed_value=None)
                entry['answers'].append(question)
                body += ['<p><strong>' + esc(issue.get('code')) + '</strong> · <code>' + esc(issue.get('target')) + '</code><br>' + esc(issue.get('question')) + '</p>',
                         f'<textarea data-trial="{trial_id}" data-question="{index}" aria-label="待澄清答案"></textarea>']
            body += [f'<label>需求整体结论（留空）<textarea data-trial="{trial_id}" data-key="requirement_decision"></textarea></label>',
                     f'<label>独立忠实性评审意见（留空）<textarea data-trial="{trial_id}" data-key="independent_fidelity_notes"></textarea></label>', '</details>']
            template['entries'].append(entry)
    write(output / 'review-template.json', template)
    encoded = json.dumps(template, ensure_ascii=False).replace('<', '\\u003c')
    body.append('<script>const base=' + encoded + ''';
function exportReview(){
 const value=JSON.parse(JSON.stringify(base));
 document.querySelectorAll('textarea').forEach(el=>{
  if(el.dataset.field){value[el.dataset.field]=el.value||null;return;}
  const entry=value.entries.find(x=>x.trial_id===el.dataset.trial);if(!entry)return;
  if(el.dataset.section){entry.section_reviews[el.dataset.section].notes=el.value;}
  else if(el.dataset.question!==undefined){entry.answers[Number(el.dataset.question)].answer=el.value||null;}
  else if(el.dataset.key){entry[el.dataset.key]=el.value||null;}
 });
 const link=document.createElement('a');const url=URL.createObjectURL(new Blob([JSON.stringify(value,null,2)],{type:'application/json;charset=utf-8'}));
 link.href=url;link.download='autosm18-review-notes.json';link.click();setTimeout(()=>URL.revokeObjectURL(url),2000);
 document.getElementById('save-status').textContent='已请求下载，请保留文件；尚未提交后端确认。';
}
</script></html>''')
    (output / 'review.html').write_text('\n'.join(body), encoding='utf-8')
    return len(template['entries'])


def audit(output, archive=False):
    registration = read(output / 'registration.json')
    rows = read(output / 'results.json')
    state = read(output / 'status.json')
    if archive and state['status'] == 'running':
        raise ValueError('Do not archive a running experiment')
    snapshot = output / 'source-snapshot'
    sys.path.insert(0, str(snapshot / 'src'))
    from sylph_tr.verification.model_call_evidence import verify_model_call_directory
    source_checks = {name: digest(snapshot / name) == expected for name, expected in registration['source_manifest'].items()}
    input_checks = {}
    for case in registration['cases']:
        raw = (output / 'inputs/benchmark' / case['filename']).read_bytes()
        prepared = output / 'prepared-inputs' / (case['case_id'] + '.txt')
        input_checks[case['case_id']] = (hashlib.sha256(raw).hexdigest() == case['file_sha256'] and
            digest(prepared) == case['effective_text_sha256'] and
            prepared.read_bytes() == raw.decode('utf-8-sig').strip().encode('utf-8'))
    evidence = [verify_model_call_directory(path.parent) for path in sorted((output / 'backend/model-calls').glob('*/*/evidence.json'))]
    write(output / 'call-evidence-validation.json', evidence)
    calls = []
    empty_context_diagnostics = 0
    integrity_count = 0
    for item in evidence:
        path = Path(item['directory'])
        receipt, request, response = read(path / 'evidence.json'), read(path / 'request.json'), read(path / 'response.json')
        failed = [name for name, passed in item['checks'].items() if not passed]
        hashes_valid = all(passed for name, passed in item['checks'].items()
                           if name == 'record_chain' or name.endswith('_sha256'))
        integrity_count += hashes_valid
        empty_context_only = (failed == ['context_in_prompt'] and read(path/'context.json') == {}
                              and read(path/'retrieval.json') == {})
        empty_context_diagnostics += empty_context_only
        message = response.get('choices', [{}])[0].get('message', {})
        raw_content = message.get('content') if isinstance(message, dict) else None
        text_path = None
        if isinstance(raw_content, str):
            target = output / 'call-output-texts' / (str(receipt.get('model_call_id')) + '.txt')
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw_content.encode('utf-8'))
            text_path = target.relative_to(output).as_posix()
        calls.append(dict(call_id=receipt.get('model_call_id'), workflow_id=receipt.get('workflow_id'),
                          evidence_directory=str(path.relative_to(output)).replace('\\', '/'),
                          model_requested=request.get('model'), model_returned=response.get('model'),
                          temperature=request.get('temperature'), max_tokens=request.get('max_tokens'),
                          response_format=request.get('response_format',{}).get('type'),
                          raw_output_text=text_path,
                          usage=response.get('usage'), finish_reason=response.get('choices', [{}])[0].get('finish_reason'),
                          success=receipt.get('success'), hashes_valid=hashes_valid,
                          production_verifier_passed=item['passed'], failed_checks=failed,
                          empty_context_diagnostic=empty_context_only))
    write(output / 'call-index.json', calls)
    effective_configurations = [dict(temperature=t, max_tokens=m, response_format=f,
                                    calls=sum(c['temperature']==t and c['max_tokens']==m and c['response_format']==f for c in calls))
                                for t,m,f in sorted({(c['temperature'],c['max_tokens'],c['response_format']) for c in calls})]
    counts = {arm: dict(Counter(r['status'] for r in rows if r['arm'] == arm)) for arm in ('S', 'S0', 'D')}
    diagnostics = Counter()
    comparisons = []
    for row in rows:
        if row['arm'] != 'S':
            continue
        diagnostics.update(row.get('issue_codes', {}))
        partner = next((r for r in rows if r['case_id'] == row['case_id'] and r['repeat'] == row['repeat'] and r['arm'] == 'S0'), None)
        comparisons.append(dict(case_id=row['case_id'], repeat=row['repeat'],
            paired_initial_hash_matches=bool(partner and row.get('shared_initial_draft_sha256') and
                row.get('shared_initial_draft_sha256') == partner.get('shared_initial_draft_sha256')),
            S_issues=row.get('issue_count'), S0_issues=partner.get('issue_count') if partner else None,
            repair_started=row.get('repair_started'), fidelity_effect='not_established'))
    write(output / 'repair-paired-diagnostics.json', comparisons)
    repair_jobs = [read(path) for path in sorted((output/'trials').glob('*-S/repair-result.json'))]
    repair_statistics = dict(jobs=len(repair_jobs), rounds=sum(len(job.get('rounds',[])) for job in repair_jobs),
        stop_reasons=dict(Counter(job.get('stop_reason') for job in repair_jobs)),
        paired_diagnostic_decreases=sum(isinstance(pair['S_issues'],int) and isinstance(pair['S0_issues'],int)
                                      and pair['S_issues'] < pair['S0_issues'] for pair in comparisons),
        fidelity_improvement='not_independently_evaluated')
    write(output/'repair-statistics.json', repair_statistics)
    if state['status'] != 'running':
        write(output/'module-experiments.json', [
            dict(experiment='E1',status='automatic_candidate_phase_recorded_user_review_pending',registered_trials=162,
                 final_system_success_rate=None),
            dict(experiment='E2',status='initial_and_final_review_artifacts_saved_independent_scoring_pending',
                 precision=None,recall=None),
            dict(experiment='E3',status='awaiting_independently_audited_environment_and_action_plans',registered_tasks=18),
            dict(experiment='E4',status='awaiting_confirmed_workflows_and_corpus_isolation',registered_trials=54),
            dict(experiment='E5',status='awaiting_independently_audited_valid_models',registered_tasks=18),
            dict(experiment='E6',status='paired_diagnostic_and_repair_traces_saved',statistics=repair_statistics)])
    review_count = prepare_review(output, rows, registration)
    usage = [c['usage'].get('total_tokens') if isinstance(c.get('usage'), dict) else None for c in calls]
    validation = dict(audited_utc=datetime.now(timezone.utc).isoformat(),
        registered_trials=len(rows), expected_trials=162, trial_ids_unique=len({r['trial_id'] for r in rows}) == len(rows),
        frozen_sources_unchanged=all(source_checks.values()), frozen_source_files=len(source_checks),
        original_and_effective_inputs_valid=all(input_checks.values()), input_checks=input_checks,
        provider_attempts=len(calls), call_evidence_passed=sum(e['passed'] for e in evidence),
        call_hash_integrity_passed=integrity_count, empty_context_only_diagnostics=empty_context_diagnostics,
        observed_tokens=sum(x for x in usage if isinstance(x, int)), attempts_missing_usage=sum(x is None for x in usage),
        outcome_counts=counts, blank_review_entries=review_count,
        repair_statistics=repair_statistics,
        independent_fidelity_review='pending', official_tamarin='blocked_by_actual_memory_enforcement_preflight',
        model_returned_ids=sorted({str(c['model_returned']) for c in calls}),
        effective_configurations=effective_configurations,
        comparison_scope='stage execution and diagnostic records; no same-sampling end-to-end superiority claim',
        caveat='provider-reported model IDs are not immutable model revision attestations')
    write(output / 'artifact-validation.json', validation)
    esc = lambda value: html.escape(str(value))
    content = ['<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>AutoSM DeepSeek 实验分析</title>',
        '<style>body{max-width:1100px;margin:36px auto;padding:20px;font:16px/1.8 system-ui;color:#203047}table{border-collapse:collapse;width:100%;margin:20px 0}td,th{border:1px solid #ccd7e3;padding:10px;text-align:left}th{background:#eaf0f8}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f3f6fa;padding:16px}.notice{background:#fff1d9;padding:18px}a{color:#17588e}</style>',
        '<h1>AutoSM 18 × 当前项目 × DeepSeek：阶段实验报告</h1>',
        '<p class="notice">本报告保留真实调用和所有失败。生产解译、允许的修复、直接生成已按实际记录；需求确认与独立评审留空。原生编译、RAG对照与故障实验需后续准入，官方 Tamarin 的硬内存约束预检仍未通过。这里没有完整系统成功率或安全正确性结论。</p>',
        '<p><a href="review.html">打开明早待填写审阅表</a> · <a href="review-template.json">空白 JSON 模板</a> · <a href="report.html">逐项记录</a> · <a href="call-index.json">调用输入输出索引</a> · <a href="artifact-validation.json">数据完整性审计</a></p>',
        '<table><tr><th>组</th><th>登记数</th><th>实际阶段结果</th></tr>']
    for arm in ('S', 'S0', 'D'):
        content.append('<tr><td>' + arm + '</td><td>' + str(sum(counts[arm].values())) + '</td><td>' + esc(json.dumps(counts[arm], ensure_ascii=False)) + '</td></tr>')
    content += ['</table><p>S：当前六类解译与有界修复；S0：共享首次草稿、无诊断模型修复；D：相同协议文本的直接生成基线。共享数据不算两次模型调用。原文首尾空白的显式处理对所有组一致，官方原文件完整保留。</p>',
        '<h2>证据与用量</h2><p>call_hash_integrity_passed 仅统计请求、响应、原文及记录链等哈希完整性；call_evidence_passed 保留生产证据验证器的完整结果。空 context/retrieval 未作为独立 JSON 子对象出现在提示中时，生产验证器仍可能报告 context_in_prompt=false；这里保留此诊断，不修改验证器或提升为通过。</p><pre>' + esc(json.dumps(validation, ensure_ascii=False, indent=2)) + '</pre>',
        '<p>实际采样配置以 call-index.json 和每次 wire request 为准：生产解译使用 temperature=0、4500 输出 token 上限、90 秒超时；D 基线使用 temperature=0.2、较高输出上限、180 秒超时。本轮因此只报告阶段执行与诊断，不能声称相同采样设置下的系统优势。正式端到端对照需在需求审阅后统一采样设置并重新冻结配置。</p>',
        '<h2>完整方案的各项状态</h2><pre>' + esc(json.dumps(read(output/'module-experiments.json'),ensure_ascii=False,indent=2)) + '</pre>',
        '<h2>S 组最终诊断代码（不等于独立正确性评分）</h2><pre>' + esc(json.dumps(dict(diagnostics.most_common()),ensure_ascii=False,indent=2)) + '</pre>',
        '<p>首轮适配故障数据保留在相邻的 run01，并有 run-disposition.json 说明，不与本轮混算。两个预检目录也保留。需求审阅与独立评审由用户后续安排。</p>']
    if archive:
        content.append('<p><a href="input-output.zip">输入输出包</a> · <a href="evidence.zip">完整可分享证据包</a> · <a href="archive-receipts.json">压缩包哈希</a></p>')
    content.append('</html>')
    (output / 'analysis.html').write_text('\n'.join(content), encoding='utf-8')
    if archive:
        root = Path(__file__).resolve().parents[2]
        sys.path.insert(0, str(root / 'src'))
        from sylph_tr.runtime.api.server import _load_env_file
        for name in ('.env', '.env.local'):
            _load_env_file(root / name)
        secrets = [s.encode() for s in (os.getenv('DEEPSEEK_API_KEY'), os.getenv('SYLPH_TR_CONSOLE_TOKEN')) if s]
        auth = root / '.local/console-auth/backend-token.txt'
        if auth.exists():
            secrets.append(auth.read_bytes().strip())
        excluded = []
        paths = []
        for path in output.rglob('*'):
            if not path.is_file():
                continue
            rel = path.relative_to(output)
            if path.suffix in {'.zip', '.pyc', '.tmp'} or '__pycache__' in rel.parts or '.tmp' in rel.parts:
                continue
            if path.name in {'.host-evidence-key', 'archive-receipts.json', 'evidence-index.json'}:
                excluded.append(rel.as_posix())
                continue
            raw = path.read_bytes()
            if any(secret and secret in raw for secret in secrets):
                raise ValueError('Credential detected; archive stopped without printing the credential: ' + str(rel))
            paths.append(path)
        write(output / 'evidence-index.json', dict(files=[dict(path=p.relative_to(output).as_posix(), bytes=p.stat().st_size, sha256=digest(p)) for p in paths],
             excluded=excluded, note='Local host signing key retained locally but excluded from shareable archives; no API credentials copied.'))
        paths.append(output / 'evidence-index.json')
        receipts = []
        for name, selected in [('evidence.zip', paths), ('input-output.zip', [p for p in paths if p.relative_to(output).parts[0] in {'inputs','prepared-inputs','trials','backend','call-output-texts'} and '.host-evidence-key' not in p.name])]:
            target = output / name
            with zipfile.ZipFile(target, 'x', compression=zipfile.ZIP_DEFLATED) as archive_file:
                for path in selected:
                    archive_file.write(path, path.relative_to(output).as_posix())
            with zipfile.ZipFile(target) as archive_file:
                assert archive_file.testzip() is None
                for path in selected:
                    assert hashlib.sha256(archive_file.read(path.relative_to(output).as_posix())).hexdigest() == digest(path)
            receipts.append(dict(file=name, files=len(selected), bytes=target.stat().st_size, sha256=digest(target), crc_and_member_hashes_verified=True))
        write(output / 'archive-receipts.json', receipts)
    print(json.dumps(validation, ensure_ascii=False))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--archive', action='store_true')
    args = parser.parse_args()
    audit(args.output.resolve(), args.archive)
