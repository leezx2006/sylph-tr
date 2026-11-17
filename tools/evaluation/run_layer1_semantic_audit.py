"""Reproduce the frozen eight-family, model-assisted semantic evaluation offline.

Assessor decisions are versioned inputs under the audit directory. This command
validates their evidence, replays current mechanical checks, and renders reports;
it neither calls a model nor automatically determines semantic entailment.
"""
import argparse
from collections import Counter
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import html
import importlib.util
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'src'), str(Path(__file__).resolve().parent)]
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_source_repair import inspect_candidate
from layer1_experiment_metrics import pointer
from layer1_semantic_evaluation import aggregate_rows, validate_rows


def read(path):
    return json.loads(path.read_text(encoding='utf-8'))


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')


def load_module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PREFIXES = {'p': 'participants/facts', 'c': 'cryptography/facts', 't': 'initial_trust/facts',
            'i': 'interaction/facts', 'f': 'goals/functional_facts', 's': 'goals/security_facts',
            'h': 'state_and_threat/threat_facts', 'z': 'state_and_threat/state_facts'}


def path_expanded(path):
    if path.startswith('/'):
        return path
    if path.startswith('@'):
        return '/sections/' + path[1:] + '/text'
    return '/structure/modules/' + PREFIXES[path[0]] + '/' + path[1:]


def get_source(out, case):
    return read(out / 'evidence/cases' / case / 'request.json')['natural_language']


def make_units(out, inv, plan, sem):
    all_units, contexts, coverage = {}, {}, []
    for case in inv['cases']:
        caseid = case['case_id']
        source = get_source(out, caseid)
        catfile = next((out / 'evidence/runs').glob(caseid + '*/source-catalog.json'))
        catalog = read(catfile)['segments']
        segments = {int(s['id'].split('_')[-1]): s for s in catalog}
        refs = read(out / 'evidence/cases' / caseid / 'reference-claims.json')['claims']
        refs = {r['id'].rsplit('_', 1)[-1]: r for r in refs}
        units, ctx, segment_to_units = [], [], {}
        for local, number_string in plan.GROUPS[caseid].items():
            selected = [segments[int(n)] for n in number_string.split(',')]
            unitid = caseid + '_' + local
            evidence = [{'start': s['start'], 'end': s['end'], 'quote': s['text'],
                         'start_line': source.count('\n', 0, s['start']) + 1,
                         'end_line': source.count('\n', 0, s['end']) + 1,
                         'segment_id': s['id']} for s in selected]
            for span in evidence:
                assert source[span['start']:span['end']] == span['quote']
                segment_to_units.setdefault(span['segment_id'], []).append(unitid)
            if local.startswith('b'):
                ctx.append({'unit_id': unitid, 'source_evidence': evidence,
                            'classification': 'background_heading_or_illustrative_example',
                            'model_preliminary_judgment': '不作为强制建模行为；保留原文供审查是否被不当泛化。各可执行约束在 c/e 单元另行评分。',
                            'authority': 'model_assisted_preliminary', 'human_decision': None})
                continue
            if local.startswith('c'):
                ref = refs[local]
                meaning = ref['meaning']
                if caseid == 'device_01' and local == 'c06':
                    meaning = 'Confidential clients authenticate as at the token endpoint; public clients provide client_id to identify themselves.'
                classification = 'normative_requirement' if any(w in meaning for w in ['MUST', 'SHOULD', 'SHALL', 'REQUIRED', 'MAY', 'RECOMMENDED']) else 'fact_description'
                important = True
            else:
                meaning, classification, important = plan.EXTRAS[caseid][int(local[1:])-1]
            units.append({'unit_id': unitid, 'case_id': caseid, 'protocol': case['protocol'],
                          'source_sha256': case['source_sha256'], 'source_version': 'frozen-20260930-unchanged',
                          'assertion': meaning, 'classification': classification, 'important': important,
                          'importance_reason': 'Protocol-model behavior/typing/binding relevant' if important else 'Explanatory context or implementation advice; retained separately',
                          'source_evidence': evidence, 'semantic_facets': sem.facets(caseid, local, meaning),
                          'context_and_inheritance': plan.CONTEXT_NOTES[case['protocol']],
                          'reference_authority': 'model_assisted_source_interpretation_not_independent_gold',
                          'prior_reference_id': caseid + '_' + local if local.startswith('c') else None,
                          'human_decision': None})
        missing = set(s['id'] for s in catalog) - set(segment_to_units)
        if missing:
            raise ValueError(f'Unclassified frozen source segments {caseid}: {sorted(missing)}')
        positions = set(i for s in catalog for i in range(s['start'], s['end']))
        unsegmented = [i for i, ch in enumerate(source) if not ch.isspace() and i not in positions]
        coverage.append({'case_id': caseid, 'source_characters': len(source), 'source_segments': len(catalog),
                         'segments_disposed': len(segment_to_units), 'unclassified_segments': sorted(missing),
                         'nonwhitespace_characters_outside_catalog': len(unsegmented),
                         'units': len(units), 'context_groups': len(ctx),
                         'segment_to_units': segment_to_units,
                         'limit': 'Coverage of this declared source-unit inventory, not proof of complete independent semantic gold.'})
        all_units[caseid] = units
        contexts[caseid] = ctx
    write(out / 'source-units.json', all_units)
    write(out / 'source-context-ledger.json', contexts)
    write(out / 'source-coverage.json', coverage)
    return all_units, contexts, coverage


def mechanical(candidate, source):
    inspection = inspect_candidate(candidate, source_text=source)
    return {'json_parsed': isinstance(candidate, dict), 'schema_passed': inspection['schema_passed'],
            'mechanical_passed': bool(inspection['schema_passed'] and not inspection['structural_conflicts']
                                      and not inspection['nonlocal_error_paths']),
            'inspection': inspection, 'semantic_fidelity_passed': False, 'security_verified': False}


def assess(out, inv, all_units, decisions):
    stage_by_id = {s['stage_id']: s for s in inv['stages']}
    audits, replay = {}, {}
    for trial in inv['logical_trials']:
        runid, case = trial['run_id'], trial['case_id']
        stageid = runid + '--initial'
        candidate = read(out / 'candidates' / (stageid + '.json'))
        source = get_source(out, case)
        priorfile = ROOT / 'artifacts/layer1-cross-protocol-20260930/assessments' / (runid + '-first.json')
        prior = read(priorfile)
        assert prior['candidate_sha256'] == canonical_sha256(candidate)
        if prior.get('independent_source_review_completed'):
            raise ValueError('Unexpected prior independent authority; inspect manually')
        dest = out / 'evidence/prior-model-assessments' / priorfile.name
        write(dest, prior)
        priors = {r['claim_id'].rsplit('_', 1)[-1]: r for r in prior.get('claim_results', [])}
        rows = []
        for unit in all_units[case]:
            local = unit['unit_id'].rsplit('_', 1)[-1]
            previous = priors.get(local)
            if not isinstance(candidate, dict):
                verdict, reason, paths = 'unavailable', '本次首次响应不能形成可读取候选；保留在计划分母，不判作语义遗漏或正确。', []
            elif local.startswith('e'):
                verdict, reason, paths = decisions.EXTRA_ROWS[runid][int(local[1:])-1]
                paths = [path_expanded(p) for p in paths]
            else:
                verdict, reason, paths = previous['verdict'], previous['reason'], list(previous['evidence_paths'])
                if verdict == 'inconclusive':
                    verdict = 'undecided'
                override = decisions.OVERRIDES.get(runid, {}).get(local)
                if override:
                    verdict, reason, added = override
                    paths = list(dict.fromkeys(paths + [path_expanded(p) for p in added]))
                else:
                    reason = '本轮对照原文、结构及模块叙述后保留此初审：' + reason
            rows.append({'unit_id': unit['unit_id'], 'run_id': runid, 'stage_id': stageid,
                         'source_sha256': text_sha256(source), 'candidate_sha256': canonical_sha256(candidate),
                         'important': unit['important'], 'verdict': verdict, 'reason': reason,
                         'evidence_paths': paths, 'evidence_values': [{'path': p, 'value': pointer(candidate, p)} for p in paths],
                         'authority': 'model_assisted_preliminary', 'human_decision': None,
                         'dispute_status': 'not_independently_adjudicated',
                         'prior_model_verdict': previous['verdict'] if previous else None,
                         'decision_provenance': 'current_source_and_candidate_recheck_of_prior_model_row' if previous else 'current_source_first_supplement',
                         'not_blind': True})
        validate_rows(all_units[case], rows, source, candidate)
        audit = {'stage_id': stageid, 'run_id': runid, 'case_id': case, 'rows': rows,
                 'summary': aggregate_rows(rows), 'assessor': 'Codex current model; model-assisted preliminary review',
                 'human_semantic_approval': False, 'assessment_sha256': canonical_sha256(rows)}
        audits[stageid] = audit
        replay[stageid] = mechanical(candidate, source)
    pair_reviews = []
    for edge in inv['verified_applied_edges']:
        runid, case = edge['run_id'], edge['case_id']
        parent_stage = next(s for s in inv['stages'] if s['attempt_sha256'] == edge['parent_attempt_sha256'])
        child_stage = next(s for s in inv['stages'] if s['attempt_sha256'] == edge['child_attempt_sha256'])
        parent = read(out / 'candidates' / (parent_stage['stage_id'] + '.json'))
        child = read(out / 'candidates' / (child_stage['stage_id'] + '.json'))
        expected = deepcopy(parent)
        newobject = child['structure']['objects'][-1]
        assert newobject['kind'] == 'message' and newobject['name'] == 'provisioning step'
        expected['structure']['objects'].append(newobject)
        expected['structure']['modules']['interaction']['facts'][0]['fields']['message']['value'] = newobject['id']
        assert canonical_sha256(expected) == canonical_sha256(child), 'Unreviewed additional child differences'
        changedpaths = ['/structure/objects/' + str(len(parent['structure']['objects'])),
                        '/structure/modules/interaction/facts/0/fields/message/value']
        audit = deepcopy(audits[parent_stage['stage_id']])
        audit.update(stage_id=child_stage['stage_id'], parent_assessment_sha256=audit['assessment_sha256'])
        for row in audit['rows']:
            row.update(stage_id=child_stage['stage_id'], candidate_sha256=canonical_sha256(child),
                       decision_provenance='parent_judgment_carried_after_exhaustive_two_path_diff_review')
            row['evidence_values'] = [{'path': p, 'value': pointer(child, p)} for p in row['evidence_paths']]
        validate_rows(all_units[case], audit['rows'], get_source(out, case), child)
        audit['assessment_sha256'] = canonical_sha256(audit['rows'])
        audits[child_stage['stage_id']] = audit
        replay[child_stage['stage_id']] = mechanical(child, get_source(out, case))
        pair_reviews.append({**edge, 'parent_stage_id': parent_stage['stage_id'], 'child_stage_id': child_stage['stage_id'],
                             'changed_paths': changedpaths, 'complete_diff_verified': True,
                             'mechanical_reference_faults_resolved': 1,
                             'source_unit_verdicts_improved': 0, 'source_unit_verdicts_worsened': 0,
                             'correct_source_units_preserved': sum(r['verdict']=='preserved' for r in audit['rows']),
                             'new_semantic_issue_confirmed_by_model_preliminary_review': 0,
                             'new_unresolved_modeling_choices': 1,
                             'reason': '补丁增加 provisioning step 的 message 对象并替换引用。原无依据 sender/receiver、其他语义错误保留。新建抽象消息是否可作为建模选择尚待裁决，不能将它当作源文明示线缆消息。',
                             'human_decision': None, 'authority': 'model_assisted_preliminary',
                             'source_semantic_repair_success': False})
    for identity, audit in audits.items():
        write(out / 'assessments' / (identity + '.json'), audit)
    write(out / 'current-mechanical-replay.json', replay)
    write(out / 'paired-repair-effects.json', pair_reviews)
    return audits, replay, pair_reviews


def render(out, inv, units, contexts, audits, replay, decisions):
    labels = {'preserved':'含义保留','partial':'部分保留','omitted':'重要信息遗漏','changed':'对象/条件/方向/强度/范围变化',
              'unsupported':'无依据新增或错误解释','unavailable':'无有效候选，无法语义评分','undecided':'仍需裁决',
              'context_insufficient':'来源上下文不足','representation_unsupported':'表示能力不支持'}
    css = '<style>body{font:16px/1.6 system-ui;max-width:1600px;margin:32px auto;padding:0 24px;color:#152435}table{border-collapse:collapse;width:100%}td,th{border:1px solid #bccbd6;padding:12px;vertical-align:top}th{background:#e6eff6}pre{white-space:pre-wrap;overflow-wrap:anywhere;max-height:500px;overflow:auto}textarea{width:95%;min-height:110px}details{margin:10px 0}.note{background:#fff2cc;padding:14px}small{color:#53697b}</style>'
    def esc(s):return html.escape(str(s))
    def detail(title, content):return '<details><summary>'+esc(title)+'</summary><pre>'+esc(content)+'</pre></details>'
    links = []
    for case in inv['cases']:
        cid = case['case_id']; parts = ['<!doctype html><meta charset="utf-8">',css,'<title>'+cid+' 审计</title><h1>'+cid+' 原文—候选—初审</h1>',
          '<p class="note">模型辅助初审；非独立金标、非盲评、非人工确认。人工栏保持空白，网页输入不会自动保存或签发生产审核。请在另存的独立判定包中提交结论。</p>',
          '<p>Source SHA256: '+case['source_sha256']+'</p>', detail('完整冻结英文输入', get_source(out,cid)),
          '<p>'+esc(decisions.FAMILY_FINDINGS[case['protocol']])+'</p>']
        unitmap = {u['unit_id']:u for u in units[cid]}
        for audit in sorted((a for a in audits.values() if a['case_id']==cid),key=lambda a:a['stage_id']):
            stageid=audit['stage_id']; candidate=read(out/'candidates'/(stageid+'.json'))
            parts += ['<h2>'+esc(stageid)+'</h2><p>当前离线机械通过：'+str(replay[stageid]['mechanical_passed'])+'</p>',
                      detail('完整六模块候选（含对象、关系和未知）',json.dumps(candidate,ensure_ascii=False,indent=2)),
                      '<table><thead><tr><th>英文原文与语义单元</th><th>六模块对应结果</th><th>模型辅助初审</th><th>独立人工判定（空白）</th></tr></thead><tbody>']
            for row in audit['rows']:
                unit=unitmap[row['unit_id']]
                quote='\n'.join(f"L{s['start_line']}–{s['end_line']} [{s['start']}:{s['end']}] {s['quote']}" for s in unit['source_evidence'])
                parts.append('<tr><td><b>'+esc(unit['unit_id'])+'</b><p>'+esc(unit['assertion'])+'</p>'+detail('英文引文/精确位置',quote)+detail('主体/对象/条件/情态/时序',json.dumps(unit['semantic_facets'],ensure_ascii=False,indent=2))+'</td><td>'+detail('具体字段和值',json.dumps(row['evidence_values'],ensure_ascii=False,indent=2))+'</td><td><b>'+labels[row['verdict']]+'</b><p>'+esc(row['reason'])+'</p><small>尚无独立审核</small></td><td><textarea aria-label="人工判定 '+esc(row['unit_id'])+'"></textarea></td></tr>')
            parts.append('</tbody></table>')
        parts += ['<h2>标题、示例和背景的来源处置</h2>',detail('未计为强制行为的上下文',json.dumps(contexts[cid],ensure_ascii=False,indent=2))]
        path=out/'review'/f'{cid}.html';path.parent.mkdir(exist_ok=True);path.write_text(''.join(parts),encoding='utf-8')
        links.append(f'<li><a href="{cid}.html">{cid}</a></li>')
    (out/'review/index.html').write_text('<!doctype html><meta charset="utf-8">'+css+'<h1>八协议逐陈述审计</h1><p>模型辅助初审。点击案例查看英文原文、各候选和空白人工栏。</p><ul>'+''.join(links)+'</ul>',encoding='utf-8')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--audit-dir',type=Path,default=ROOT/'artifacts/layer1-semantic-audit-20261002')
    args=parser.parse_args();out=args.audit_dir.resolve()
    inv=read(out/'inventory.json')
    plan=load_module(out/'source_plan.py','audit_source_plan')
    sem=load_module(out/'semantic_facets.py','audit_semantic_facets')
    decisions=load_module(out/'assessor_decisions.py','audit_assessor_decisions')
    units,contexts,coverage=make_units(out,inv,plan,sem)
    audits,replay,pairs=assess(out,inv,units,decisions)
    first=[audits[t['run_id']+'--initial'] for t in inv['logical_trials']]
    last=[next((a for a in audits.values() if a['run_id']==t['run_id'] and '--automatic-' in a['stage_id']),audits[t['run_id']+'--initial']) for t in inv['logical_trials']]
    perprotocol={}
    for protocol in sorted({c['protocol'] for c in inv['cases']}):
        current=[a for a in first if a['case_id'].startswith(protocol+'_')]
        perprotocol[protocol]={'planned_trials':len(current),'source_inputs':sum(c['protocol']==protocol for c in inv['cases']),
                              'parsed_candidates':sum(replay[a['stage_id']]['json_parsed'] for a in current),
                              'current_first_mechanical_passed':sum(replay[a['stage_id']]['mechanical_passed'] for a in current),
                              'initial_semantics':aggregate_rows([r for a in current for r in a['rows']]),
                              'analysis':decisions.FAMILY_FINDINGS[protocol]}
    summary={'authority':'model_assisted_preliminary','independent_confirmations':0,'paid_model_calls':0,
             'physical_runs':len(inv['physical_runs']),'logical_trials':len(first),
             'source_inputs':len(units),'source_units':sum(map(len,units.values())),
             'source_segments':sum(x['source_segments'] for x in coverage),
             'parsed_initial_candidates':sum(replay[a['stage_id']]['json_parsed'] for a in first),
             'distinct_reviewed_candidate_versions':sum(replay[a['stage_id']]['json_parsed'] for a in audits.values()),
             'automatic_attempts':sum(s['role']=='automatic_repair' for s in inv['stages']),
             'trials_attempting_repair':len({s['run_id'] for s in inv['stages'] if s['role']=='automatic_repair'}),
             'verified_applied_pairs':len(pairs),
             'current_first_mechanical_passed':sum(replay[a['stage_id']]['mechanical_passed'] for a in first),
             'current_final_mechanical_passed':sum(replay[a['stage_id']]['mechanical_passed'] for a in last),
             'historical_first_mechanical_passed':sum(t['first_mechanical_passed'] for t in inv['logical_trials']),
             'historical_final_mechanical_passed':sum(t['final_mechanical_passed'] for t in inv['logical_trials']),
             'first_semantics':aggregate_rows([r for a in first for r in a['rows']]),
             'final_semantics':aggregate_rows([r for a in last for r in a['rows']]),
             'per_protocol':perprotocol,
             'independent_semantic_accuracy':None,'security_verified':False,
             'coverage_limit':'All declared units reviewed; units were reviewed with candidate access and are not independent gold. Compound unit only preserved if its listed clauses survive. Failed outputs stay unavailable in denominator.'}
    write(out/'summary.json',summary)
    write(out/'human-review-template.json',{'authority':'blank_independent_human_workspace',
         'source_units_sha256':canonical_sha256(units),'model_assessment_files':{k:v['assessment_sha256'] for k,v in audits.items()},
         'reviewer':None,'reviewed_at':None,'rows':[{'stage_id':a['stage_id'],'unit_id':r['unit_id'],'source_sha256':r['source_sha256'],'candidate_sha256':r['candidate_sha256'],
         'human_decision':None,'reason':None,'evidence':None} for a in audits.values() for r in a['rows']]})
    render(out,inv,units,contexts,audits,replay,decisions)
    write(out/'progress.json',{'status':'source_audit_rendered_pending_final_delivery_checks','paid_model_call_budget':0,
                             'source_review_authority':'model_assisted_preliminary_only','human_decisions_filled':0,
                             'source_units':summary['source_units'],'reviewed_rows':sum(len(a['rows']) for a in audits.values())})
    print(json.dumps({k:v for k,v in summary.items() if k not in ['per_protocol','first_semantics','final_semantics']},ensure_ascii=False,indent=2))


if __name__=='__main__':main()
