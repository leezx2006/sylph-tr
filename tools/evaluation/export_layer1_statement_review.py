"""Export frozen development stages, generation checklists and lossless review views.

Read-only with respect to source and candidates. No provider, repair, human review
or new semantic-effect measurement runs here. Stage identities come from inventory.
"""
import argparse
from collections import Counter
import hashlib
from html import escape
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT/'src'))
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_checks import structure_checker_sha256
from sylph_tr.requirements.layer1_language_alignment import _cites
from sylph_tr.requirements.layer1_review_items import build_review_items
from sylph_tr.requirements.layer1_schema import iter_facts
from sylph_tr.requirements.layer1_source_repair import inspect_candidate
from sylph_tr.requirements.layer1_statement_generation import build_statement_generation_plan


def read(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x', encoding='utf-8') as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9_-]+', value):
        raise ValueError('export.identity: unsafe output identity')
    return value


def pretty(value):
    return '<pre>'+escape(json.dumps(value, ensure_ascii=False, indent=2))+'</pre>'


def document(title, body):
    return ('<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>'+escape(title)+
        '</title><style>body{font:16px/1.6 system-ui,sans-serif;max-width:1600px;margin:32px auto;padding:0 24px;'
        'color:#172b3b;background:#f8fafc}table{border-collapse:collapse;width:100%;background:white}'
        'td,th{border:1px solid #cbd5e1;padding:10px;vertical-align:top;text-align:left}'
        'pre{white-space:pre-wrap;overflow-wrap:anywhere;font:13px/1.5 monospace;margin:6px 0}'
        'details{margin:8px 0}small{color:#526475}a{color:#075985}</style><h1>'+escape(title)+'</h1>'+body+'</html>')


def stage_page(stage, candidate, plan, review):
    try:
        facts = list(iter_facts(candidate['structure']))
    except (KeyError, TypeError, AttributeError):
        facts = []
    rows = []
    for entry in plan['statements']:
        statement = entry['source']; sid = entry['source_statement_id']
        matches = [{'path': '/structure'+path, 'fact': fact} for _, path, fact in facts if _cites(fact, statement)]
        items = [item for item in review['items'] if any(
            pos.get('source_statement_id') == sid for pos in item['source_positions'])]
        source = '<b>'+escape(sid)+'</b><p>'+escape(statement['text'])+'</p>'+pretty({
            k: statement.get(k) for k in ['source_document_id', 'source_segment_id', 'start', 'end', 'parent_statement_id']})
        left = ''.join('<details><summary>'+escape(row['path'])+'</summary>'+pretty(row['fact'])+'</details>' for row in matches)
        mid = ''.join('<details><summary>'+escape(item['code'] or 'observation')+' · '+escape(item['classification'])+
            '</summary>'+pretty(item)+'</details>' for item in items)
        rows.append('<tr><td>'+source+'</td><td>'+(left or '未定位到引用此陈述的事实。')+
            '</td><td>'+(mid or '当前规则无定位观察；不代表语义通过。')+'</td><td>待独立判定</td></tr>')
    body = ('<p><a href="../../index.html">全部阶段</a> · <a href="candidate.json">原候选</a> · '
        '<a href="inspection.json">机械检查</a> · <a href="review-items.json">完整原始诊断与聚合项</a></p>'
        '<p>这是离线机械观察，不是新的语义初审或人工确认。引用匹配仅用于并排阅读；'
        '历史响应没有逐陈述声明，不补造模型覆盖率。人工栏保持空白。</p>'+pretty(stage)+
        '<table><thead><tr><th>英文原文与位置</th><th>引用关联的六模块事实及字段</th>'
        '<th>主机观察及未确认疑点</th><th>独立人工判定</th></tr></thead><tbody>'+''.join(rows)+
        '</tbody></table><h2>完整候选（含六模块叙述）</h2><details><summary>展开</summary>'+pretty(candidate)+
        '</details><h2>全部审核项（含未定位项）</h2>'+''.join('<details><summary>'+escape(i['item_id'])+
        ' · '+escape(i['code'] or '')+'</summary>'+pretty(i)+'</details>' for i in review['items']))
    return document(stage['stage_id'], body)


def export(audit, baseline, output, *, repository_root=ROOT):
    audit, baseline, output, repository_root = map(Path, (audit, baseline, output, repository_root))
    inventory = read(audit/'inventory.json')
    before = {Path(row['file']).stem: row for row in read(baseline)['rows']}
    sources, plans, parents = {}, {}, {}
    # Validate every input before publishing any report; never silently mix versions.
    for case in inventory['cases']:
        cid = identifier(case['case_id'])
        source = read(audit/'evidence/cases'/cid/'request.json')['natural_language']
        if text_sha256(source) != case['source_sha256']:
            raise ValueError('export.binding: source changed: '+cid)
        sources[cid] = source
        plans[cid] = build_statement_generation_plan(source)
    for stage in inventory['stages']:
        sid = identifier(stage['stage_id']); cid = stage['case_id']; row = before[sid]
        parent_path = (repository_root/row['file']).resolve()
        if not parent_path.is_relative_to(repository_root.resolve()):
            raise ValueError('export.binding: candidate is outside repository')
        parent = read(parent_path)
        if (canonical_sha256(parent) != row['candidate_sha256']
                or text_sha256(sources[cid]) != row['source_sha256']
                or text_sha256(sources[cid]) != stage['source_sha256']
                or (stage['candidate_available'] and canonical_sha256(parent) != stage['candidate_sha256'])):
            raise ValueError('export.binding: frozen stage changed: '+sid)
        parents[sid] = parent
    output.mkdir(parents=True, exist_ok=False)
    write(output/'inventory.json', inventory)
    for cid, plan in plans.items():
        write(output/'cases'/cid/'generation-plan.json', plan)
        (output/'cases'/cid/'source.txt').write_text(sources[cid], encoding='utf-8')
    rows = []
    protocols = {c['case_id']: c['protocol'] for c in inventory['cases']}
    for stage in inventory['stages']:
        sid = stage['stage_id']; cid = stage['case_id']; candidate = parents[sid]
        inspection = inspect_candidate(candidate, source_text=sources[cid])
        review = build_review_items(candidate, source=sources[cid], inspection=inspection)
        raw = [r['diagnostic_id'] for r in review['raw_diagnostics']]
        grouped = [key for item in review['items'] for key in item['diagnostic_ids']]
        if sorted(raw) != sorted(grouped):
            raise AssertionError('export.lossless: raw diagnostic was lost or duplicated')
        directory = output/'stages'/sid
        for name, value in [('candidate.json', candidate), ('inspection.json', inspection), ('review-items.json', review)]:
            write(directory/name, value)
        row = {**stage, 'protocol': protocols[cid], 'replay_candidate_sha256': canonical_sha256(candidate),
            'generation_plan_sha256': plans[cid]['plan_sha256'],
            'mechanical_passed': bool(stage['candidate_available'] and inspection.get('schema_passed')
                and not inspection.get('diagnostics') and inspection.get('consistency_status') != 'uninspectable'),
            'review_file': (directory/'review-items.json').relative_to(output).as_posix(),
            'readable_file': (directory/'review.html').relative_to(output).as_posix(),
            'counts': review['counts'], 'item_classifications': dict(Counter(i['classification'] for i in review['items'])),
            'model_accounting': 'not_present_in_historical_response', 'human_decision': None,
            'semantic_fidelity_passed': False, 'new_model_calls': 0}
        (directory/'review.html').write_text(stage_page(row, candidate, plans[cid], review), encoding='utf-8')
        rows.append(row)
    first = [r for r in rows if r['role'] == 'first_pass']
    summary = {'schema_version': 'sylph-tr.layer1-statement-review-export/1.0',
        'authority': 'offline_development_replay_not_semantic_accuracy',
        'source_case_count': len(plans), 'protocol_count': len(set(protocols.values())),
        'source_checklist_entries': sum(len(p['statements']) for p in plans.values()),
        'stage_count': len(rows), 'first_stage_denominator': len(first),
        'readable_first_candidates': sum(r['candidate_available'] for r in first),
        'first_mechanical_passed': sum(r['mechanical_passed'] for r in first),
        'aggregation_counts_all_stages': {k: sum(r['counts'][k] for r in rows)
            for k in ['raw_observations', 'review_items', 'duplicate_presentations']},
        'lossless_raw_diagnostic_binding_verified': True,
        'item_classifications_all_stages': dict(sum((Counter(r['item_classifications']) for r in rows), Counter())),
        'new_model_calls': 0, 'new_model_candidates': 0, 'new_generation_effect': 'not_executed',
        'new_automatic_semantic_repair_effect': 'not_executed', 'independent_semantic_reviews': 0,
        'verified_historical_edges': inventory['verified_applied_edges'],
        'counting_note': 'All failed first stages remain in the denominator. Review items are not confirmed errors; '
            'aggregation changes presentation only. Historical physical failures remain in inventory.json.',
        'checker_sha256': structure_checker_sha256(),
        'inventory_file_sha256': hashlib.sha256((audit/'inventory.json').read_bytes()).hexdigest(),
        'baseline_file_sha256': hashlib.sha256(baseline.read_bytes()).hexdigest(),
        'family_summary': [{'protocol': family, 'first_stages': len(group),
            'readable_first_candidates': sum(r['candidate_available'] for r in group),
            'first_mechanical_passed': sum(r['mechanical_passed'] for r in group)}
            for family in sorted(set(protocols.values()))
            for group in [[r for r in first if r['protocol'] == family]]]}
    write(output/'stages.json', rows); write(output/'summary.json', summary)
    table = ''.join('<tr><td>'+escape(r['protocol'])+'</td><td><a href="'+escape(r['readable_file'])+'">'+
        escape(r['stage_id'])+'</a></td><td>'+escape(r['role'])+'</td><td>'+str(r['candidate_available'])+
        '</td><td>'+str(r['mechanical_passed'])+'</td><td>'+str(r['counts']['raw_observations'])+' → '+
        str(r['counts']['review_items'])+'</td></tr>' for r in rows)
    (output/'index.html').write_text(document('逐陈述清单与审核项：八协议开发材料离线回放',
        '<p>新模型生成与自动语义修正效果尚未执行。外部调用 0，独立语义审核 0。'
        '每条链接包含英文原文、引用关联事实、规则观察及人工判定空栏。诊断聚合不代表错误减少。</p>'+
        '<p><a href="summary.json">统计与分母</a> · <a href="inventory.json">完整库存及历史请求失败</a></p>'+
        '<table><tr><th>协议</th><th>阶段</th><th>身份</th><th>候选可读</th><th>机械通过</th><th>观察 → 审核项</th></tr>'+
        table+'</table>'), encoding='utf-8')
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--audit-dir', type=Path, default=ROOT/'artifacts/layer1-semantic-audit-20261002')
    parser.add_argument('--baseline', type=Path, default=ROOT/'artifacts/layer1-semantic-constraints-20261002-v1/before-replay-v2.json')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = export(args.audit_dir, args.baseline, args.output)
    print(json.dumps({k: result[k] for k in ['protocol_count', 'stage_count', 'first_stage_denominator',
        'readable_first_candidates', 'first_mechanical_passed', 'aggregation_counts_all_stages', 'new_model_calls']}, ensure_ascii=False))


if __name__ == '__main__':
    main()
