"""Read-only, source-bound preparation of actual candidate review material."""
from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'src'))
from sylph_tr.hashing import canonical_sha256

MODULES = {
    'participants': '参与者与职责',
    'cryptography': '密码操作与消息构造',
    'initial_trust': '初始知识与信任',
    'interaction': '交互与接受条件',
    'state_and_threat': '状态与威胁',
    'goals': '功能与安全目标',
}


def raw_json(value):
    return json.dumps(value, ensure_ascii=False, indent=2)


def citations(value):
    found = []
    if isinstance(value, dict):
        for key, child in value.items():
            if key == 'citation_ids' and isinstance(child, list):
                found.extend(x for x in child if isinstance(x, str))
            else:
                found.extend(citations(child))
    elif isinstance(value, list):
        for child in value:
            found.extend(citations(child))
    return list(dict.fromkeys(found))


def build_view(candidate, segments):
    candidate = candidate if isinstance(candidate, dict) else {}
    by_id = {s['segment_id']: s for s in segments}
    sections = candidate.get('sections')
    sections = sections if isinstance(sections, dict) else {}
    structure = candidate.get('structure')
    structure = structure if isinstance(structure, dict) else {}
    modules = structure.get('modules')
    modules = modules if isinstance(modules, dict) else {}
    view = {'source_rows': [], 'fact_rows': [], 'component_rows': [], 'section_rows': []}
    objects = structure.get('objects')
    objects = objects if isinstance(objects, list) else []
    object_names = {o['id']: (o.get('name'), o.get('kind')) for o in objects
                    if isinstance(o, dict) and isinstance(o.get('id'), str)}

    def source_text(refs):
        return '\n\n'.join(f"[{sid}]\n{by_id[sid]['text']}" for sid in refs if sid in by_id)

    def make_item(value, path):
        refs = citations(value)
        return {'path': path, 'citation_ids': refs, 'source_text': source_text(refs),
                'invalid_citation_ids': [sid for sid in refs if sid not in by_id],
                'raw_json': raw_json(value)}

    def named_refs(value):
        out = []
        if isinstance(value, dict):
            for child in value.values():
                out.extend(named_refs(child))
        elif isinstance(value, list):
            for child in value:
                out.extend(named_refs(child))
        elif isinstance(value, str) and value in object_names:
            name, kind = object_names[value]
            out.append(f'{value} = {name} ({kind})')
        return list(dict.fromkeys(out))

    for key, label in MODULES.items():
        section = sections.get(key)
        text = section.get('text') if isinstance(section, dict) else None
        text = text if isinstance(text, str) else raw_json(section)
        item = make_item(section, '/sections/' + key)
        item.update(module=label, module_key=key, text=text)
        view['section_rows'].append(item)
        content = modules.get(key)
        if isinstance(content, dict):
            for bucket, values in content.items():
                if not isinstance(values, list):
                    item = make_item(values, f'/structure/modules/{key}/{bucket}')
                    item.update(entity_id='', entity_kind='非列表模块字段')
                    view['component_rows'].append(item)
                    continue
                for index, fact in enumerate(values):
                    item = make_item(fact, f'/structure/modules/{key}/{bucket}/{index}')
                    item.update(module=label, module_key=key, bucket=bucket,
                                fact_id=fact.get('id', '') if isinstance(fact, dict) else '',
                                kind=fact.get('kind', '') if isinstance(fact, dict) else '',
                                object_refs=named_refs(fact))
                    view['fact_rows'].append(item)
        elif content is not None:
            item = make_item(content, '/structure/modules/' + key)
            item.update(entity_id='', entity_kind='非对象模块容器')
            view['component_rows'].append(item)

    for container_path, container in (('/structure', structure), ('/structure/modules', modules)):
        for key in ('objects', 'relations', 'statements', 'logic_groups'):
            if key not in container:
                continue
            values = container[key]
            values = values if isinstance(values, list) else [values]
            for index, value in enumerate(values):
                item = make_item(value, f'{container_path}/{key}/{index}')
                item.update(entity_id=value.get('id', '') if isinstance(value, dict) else '',
                            entity_kind=key)
                view['component_rows'].append(item)
    for key, value in candidate.items():
        if key not in ('schema_version', 'sections', 'structure'):
            item = make_item(value, '/' + key)
            item.update(entity_id='', entity_kind='候选额外字段')
            view['component_rows'].append(item)

    for segment in segments:
        sid = segment['segment_id']
        linked_sections = [r for r in view['section_rows'] if sid in r['citation_ids']]
        linked_facts = [r for r in view['fact_rows'] if sid in r['citation_ids']]
        linked_components = [r for r in view['component_rows'] if sid in r['citation_ids']]
        view['source_rows'].append({
            'segment_id': sid, 'source_text': segment['text'],
            'start': segment['start'], 'end': segment['end'],
            'module_output': '\n\n'.join(f"【{r['module']}】\n{r['text']}" for r in linked_sections),
            'fact_ids': list(dict.fromkeys(r['fact_id'] for r in linked_facts if r['fact_id'])),
            'component_ids': list(dict.fromkeys(r['entity_id'] for r in linked_components if r['entity_id'])),
            'link_state': 'declared_link' if linked_sections or linked_facts or linked_components else 'no_declared_link',
        })
    return view


def load(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def file_sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verified_attempt(path, runtime_root):
    envelope = load(path)
    body = {k: v for k, v in envelope.items() if k != 'authentication'}
    key = (runtime_root / 'host-trust-v1/.host-evidence-key').read_bytes()
    expected = hmac.new(key, canonical_sha256(body).encode('ascii'), hashlib.sha256).hexdigest()
    if len(key) != 32 or not hmac.compare_digest(expected, envelope.get('authentication', '')):
        raise ValueError('Stored attempt authentication does not match: ' + path.name)
    record = body['record']
    assert record['attempt_sha256'] == canonical_sha256({k: v for k, v in record.items() if k != 'attempt_sha256'})
    candidate = record.get('candidate')
    assert record.get('candidate_sha256') == (canonical_sha256(candidate) if candidate is not None else None)
    return record


def prepare():
    packet_path = ROOT / 'artifacts/layer1-language-relations-replay-20261001/source-only-gold-packet.json'
    packet = load(packet_path)
    assert packet['packet_sha256'] == canonical_sha256({k: v for k, v in packet.items() if k != 'packet_sha256'})
    cases = {c['case_id']: c for c in packet['cases']}
    tracked_files = {str(packet_path.relative_to(ROOT)): file_sha(packet_path)}
    runs = []

    def add_run(run_id, case_id, cohort, mode, report_path, runtime_root, note=''):
        report = load(report_path)
        tracked_files[str(report_path.relative_to(ROOT))] = file_sha(report_path)
        case = cases[case_id]
        source = case['source_text']
        assert hashlib.sha256(source.encode('utf-8')).hexdigest() == case['source_sha256']
        for s in case['segments']:
            assert source[s['start']:s['end']] == s['text']
        summaries = report['attempts']
        assert summaries and summaries[0]['round_index'] == 0
        records = []
        for summary in summaries:
            path = runtime_root / 'host-trust-v1/clarifications' / summary['clarification_id'] / f"extraction-{summary['round_index']}.json"
            record = verified_attempt(path, runtime_root)
            assert record['attempt_sha256'] == summary['attempt_sha256']
            assert record['candidate_sha256'] == summary['candidate_sha256']
            tracked_files[str(path.relative_to(ROOT))] = file_sha(path)
            records.append((summary, record, str(path.relative_to(ROOT))))
        first = records[0][1]
        assert first['source_sha256'] == case['source_sha256']
        if isinstance(first.get('request'), dict):
            assert first['request']['natural_language'] == source
        stages = []
        distinct = []
        for index, (summary, record, path) in enumerate(records):
            if not index or record['candidate_sha256'] != records[index - 1][1]['candidate_sha256']:
                distinct.append((summary, record, path))
        for summary, record, path in distinct:
            candidate = record.get('candidate')
            round_index = summary['round_index']
            if round_index == 0:
                label = '首次候选'
                if len(distinct) == 1:
                    label += '（末次仍为同一版本）' if len(records) > 1 else '（无自动修正候选）'
            else:
                label = f'自动修正第{round_index}轮候选'
            stages.append({
                'label': label, 'round_index': round_index, 'role': summary['role'],
                'candidate_sha256': record['candidate_sha256'], 'attempt_sha256': record['attempt_sha256'],
                'attempt_file': path, 'candidate': candidate, 'view': build_view(candidate, case['segments']),
            })
        runs.append({
            'run_id': run_id, 'case_id': case_id, 'protocol': case['protocol'], 'cohort': cohort, 'mode': mode,
            'source_sha256': case['source_sha256'], 'source_url': case['source_url'],
            'source_text': source, 'segments': case['segments'], 'report_file': str(report_path.relative_to(ROOT)),
            'status': report['status'], 'finished_at': report.get('finished_at'),
            'first_mechanical_passed': report.get('first_pass_structure_passed'),
            'last_mechanical_passed': report.get('repair_after_structure_passed') if len(records) > 1 else report.get('first_pass_structure_passed'),
            'repair_rounds': max(s['round_index'] for s, _, _ in records),
            'last_decision': records[-1][1].get('decision'),
            'candidate_changed': first['candidate_sha256'] != records[-1][1]['candidate_sha256'],
            'diagnostic': report.get('diagnostic', records[-1][1].get('repair_diagnostic', '')),
            'note': note, 'stages': stages,
            'attempts': [{**summary, 'attempt_file': path} for summary, _, path in records],
        })

    artifacts = ROOT / 'artifacts'
    atomic = artifacts / 'layer1-language-live-pilot-20261001-atomic-v1'
    screen = artifacts / 'layer1-language-live-pilot-20261001-screen-order-v1'
    recovery = artifacts / 'layer1-language-live-recovery-20261001-record-io-v1'
    for mode in ('off', 'shadow', 'assist'):
        folder = atomic / 'trials' / ('scram_01-' + mode)
        add_run('recent-scram_01-' + mode, 'scram_01', '近期试点', mode, folder / 'result.json', folder / 'runtime')
    add_run('recent-device_02-off-recovered', 'device_02', '近期试点', 'off',
            recovery / 'result.json', recovery / 'trials/device_02-off/runtime',
            '恢复既有首次输出后修正，模型返回 information_needed；未提交新候选。')
    for mode in ('shadow', 'assist'):
        folder = screen / 'trials' / ('device_02-' + mode)
        add_run('recent-device_02-' + mode, 'device_02', '近期试点', mode, folder / 'result.json', folder / 'runtime')
    baseline = artifacts / 'layer1-cross-protocol-20260930'
    selection = load(baseline / 'selected-trials.json')
    tracked_files[str((baseline / 'selected-trials.json').relative_to(ROOT))] = file_sha(baseline / 'selected-trials.json')
    for trial in sorted(selection['trials'], key=lambda r: (r['case_id'], r['repetition'])):
        folder = baseline / 'runs' / trial['run_id']
        add_run(trial['run_id'], trial['case_id'], '历史基线2026-09-30', '基线配置', folder / 'report.json', folder / 'runtime')
    assert len(runs) == 38
    assert len({r['case_id'] for r in runs}) == 16
    evidence = {
        'record_kind': 'actual_candidate_human_review_material', 'format_version': '0.1',
        'created_at_utc': datetime.now(timezone.utc).isoformat(),
        'source_only': False, 'blind_reference_answers': False,
        'human_reviews': [], 'semantic_fidelity_passed': False, 'handoff_authorized': False,
        'security_verified': False, 'new_model_calls': 0,
        'matching_method': 'Literal model-declared citation IDs only. Neither a declared link nor no declared link is a semantic verdict.',
        'stage_policy': 'Every stored changed candidate is shown. Consecutive unchanged candidates share one review view; all repair responses and their outcome remain separately identified in the run history.',
        'counts': {'runs': len(runs), 'cases': 16, 'protocols': 8,
                   'candidate_versions': sum(len(r['stages']) for r in runs),
                   'source_review_rows': sum(len(s['view']['source_rows']) for r in runs for s in r['stages']),
                   'fact_rows': sum(len(s['view']['fact_rows']) for r in runs for s in r['stages']),
                   'component_rows': sum(len(s['view']['component_rows']) for r in runs for s in r['stages'])},
        'input_file_sha256': tracked_files, 'runs': runs,
    }
    evidence['material_sha256'] = canonical_sha256(evidence)
    target = Path(__file__).with_name('review-material.json')
    with target.open('x', encoding='utf-8') as f:
        json.dump(evidence, f, ensure_ascii=False, indent=2)
        f.write('\n')
    print(json.dumps(evidence['counts'], ensure_ascii=True))


if __name__ == '__main__':
    prepare()
