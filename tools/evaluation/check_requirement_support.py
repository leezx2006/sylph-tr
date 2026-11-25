"""Offline, executable requirement support matrix. Never calls a model/prover.

Cases are hand-authored declarations paired with prose, not extraction results.
Each layer is probed separately, including historical structural readers. A
successful reader/compiler grants no permission to execute or inherit evidence.
"""
from __future__ import annotations

import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.generation.json_schema import validate_json_schema
from sylph_tr.requirements.requirement_semantic_plan import (
    requirement_semantic_plan_contract, elaborate_requirement_semantic_plan,
)
from sylph_tr.requirements.structured_requirement_review import (
    IDS, REVIEW_VERSION, DIAGNOSTIC_POLICY_VERSION, build_review,
    review_model_contract, decode_review_model_response, resolve_review,
)
from sylph_tr.requirements.semantic_action_environment import validate_canonical_requirement_environment
from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.verification.canonical_source_obligations import check_source_obligations
from sylph_tr.acceptance.strict_verdict import finalize_result_acceptance

ROOT = Path(__file__).resolve().parents[2]
CORPUS = ROOT / 'examples/requirements-contract-v3/cases.json'
STAGES = ('extraction_schema', 'clarification', 'elaboration', 'canonical_admission',
          'compilation', 'independent_check', 'final_acceptance')


def patch(document, operations):
    """Apply explicit corpus edits; no inference, migration or defaults."""
    result = deepcopy(document)
    for operation in operations:
        parts = operation['path'].split('/')[1:]
        if not parts or any('~' in part for part in parts):
            raise ValueError('corpus paths use plain JSON keys only')
        parent = result
        for part in parts[:-1]:
            parent = parent[int(part)] if isinstance(parent, list) else parent[part]
        key = int(parts[-1]) if isinstance(parent, list) and parts[-1] != '-' else parts[-1]
        if operation['op'] == 'remove':
            del parent[key]
        elif operation['op'] == 'add' and isinstance(parent, list):
            if key == '-':
                parent.append(deepcopy(operation['value']))
            else:
                parent.insert(key, deepcopy(operation['value']))
        elif operation['op'] in ('add', 'replace'):
            if operation['op'] == 'replace':
                parent[key]  # A typo must not silently introduce a new field.
            parent[key] = deepcopy(operation['value'])
        else:
            raise ValueError('unknown corpus operation')
    return result


def materialize(case, corpus):
    base = json.loads((ROOT / corpus['base_input']).read_text(encoding='utf-8'))
    return patch(base, case.get('patches', []))


def _rejected(exc):
    return dict(status='unsupported' if getattr(exc, 'unsupported', False) or
                getattr(exc, 'code', '') in {'requirement_plan.semantics_unsupported',
                    'requirement.semantics_unsupported', 'requirement.initializer_source_unsupported'} else 'rejected',
                code=getattr(exc, 'code', type(exc).__name__), path=getattr(exc, 'path', None), reason=str(exc))


def probe(case, corpus):
    inputs = materialize(case, corpus)
    source, plan, actions = (inputs[k] for k in ('source_text', 'requirement_semantic_plan', 'semantic_action_plan'))
    protocol = plan['protocol_id']
    wire_plan = deepcopy(plan)
    quote = case.get('row_source_quote', source)
    if not isinstance(quote, str) or not quote or quote not in source:
        raise ValueError('corpus row_source_quote must locate actual unchanged source text')
    for group in IDS:
        for row in wire_plan.get(group, []):
            row['source_quotes'] = [quote]  # Location control only, not entailment.
    wire = dict(review_version=REVIEW_VERSION, semantic_plan=wire_plan, issues=case.get('questions', []),
                assumption_quotes={k: [source] for k in ('threat_assumptions', 'modeling_abstractions')})
    schema = validate_json_schema(wire, review_model_contract(protocol))
    stages = {'extraction_schema': dict(status='accepted' if schema['passed'] else 'rejected',
        reason='closed structured-output schema only; no model inference', violations=schema['violations'])}
    try:
        proposal = decode_review_model_response(wire, protocol)
        draft = build_review(dict(natural_language=source, protocol_id=protocol,
                                  task_mode=case.get('task_mode', 'model_existing')), proposal)
        issues = draft['issues']
        status = ('rejected' if any(i['kind'] in {'extraction_invalid', 'requirement_conflict'} for i in issues) else
                  'unsupported' if any(i['kind'] == 'unsupported_semantics' for i in issues) else
                  'needs_clarification' if issues else 'accepted')
        stages['clarification'] = dict(status=status, reason=draft['status'], issues=issues)
        if status == 'accepted':
            resolved = resolve_review(draft, dict(draft_sha256=draft['draft_sha256'], confirmed=True, patches=[]))
            stages['clarification']['resolved_status'] = resolved['status']
            stages['clarification']['independent_fidelity_passed'] = resolved['semantic_fidelity_passed']
    except ValueError as exc:
        stages['clarification'] = _rejected(exc)
    environment = projection = None
    try:
        environment = elaborate_requirement_semantic_plan(plan, source_text=source)['requirement_environment']
        stages['elaboration'] = dict(status='accepted', reason='structural reader; does not grant execution authority')
    except ValueError as exc:
        stages['elaboration'] = _rejected(exc)
    if environment is not None:
        try:
            validate_canonical_requirement_environment(environment, source_text=source)
            stages['canonical_admission'] = dict(status='accepted', reason='current explicit source contract')
        except ValueError as exc:
            stages['canonical_admission'] = _rejected(exc)
        try:
            projection = compile_semantic_action_plan(actions, environment)
            stages['compilation'] = dict(status='accepted', model_sha256=text_sha256(projection['compiled_protocol']['model_spthy']),
                reason='deterministic compilation only; not a Tamarin invocation')
        except ValueError as exc:
            stages['compilation'] = _rejected(exc)
    if projection is not None:
        # A target-only mutation tests the genuinely independent boundary.
        projection = patch(projection, case.get('target_patches', []))
        try:
            _, _, obligations, checked = check_source_obligations(projection, environment, actions)
            stages['independent_check'] = dict(status='accepted', reason='finite independent source/target checks',
                obligations_sha256=canonical_sha256(obligations), checked_sha256=canonical_sha256(checked))
        except ValueError as exc:
            stages['independent_check'] = _rejected(exc)
    for stage in STAGES[:-1]:
        stages.setdefault(stage, dict(status='not_reached', reason='upstream standalone probe produced no input'))
    # Exercise the actual evidence-free final gate, without forging host evidence
    # or claiming that this negative control is a full acceptance run.
    final = finalize_result_acceptance(dict(accepted=True, semantic_fidelity_passed=True,
                                           executability_proved=True, security_goal_proved=True))
    stages['final_acceptance'] = dict(status='blocked' if final['accepted'] is False else 'UNEXPECTED_ACCEPTANCE',
        reason='negative control: no host-authenticated proof queue or independent fidelity receipt',
        result_sha256=final['result_sha256'], actual=final['unified_verdict'])
    mismatches = []
    for stage, expected in case['expected'].items():
        if stages[stage]['status'] != expected:
            mismatches.append(dict(stage=stage, expected=expected, actual=stages[stage]['status']))
    for stage, code in case.get('expected_codes', {}).items():
        actual = stages[stage]
        if code != actual.get('code') and code not in {i.get('code') for i in actual.get('issues', [])}:
            mismatches.append(dict(stage=stage, expected_code=code, actual=actual.get('code')))
    return dict(case_id=case['id'], pair=case['pair'], category=case['category'], covers=case['covers'],
        source_sha256=text_sha256(source), input_sha256=canonical_sha256(inputs),
        natural_language_entailment='not_evaluated', stages=stages, mismatches=mismatches)


def schema_fields(schema, path=''):
    """Enumerate the real schema, including alternative-specific fields/enums."""
    rows = []
    if 'properties' in schema:
        for name, child in schema['properties'].items():
            field = path + '/' + name
            rows.append(dict(field=field, required=name in schema.get('required', []),
                enum=child.get('enum'), const=child.get('const')))
            rows.extend(schema_fields(child, field))
    for keyword in ('anyOf', 'oneOf'):
        for index, branch in enumerate(schema.get(keyword, [])):
            rows.extend(schema_fields(branch, path + f'/{keyword}/{index}'))
    if 'items' in schema:
        rows.extend(schema_fields(schema['items'], path + '/*'))
    return rows


def _present(plan, path):
    parts = path.split('/')[1:]
    values = [plan]
    index = 0
    while index < len(parts):
        part = parts[index]
        if part in ('anyOf', 'oneOf'):
            index += 2
            continue
        values = [item for value in values for item in (
            value if part == '*' and isinstance(value, list) else
            [value[part]] if isinstance(value, dict) and part in value else [])]
        index += 1
    return bool(values)


def source_identity():
    paths = [*ROOT.glob('src/sylph_tr/**/*.py'), Path(__file__), CORPUS,
             ROOT / 'examples/lora-v7/request.json']
    return {path.relative_to(ROOT).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sorted(set(paths))}


def run(corpus_path=CORPUS):
    before = source_identity()
    corpus = json.loads(Path(corpus_path).read_text(encoding='utf-8'))
    rows = [probe(case, corpus) for case in corpus['cases']]
    schema = requirement_semantic_plan_contract(corpus['protocol_id'])
    fields = schema_fields(schema)
    for field in fields:
        # Only the listed feature cases demonstrate behavior; untested shapes
        # are explicitly untested, never auto-classified as supported.
        group = field['field'].split('/')[1]
        field['cases'] = [row['case_id'] for row, case in zip(rows, corpus['cases'])
                          if group in row['covers'] and _present(
                              materialize(case, corpus)['requirement_semantic_plan'], field['field'])]
        field['evidence_scope'] = 'feature_examples_not_all_field_values' if field['cases'] else 'schema_only_unexercised'
        field['layers'] = {stage: [dict(case_id=row['case_id'], status=row['stages'][stage]['status'],
            reason=row['stages'][stage]['reason'], code=row['stages'][stage].get('code'))
            for row in rows if row['case_id'] in field['cases']] for stage in STAGES}
    after = source_identity()
    changed = sorted(path for path in before.keys() | after.keys() if before.get(path) != after.get(path))
    return dict(schema_version='sylph-tr.requirement-support-matrix/1.0',
        diagnostic_policy_version=DIAGNOSTIC_POLICY_VERSION, corpus_sha256=canonical_sha256(corpus),
        base_input_sha256=canonical_sha256(json.loads((ROOT / corpus['base_input']).read_text(encoding='utf-8'))),
        contract_sha256=canonical_sha256(schema), fields=fields, cases=rows,
        source_manifest=before, source_stable=not changed, changed_during_probe=changed,
        passed=not changed and not any(r['mismatches'] for r in rows),
        limits=['hand-authored paired declarations, not extraction accuracy',
                'standalone layer probes, not execution authorization',
                'finite examples, not exhaustive language coverage',
                'field layer outcomes refer to whole containing cases, not causal attribution to that field',
                'final gate negative control only; no real model, Lean or Tamarin invoked'])


def markdown(report):
    lines = ['# 需求合同可执行支持矩阵', '',
        '此文件由真实入口探针生成。提取列仅验证结构化输出 schema；各层独立探测，读入和编译不授予执行权限。',
        '最终列只执行无主机证据的拒绝控制；真实证明和独立保真审核未在此探针执行。手写成对样本不测模型理解准确率。', '',
        '| 样本 / 类别 | 提取 schema | 澄清 | 展开 | 当前准入 | 编译 | 独立检查 | 最终控制 |',
        '| --- | --- | --- | --- | --- | --- | --- | --- | --- |']
    for row in report['cases']:
        lines.append('| ' + ' | '.join([row['case_id'] + ' / ' + row['category']] +
            [row['stages'][stage]['status'] for stage in STAGES]) + ' |')
    lines += ['', '每层原因、错误码、字段、引文和输入摘要见相邻 JSON；全部字段及分支由当前 schema 枚举，未测试字段明确标记 schema_only_unexercised。',
              '支持状态属于所列样本及冻结源码，不是对整个字段所有取值的认证。', '']
    return '\n'.join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    for name in ('support-matrix.json', 'support-matrix.md'):
        if (args.output / name).exists():
            raise FileExistsError('use a new output directory; never overwrite recorded evidence')
    report = run()
    (args.output / 'support-matrix.json').write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
    (args.output / 'support-matrix.md').write_text(markdown(report), encoding='utf-8')
    print(json.dumps(dict(passed=report['passed'], cases=len(report['cases']),
                         mismatches={r['case_id']: r['mismatches'] for r in report['cases'] if r['mismatches']}), ensure_ascii=False))
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
