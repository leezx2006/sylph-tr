"""Build an unsigned, source-bound reviewer packet for the two frozen RFC cases.

This is a work queue for independent semantic review, not a completed review
record or a generation-admission token.
"""

import argparse
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_bundle import _relation_cites_statement
from sylph_tr.requirements.layer1_schema import iter_facts


BASE = Path('artifacts/layer1-handoff-20260923')
SCHEMA = 'sylph-tr.rfc-v11-review-packet'


def _read(path):
    return json.loads(path.read_text(encoding='utf8'))


def _checked_report(path, hash_field):
    report = _read(path)
    if report.get(hash_field) != canonical_sha256({
            key: value for key, value in report.items() if key != hash_field}):
        raise ValueError(f'stale or changed report hash: {path.name}')
    return report


def build_packet(root=ROOT, *, readiness_revision=None, packet_revision=None,
                 candidate_revision='v11'):
    root = Path(root)
    base = root / BASE
    if candidate_revision not in {'v11', 'v12'}:
        raise ValueError('unsupported RFC candidate revision')
    if readiness_revision is None:
        readiness_revision = 7 if candidate_revision == 'v12' else 6
    if readiness_revision not in ({7} if candidate_revision == 'v12' else {5, 6}):
        raise ValueError('unsupported task readiness revision')
    if packet_revision is None:
        packet_revision = 6 if candidate_revision == 'v12' else 1 if readiness_revision == 5 else 5
    if (packet_revision not in ({6} if candidate_revision == 'v12' else {1, 2, 3, 4, 5})
            or (candidate_revision == 'v11' and (readiness_revision == 5) != (packet_revision == 1))):
        raise ValueError('review packet revision differs from task readiness revision')
    verification = _checked_report(base / f'rfc-{candidate_revision}-source-verification-v1.json', 'report_sha256')
    previous_readiness = _checked_report(base / ('rfc-task-readiness-v6.json'
                                                  if candidate_revision == 'v12' else 'rfc-task-readiness-v5.json'),
                                         'report_sha256')
    readiness = (previous_readiness if readiness_revision == 5 else _checked_report(
        base / f'rfc-task-readiness-v{readiness_revision}.json', 'report_sha256'))
    if readiness_revision in {6, 7} and readiness.get('previous_report_sha256') != previous_readiness['report_sha256']:
        raise ValueError('stale or changed task readiness lineage')
    if (verification.get('schema_version') != f'sylph-tr.rfc-{candidate_revision}-source-verification/1.0'
            or readiness.get('schema_version') != f'sylph-tr.rfc-task-readiness/{readiness_revision}.0'
            or readiness.get('candidate_revision') != candidate_revision
            or verification.get('independent_semantic_review') is not False
            or verification.get('runtime_admission_granted') is not False
            or readiness.get('runtime_admission_granted') is not False):
        raise ValueError('stale or changed RFC review inputs')

    tasks = {}
    for task_id, task in readiness['tasks'].items():
        candidate = task['source_candidate']
        case_id = candidate['case_id']
        folder = base / f'real-source-review-{candidate_revision}'
        proposal = _read(folder / f'{case_id}-proposal.json')
        audit = _read(folder / f'{case_id}-audit.json')
        verified = verification['cases'].get(case_id)
        if (verified is None or (verified.get('citations_identical_to_v11') is not True
                                  if candidate_revision == 'v12'
                                  else verified.get('byte_provenance_verified') is not True)
                or candidate['proposal_sha256'] != canonical_sha256(proposal)
                or audit['proposal_sha256'] != candidate['proposal_sha256']
                or audit['source_sha256'] != candidate['source_sha256']
                or audit.get('case_id') != case_id
                or audit.get('independent_semantic_review') is not False
                or audit.get('runtime_admission_granted') is not False
                or audit.get('reviewed_correct_label_issued') is not False
                or verified['proposal_sha256'] != candidate['proposal_sha256']
                or verified['source_sha256'] != candidate['source_sha256']
                or task['status'] != 'incomplete'):
            raise ValueError(f'stale or changed RFC candidate or task: {task_id}')

        structure = proposal['structure']
        statements = structure['statements']
        relations = structure['relations']
        fact_modules = {fact['id']: module for module, _, fact in iter_facts(structure)}
        fact_snapshots = {fact['id']: {'module': module, 'path': path, 'fact': fact}
                          for module, path, fact in iter_facts(structure)}
        obligation_groups = (
            ('core', task['source_obligations']),
            ('advisory', task['advisory_source_obligations']),
            ('profile_specific', task['profile_specific_source_obligations']),
        )
        statement_rows = []
        for statement in statements:
            obligations = [{'id': item['id'], 'classification': classification}
                           for classification, group in obligation_groups for item in group
                           if item['statement_id'] == statement['id']]
            classifications = {item['classification'] for item in obligations}
            row = {
                'id': statement['id'], 'source': statement['source'],
                'source_status': statement['status'], 'fact_ids': statement['fact_ids'],
                'modules': sorted({fact_modules[fid] for fid in statement['fact_ids']}),
                'relation_ids': [relation['id'] for relation in relations
                                 if _relation_cites_statement(relation, statement)],
                'task_classification': (next(iter(classifications)) if len(classifications) == 1
                                        else 'multiple' if classifications else 'scope_decision_needed'),
                'task_obligations': obligations,
            }
            if packet_revision >= 3:
                row.update(interpretation_review={'verdict': None, 'rationale': None},
                           task_scope_review={'disposition': None, 'rationale': None})
            else:
                row.update(review_decision=None, review_rationale=None)
            if packet_revision >= 4:
                row['candidate_note'] = statement['note']
                row['candidate_facts'] = [fact_snapshots[fid] for fid in statement['fact_ids']]
                row['task_obligation_details'] = [
                    {'classification': classification, 'obligation': item}
                    for classification, group in obligation_groups for item in group
                    if item['statement_id'] == statement['id']]
            statement_rows.append(row)
        relation_rows = []
        for relation in relations:
            cited = [statement['id'] for statement in statements
                     if _relation_cites_statement(relation, statement)]
            if not cited:
                raise ValueError(f'stale relation citations: {relation["id"]}')
            row = {
                'id': relation['id'], 'kind': relation['kind'],
                'from_id': relation['from_id'], 'to_id': relation['to_id'],
                'relation_sha256': canonical_sha256(relation), 'source': relation['source'],
                'cited_statement_ids': cited,
            }
            if packet_revision >= 3:
                row.update(semantic_review={'verdict': None, 'rationale': None},
                           task_scope_review={'disposition': None, 'rationale': None})
            else:
                row.update(review_decision=None, review_rationale=None)
            if packet_revision >= 4:
                row['candidate_relation'] = relation
                row['endpoint_facts'] = [
                    {'endpoint': endpoint, **fact_snapshots[relation[key]]}
                    for endpoint, key in (('from', 'from_id'), ('to', 'to_id'))]
            relation_rows.append(row)
        if (len(statement_rows) != verified['statement_count']
                or len(relation_rows) != verified['interpreted_relation_count']):
            raise ValueError(f'stale RFC source inventory: {task_id}')
        task_row = {
            'case_id': case_id, 'profiles': task['profiles'],
            'source_sha256': candidate['source_sha256'],
            'proposal_sha256': candidate['proposal_sha256'],
            'task_readiness_report_sha256': readiness['report_sha256'],
            'statements': statement_rows, 'relations': relation_rows,
            'external_model_contracts': task['external_model_contracts'],
            'task_scope_review_status': 'pending_independent_review',
        }
        if packet_revision >= 3:
            task_row['source_interpretation_review_status'] = 'pending_independent_review'
            task_row['relation_semantic_review_status'] = 'pending_independent_review'
        if packet_revision >= 5:
            task_row['source_url'] = verified['source_url']
            task_row['parent_sha256'] = verified['parent_sha256']
            task_row['objects'] = [
                {'id': obj['id'], 'candidate_object': obj,
                 'snapshot_sha256': canonical_sha256(obj),
                 'interpretation_review': {'verdict': None, 'rationale': None}}
                for obj in structure['objects']]
            task_row['facts'] = []
            for module, path, fact in iter_facts(structure):
                related_statements = [row['id'] for row in statements
                                      if fact['id'] in row['fact_ids']]
                field_reviews = []
                for name, cell in fact['fields'].items():
                    field_reviews.append({
                        'id': f"{fact['id']}/{name}", 'name': name,
                        'path': f'{path}/fields/{name}', 'cell': cell,
                        'source': fact['source'],
                        'snapshot_sha256': canonical_sha256({
                            'fact': fact, 'field': name, 'field_source': fact['source']}),
                        'interpretation_review': {'verdict': None, 'rationale': None},
                    })
                task_row['facts'].append({
                    'id': fact['id'], 'module': module, 'path': path,
                    'candidate_fact': fact, 'fact_sha256': canonical_sha256(fact),
                    'statement_ids': related_statements, 'field_reviews': field_reviews,
                })
        tasks[task_id] = task_row
    body = {
        'schema_version': f'sylph-tr.rfc-{candidate_revision}-review-packet/{packet_revision}.0',
        'candidate_revision': candidate_revision,
        'source_verification_report_sha256': verification['report_sha256'],
        'task_readiness_report_sha256': readiness['report_sha256'],
        'tasks': tasks, 'independent_semantic_review': False,
        'task_sufficiency_approved': False,
        'reviewed_correct_label_issued': False,
        'runtime_admission_granted': False,
        'purpose': ('complete_blank_source_object_field_relation_and_task_scope_review_inventory'
                    if packet_revision >= 5 else
                    'source_interpretation_relation_semantics_and_task_scope_with_candidate_snapshots'
                    if packet_revision == 4 else
                    'separate_blank_source_interpretation_relation_semantics_and_task_scope_decisions'
                    if packet_revision == 3 else
                    'complete_source_inventory_with_blank_independent_review_decisions'),
    }
    return {**body, 'packet_sha256': canonical_sha256(body)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--candidate-revision', choices=('v11', 'v12'), default='v11')
    parser.add_argument('--readiness-revision', type=int, choices=(5, 6, 7))
    parser.add_argument('--packet-revision', type=int, choices=(1, 2, 3, 4, 5, 6))
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    packet = build_packet(readiness_revision=args.readiness_revision,
                          packet_revision=args.packet_revision,
                          candidate_revision=args.candidate_revision)
    revision = int(packet['schema_version'].rsplit('/', 1)[1].split('.')[0])
    output = args.output or ROOT / BASE / f'rfc-{args.candidate_revision}-review-packet-v{revision}.json'
    content = json.dumps(packet, ensure_ascii=False, indent=2) + '\n'
    if output.exists() and output.read_text(encoding='utf8') != content:
        raise ValueError('existing review packet differs; choose a new versioned output')
    output.parent.mkdir(parents=True, exist_ok=True)
    if not output.exists():
        output.write_text(content, encoding='utf8')
    summary = {
        'tasks': len(packet['tasks']),
        'statements': sum(len(row['statements']) for row in packet['tasks'].values()),
        'relations': sum(len(row['relations']) for row in packet['tasks'].values()),
        'independent_semantic_review': False,
        'output': str(output),
    }
    if revision >= 5:
        summary['objects'] = sum(len(row['objects']) for row in packet['tasks'].values())
        summary['fields'] = sum(len(fact['field_reviews']) for row in packet['tasks'].values()
                                for fact in row['facts'])
    print(json.dumps(summary, ensure_ascii=False))


if __name__ == '__main__':
    main()
