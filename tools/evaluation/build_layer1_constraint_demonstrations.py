"""Persist explicitly hand-authored host fixtures; no model efficacy claims."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT/'src'), str(ROOT), str(ROOT/'tests')]

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_source_repair import inspect_candidate, build_repair_context, apply_repair_patch
from sylph_tr.requirements.layer1_semantic_experiment import build_experiment_context, apply_experiment_patch
from sylph_tr.requirements.layer1_language_relations import build_language_relation_record
from tests.layer1_constraint_cases import wire_case
from tests.layer1_cases import known, unknown
from tests.unit.test_layer1_semantic_experiment import case, patch, PATH


def write(directory, name, value):
    with (directory/name).open('x', encoding='utf-8') as f:
        json.dump(value, f, ensure_ascii=False, indent=2)


def demonstration(out, name, source, parent, context, proposal, apply):
    directory = out/name; directory.mkdir()
    for filename, value in [('source.json', source), ('parent.json', parent), ('context.json', context), ('patch.json', proposal)]:
        write(directory, filename, value)
    raw = {'fixture': 'hand_authored'}
    if canonical_sha256(raw) != context['original_response_sha256']:
        raise AssertionError('fixture raw response identity changed')
    write(directory, 'original-response.json', raw)
    prior_hash = canonical_sha256(parent)
    try:
        child, receipt = apply(proposal)
        write(directory, 'child.json', child); write(directory, 'receipt.json', receipt)
        def difference(left, right, path=''):
            if left == right:
                return []
            if isinstance(left, dict) and isinstance(right, dict) and set(left) == set(right):
                return [row for key in sorted(left) for row in difference(left[key], right[key], path+'/'+key)]
            if isinstance(left, list) and isinstance(right, list) and len(left) == len(right):
                return [row for i, (a, b) in enumerate(zip(left, right)) for row in difference(a, b, path+'/'+str(i))]
            return [{'path': path or '/', 'before': left, 'after': right}]
        write(directory, 'diff.json', difference(parent, child))
        status = 'applied_mechanically_unreviewed'
    except ValueError as exc:
        write(directory, 'failure.json', {'error': str(exc), 'parent_candidate_sha256': prior_hash,
            'patch_sha256': canonical_sha256(proposal), 'candidate_applied': False})
        status = 'rejected_parent_retained'
    if canonical_sha256(parent) != prior_hash:
        raise AssertionError('parent was mutated')
    write(directory, 'provenance.json', {'origin': 'hand_authored_development_fixture',
        'model_calls': 0, 'independent_reference': False, 'human_semantic_review': None,
        'semantic_fidelity_passed': False, 'status': status})
    return {'name': name, 'status': status, 'origin': 'hand_authored_development_fixture'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    out = parser.parse_args().output; out.mkdir(parents=True, exist_ok=False)
    rows = []; source, parent = case(); raw = {'fixture': 'hand_authored'}
    ids = [s['statement_id'] for s in build_language_relation_record(source)['statements']]
    ctx = build_experiment_context(parent, source=source, source_statement_ids=ids,
        allowed_paths=[PATH], original_response=raw)
    good = patch(source, ctx)
    run = lambda p: apply_experiment_patch(parent, p, ctx, source=source, original_response=raw)
    rows.append(demonstration(out, 'condition_field', source, parent, ctx, good, run))
    bad = deepcopy(good); bad['edits'][0]['path'] = '/structure/modules/cryptography/facts/0'
    rows.append(demonstration(out, 'operation_deletion_rejected', source, parent, ctx, bad, run))
    bad = deepcopy(good); bad['edits'][0]['evidence'][0]['quote'] = 'unsupported quotation'
    rows.append(demonstration(out, 'false_evidence_rejected', source, parent, ctx, bad, run))
    child, receipt = run(good)
    ctx2 = build_experiment_context(child, source=source, source_statement_ids=ids,
        allowed_paths=[PATH], original_response=raw, round_index=2, previous_receipt=receipt)
    bad = patch(source, ctx2, unknown())
    rows.append(demonstration(out, 'condition_erasure_rejected', source, child, ctx2, bad,
        lambda p: apply_experiment_patch(child, p, ctx2, source=source, original_response=raw)))

    source, parent = case()
    parent['structure']['relations'].append({'id': 'bad_identity', 'kind': 'same_as',
        'from_id': 'alice', 'to_id': 'bob', 'source': {'kind': 'model_interpretation', 'citation_ids': ['source_0001']}})
    permission = {'path': '/structure/relations/0', 'id': 'bad_identity', 'source_segment_ids': ['source_0001'],
                  'reason': 'Remove a proposed identity in an isolated experiment; no source certification'}
    ctx = build_experiment_context(parent, source=source, source_statement_ids=ids,
        allowed_paths=['/structure/relations/0'], removal_permissions=[permission], original_response=raw)
    proposal = patch(source, ctx)
    proposal['edits'][0].update(op='remove_identity', path='/structure/relations/0', value={'id': 'bad_identity'})
    proposal['affected_entities'] = [{'kind': 'relation', 'id': 'bad_identity'}]
    rows.append(demonstration(out, 'identity_relation', source, parent, ctx, proposal,
        lambda p: apply_experiment_patch(parent, p, ctx, source=source, original_response=raw)))

    request, parent = wire_case(); raw = {'fixture': 'hand_authored'}
    fields = parent['structure']['modules']['cryptography']['facts'][0]['fields']
    fields.update(primitive=known('hash'), composition=known('sig := H(m)'),
        inputs=known(['sig']), outputs=known(['m']), key=unknown(status='not_applicable'))
    inspection = inspect_candidate(parent, source_text=request['natural_language'])
    ctx = build_repair_context(request, raw, parent, inspection, round_index=1)
    proposal = {'schema_version': 'sylph-tr.layer1-repair-patch/1.1', 'context_sha256': ctx['context_sha256'],
        'decision': 'patch', 'reason': 'Hand-authored internal-contract fixture, not a semantic gold candidate',
        'edits': [{'op': 'replace_cell', 'path': '/structure/modules/cryptography/facts/0/fields/'+field,
                   'value': known(refs), 'source_segment_ids': ['source_0001'],
                   'reason': 'Match resolved formula parameter roles'} for field, refs in [('inputs', ['m']), ('outputs', ['sig'])]]}
    run = lambda p: apply_repair_patch(parent, p, ctx, source_text=request['natural_language'], original_response=raw)
    rows.append(demonstration(out, 'formula_parameters', request['natural_language'], parent, ctx, proposal, run))
    bad = deepcopy(proposal); bad['edits'][0]['value'] = unknown()
    rows.append(demonstration(out, 'parameter_erasure_rejected', request['natural_language'], parent, ctx, bad, run))
    write(out, 'index.json', {'model_calls': 0, 'demonstrations': rows,
        'semantic_gain': 'not_measured', 'warning': 'Manual fixtures prove host behavior only.'})
    print(json.dumps(rows, ensure_ascii=False))


if __name__ == '__main__':
    main()
