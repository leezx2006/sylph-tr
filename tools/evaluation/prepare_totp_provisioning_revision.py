"""Prepare a source-cited analyst revision of the frozen TOTP first response.

This is a human-authored proposal for testing the manual revision contract.
It is neither an automatic model repair nor an independent semantic review.
"""
from __future__ import annotations

import argparse
from copy import deepcopy
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_extraction import compile_anchored_extraction
from sylph_tr.requirements.layer1_manual_revision import validate_manual_revision
from sylph_tr.requirements.layer1_source_repair import inspect_candidate


FIRST = (ROOT / 'artifacts/layer1-backend-repair-20260925'
         / 'live-totp-post-english-20260926/runtime/host-trust-v1/clarifications'
         / '58a86551c4d24d149a3a8387/extraction-0.json')
EXPECTED_RESPONSE = 'b5ca579142ddc6b0ac5c67f1dc29823156c053539cbb4ef3009d58c59f288ea6'
EXPECTED_SOURCE = 'fe86330a1ae9eff387756321604baae9eb17a1a177dabf5cc8692dbfe2e4b26b'
OLD_FACTS = {'fact_key_time_step_value_x', 'fact_key_initial_counter_time_t0'}


def build():
    first = json.loads(FIRST.read_text(encoding='utf-8'))['record']
    source = first['request']['natural_language']
    parent = first['candidate']
    if (first['original_response_sha256'] != EXPECTED_RESPONSE
            or canonical_sha256(first['original_response']) != EXPECTED_RESPONSE
            or first['source_sha256'] != EXPECTED_SOURCE
            or text_sha256(source) != EXPECTED_SOURCE
            or canonical_sha256(parent) != first['candidate_sha256']):
        raise ValueError('frozen TOTP first response or source changed')
    candidate = deepcopy(parent)
    structure = candidate['structure']
    objects = structure['objects']

    def object_id(kind, name):
        matches = [row['id'] for row in objects
                   if row['kind'] == kind and row['name'] == name]
        if len(matches) != 1:
            raise ValueError('frozen TOTP object identity changed: ' + name)
        return matches[0]

    roles = {name: object_id('role', name) for name in ('prover', 'verifier')}
    values = [object_id('data', name) for name in
              ('time-step value X', 'initial counter time T0')]
    facts = structure['modules']['initial_trust']['facts']
    removed = [row for row in facts if row['id'] in OLD_FACTS]
    if {row['id'] for row in removed} != OLD_FACTS or any(row['kind'] != 'key' for row in removed):
        raise ValueError('frozen TOTP malformed key facts changed')
    linked = [row['id'] for row in structure['relations']
              if row.get('from_id') in OLD_FACTS or row.get('to_id') in OLD_FACTS]
    referencing = [row['id'] for row in structure['statements']
                   if OLD_FACTS & set(row['fact_ids'])]
    if linked or referencing != ['stmt_provisioning_params']:
        raise ValueError('frozen TOTP fact dependencies changed')
    facts[:] = [row for row in facts if row['id'] not in OLD_FACTS]
    new_ids = []
    for name, holder in roles.items():
        fact_id = 'fact_knowledge_provisioned_parameters_' + name
        new_ids.append(fact_id)
        facts.append({'id': fact_id, 'kind': 'knowledge',
            'fields': {
                'holder': {'status': 'specified', 'value': holder,
                           'question': 'Who receives the provisioned parameters?'},
                'values': {'status': 'specified', 'value': values,
                           'question': 'Which parameters are communicated?'},
                'when': {'status': 'specified', 'value': 'during provisioning',
                         'question': 'When are these parameters established?'},
                'acquisition': {'status': 'specified',
                                'value': 'communicated as part of the provisioning step',
                                'question': 'How are the parameters acquired?'},
            }, 'source': {'kind': 'original_explicit', 'citation_ids': ['source_0005']}})
    statement = next(row for row in structure['statements']
                     if row['id'] == 'stmt_provisioning_params')
    statement['fact_ids'] = new_ids
    logic = next(row for row in structure['logic_groups']
                 if row['id'] == 'logic_group_shared_secret_or_transformation')
    alternative = next(row for row in logic['alternatives']
                       if row['id'] == 'alt_secret_transformation')
    alternative['text'] = 'the knowledge of a secret transformation to generate a shared secret'

    evidence = [
        {'kind': 'fact', 'id': row['id'],
         'source_segment_ids': list(row['source']['citation_ids']),
         'reason': 'Replace a data parameter misclassified as a cryptographic key; retain the cited provisioning requirement.'}
        for row in removed]
    evidence += [
        {'kind': 'fact', 'id': fact_id, 'source_segment_ids': ['source_0005'],
         'reason': 'The source says X and T0 are established and communicated between the prover and verifier.'}
        for fact_id in new_ids]
    evidence += [
        {'kind': 'statement', 'id': statement['id'],
         'source_segment_ids': ['source_0005'],
         'reason': 'Bind the unchanged provisioning statement to the replacement knowledge facts.'},
        {'kind': 'logic_group', 'id': logic['id'],
         'source_segment_ids': ['source_0001'],
         'reason': 'Use the exact cited source phrase for the alternative; keep the OR operator and object reference.'},
    ]
    manual = validate_manual_revision(parent, candidate, evidence, source)
    inspected = inspect_candidate(candidate, source_text=source)
    if not inspected['schema_passed'] or inspected['structural_conflicts'] or inspected['diagnostics']:
        raise ValueError('analyst proposal did not pass the current host checks')
    compile_anchored_extraction(candidate, source_text=source)
    report = {
        'schema_version': 'sylph-tr.layer1-analyst-proposal/1.0',
        'authority': 'analyst_proposal_not_independent_source_review',
        'source_sha256': EXPECTED_SOURCE,
        'first_response_sha256': EXPECTED_RESPONSE,
        'parent_candidate_sha256': canonical_sha256(parent),
        'candidate_sha256': canonical_sha256(candidate),
        'change_evidence_sha256': canonical_sha256(evidence),
        'changed_entities': manual['changed_entities'],
        'schema_passed': inspected['schema_passed'],
        'structural_conflicts': len(inspected['structural_conflicts']),
        'unmapped_source_statements': inspected['unmapped_statements'],
        'model_calls': 0, 'automatic_repair_success': False,
        'draft_created': False, 'semantic_fidelity_passed': False,
        'security_verified': False,
    }
    report['report_sha256'] = canonical_sha256(report)
    return {'parent': parent, 'candidate': candidate, 'source_text': source,
            'change_evidence': evidence, 'report': report}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir', type=Path, required=True)
    args = parser.parse_args()
    result = build()
    args.output_dir.mkdir(parents=True, exist_ok=False)
    for name, value in (('candidate.json', result['candidate']),
                        ('change-evidence.json', result['change_evidence']),
                        ('report.json', result['report'])):
        (args.output_dir / name).write_text(
            json.dumps(value, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(result['report'], ensure_ascii=False))


if __name__ == '__main__':
    main()
