"""Versioned analyst revisions after source-review feedback; no model or prover calls."""
from copy import deepcopy
import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_bundle import unresolved_items
from sylph_tr.requirements.layer1_gaps import RESOLUTIONS
from sylph_tr.requirements.layer1_schema import FIELDS, iter_facts
from sylph_tr.requirements.requirement_outline import build_outline


def read(path):
    return json.loads(path.read_text(encoding='utf8'))


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def known(value):
    return {'status': 'specified', 'value': value, 'question': ''}


def prepare_revision(root=ROOT):
    phase = root / 'artifacts/layer1-handoff-20260922'
    old = phase / 'real-source-review-candidates'
    pilot = phase / 'real-source-pilot'
    results = {}
    for identity in ('rfc6238_fragment', 'rfc9449_fragment'):
        case = read(pilot / (identity + '.json'))
        previous = read(old / (identity + '-audit.json'))
        proposal = read(old / (identity + '-proposal.json'))
        request = read(phase / 'real-source-anchor-transport' / (identity + '-request.json'))
        parent = (pilot / (case['source_group'] + '.txt')).read_text(encoding='utf8')
        assert text_sha256(parent) == case['parent_source_sha256']
        assert text_sha256(request['natural_language']) == case['source_sha256']
        parent_spans = deepcopy(case['parent_spans'])
        if identity == 'rfc9449_fragment':
            parent_spans = []
            for start, stop in [('4.2.  DPoP Proof JWT Syntax', '5.  DPoP Access Token Request'),
                                ('11.1.  DPoP Proof Replay', '11.2.  DPoP Proof Pre-generation')]:
                a = parent.index('\n' + start + '\n') + 1
                b = parent.index('\n' + stop + '\n', a)
                text = parent[a:b].rstrip()
                parent_spans.append({'start': a, 'end': a + len(text), 'text': text})
            request['natural_language'] = '\n\n'.join(s['text'] for s in parent_spans)
        source = request['natural_language']

        def evidence(quote, kind='original_explicit'):
            start = source.index(quote)
            return {'document_id': 'original', 'kind': kind,
                    'spans': [{'start': start, 'end': start + len(quote), 'quote': quote}]}

        def rebase(value):
            if isinstance(value, dict):
                if set(value) == {'document_id', 'kind', 'spans'}:
                    value['spans'] = [evidence(s['quote'])['spans'][0] for s in value['spans']]
                else:
                    for child in value.values():
                        rebase(child)
            elif isinstance(value, list):
                for child in value:
                    rebase(child)

        rebase(proposal)
        structure = proposal['structure']
        facts = {f['id']: f for _, _, f in iter_facts(structure)}
        statements = {s['id']: s for s in structure['statements']}
        resolved = {}

        def revise_field(fid, field, value, cause, basis, quote=None):
            facts[fid]['fields'][field] = known(value)
            if quote:
                span = evidence(quote)['spans'][0]
                if span not in facts[fid]['source']['spans']:
                    facts[fid]['source']['spans'].append(span)
            resolved[fid + '/' + field] = (cause, basis)

        if identity == 'rfc6238_fragment':
            otp_quote = case['parent_spans'][-1]['text']
            revise_field('prover_role', 'duties', 'May send the same OTP more than once within a time-step window.',
                         'extraction_error', 'The frozen OTP submission passage already identifies the prover.', otp_quote)
            revise_field('verifier_role', 'duties', 'Validate OTP submissions and refuse reuse of the same OTP after success.',
                         'extraction_error', 'The frozen acceptance passage already identifies the verifier.', otp_quote)
            revise_field('reject_second_acceptance', 'predicate',
                         'MUST NOT accept another attempt of the same OTP after its first successful validation.',
                         'extraction_error', 'RFC 6238 section 5.2: same OTP, after successful validation.')
            revise_field('one_time_acceptance', 'behavior',
                         'MUST NOT accept a repeated attempt of the same OTP after successful validation.',
                         'extraction_error', 'Preserve mandatory rejection and the identity of the repeated OTP.')
            revise_field('one_time_acceptance', 'when', 'after the first successful validation of that same OTP',
                         'extraction_error', 'The condition refers to the same OTP, not every subsequent authentication.')
            for name in ('interaction', 'state_and_threat', 'goals'):
                proposal['sections'][name]['text'] = proposal['sections'][name]['text'].replace(
                    'A second OTP acceptance after a first successful validation is forbidden.',
                    'The verifier MUST NOT accept a repeated attempt of the same OTP after its first successful validation.')
            statements['r5_per_prover_uniqueness']['note'] = (
                'The secret is unique per prover. This is not fresh-key-per-session and not uniqueness of an object ID. '
                'The current contract cannot enforce this source-level uniqueness constraint.')
            statements['otp_second_acceptance_forbidden']['note'] = (
                'Same OTP after success; not all later attempts and not a permanent blacklist of numeric code values. '
                'An executable identity including prover/time context still needs a reviewed representation.')
            required = ['statement/r5_per_prover_uniqueness', 'statement/integer_time_step_count', 'statement/time_range_after_2038']
        else:
            intro = 'To validate a DPoP proof, the receiving server MUST ensure the\n   following:'
            tracking = parent[parent.index('   In the context of the target URI, servers can store'):parent.index('\n\n   In order to guard against memory exhaustion')].strip()
            revise_field('jwt_signature_check', 'actor', 'Server', 'source_context_missing',
                         'RFC 9449 section 4.3 assigns the checklist to the receiving server.', intro)
            for fid, value in [('client_role', 'May reuse a server-provided nonce in multiple DPoP proofs.'),
                               ('server_role', 'Validate DPoP proofs; may accept reuse of a server-provided nonce.')]:
                revise_field(fid, 'duties', value, 'extraction_error',
                             'The frozen nonce-reuse passage names the roles; expanded section 4.3 supports server validation.',
                             intro if fid == 'server_role' else None)
            # A permitted server-side technique is not an unconditional check.
            fields = {name: {'status': 'not_stated', 'value': None,
                            'question': 'Not established for this field by the reviewed selected context: ' + name}
                      for name in FIELDS['function']}
            fields.update(subject=known('Server'), data=known(['JTI', 'JWT']),
                behavior=known('May store proof jti values in the context of the target URI and decline requests to that URI with a previously seen jti.'),
                when=known('During the acceptance time window of the respective DPoP proof JWT.'),
                exceptions=known('Strict enforcement may be infeasible when servers behind one endpoint have no shared state.'))
            row = {'id': 'server_jti_tracking', 'kind': 'function', 'fields': fields, 'source': evidence(tracking)}
            structure['modules']['goals']['functional_facts'].append(row)
            facts[row['id']] = row
            structure['statements'].append({'id': 'server_jti_tracking_context', 'source': evidence(tracking),
                'fact_ids': [row['id']], 'status': 'mapped',
                'note': 'Server-side optional tracking with URI and validity-window scope. Not a mandatory duplicate check.'})
            checklist = source[source.index('4.3.  Checking DPoP Proofs'):source.index('These checks may be performed in any order.') + len('These checks may be performed in any order.')]
            statements['check_order_antecedent']['source'] = evidence(checklist)
            statements['check_order_antecedent']['status'] = 'unsupported'
            statements['check_order_antecedent']['note'] = (
                'The antecedent is the section 4.3 validation checklist. Context is resolved; the whole checklist and '
                'its permitted ordering are not yet represented by the current facts. No ordering claim about section 11.1 follows.')
            statements['conditional_token_replay_statement']['note'] = (
                'Preserve the conjunction of jti tracking, duplicate rejection and nonce lifetime, and the relative '
                'no-additional-risk conclusion. Section 11.1 supports server-side tracking; formal threat/property encoding remains unsupported.')
            proposal['sections']['interaction']['text'] = (
                'The receiving server validates the DPoP proof against the section 4.3 checklist. Its checks may be performed '
                'in any order. Only the signature check is represented in the current facts; the remaining checklist is retained in source.')
            proposal['sections']['interaction']['quotes'] = [checklist]
            proposal['sections']['interaction']['question'] = 'How should the remaining checklist and its scoped ordering be represented?'
            proposal['sections']['state_and_threat']['text'] = (
                'Servers may track jti per target URI over the proof acceptance window. Nonce reuse is permitted. '
                'The no-additional-token-replay-risk claim requires jti tracking and rejection of duplicates over the nonce lifetime. '
                'No unconditional check, once-only nonce, or formal security proof is inferred.')
            proposal['sections']['state_and_threat']['quotes'].append(tracking)
            required = ['statement/check_order_antecedent', 'statement/conditional_token_replay_statement']

        draft = build_outline(request, proposal)
        assert not draft['accepted'] and not draft['semantic_fidelity_passed']
        assert not [d for d in draft['consistency']['diagnostics'] if d['status'] == 'conflict']
        unknowns = unresolved_items(draft['structure'])
        dispositions = []
        for row in previous['unresolved_fields_and_scopes']:
            fid, field = row['fact_id'], row['field']
            cause, basis = resolved.get(row['id'], ('unassessed_missing_information',
                'An empty cell alone does not establish whether the full RFC is silent; retain pending source/contract analysis.'))
            if row['id'] not in resolved:
                if field in {'scope', 'instance_scope'}:
                    cause, basis = 'representation_unsupported', (
                        'This field only accepts a session-object ID. The relevant prover, time-step, URI or nonce-lifetime '
                        'scope has no reviewed mapping into that representation; inventing a session ID would not resolve it.')
                elif field == 'identity':
                    cause, basis = 'source_unspecified', 'The selected standard text defines generic roles, not concrete deployment identities.'
                elif identity == 'rfc9449_fragment' and fid in {'nonce_reuse', 'client_nonce_reuse'} and field in {'when', 'exceptions'}:
                    cause, basis = 'source_unspecified', (
                        'No extra acceptance gate is supplied by the nonce-reuse permission. The subsequent jti condition qualifies '
                        'the risk statement, not that permission. Other validation requirements remain separate.')
            dispositions.append({'id': row['id'], 'cause': cause, 'basis': basis,
                'resolution': RESOLUTIONS[cause], 'classification_scope': 'selected_context_and_current_contract',
                'disposition': 'resolved_in_revision_pending_review' if row['id'] in resolved else 'retained_unknown',
                'review_status': 'analyst_assessment_pending_independent_review'})
            if row['id'] not in resolved:
                if fid in facts:
                    facts[fid]['fields'][field]['cause'] = cause
                else:
                    obj = next(o for o in structure['objects'] if o['id'] == fid)
                    obj['scope']['cause'] = cause
        # Cause labels travel with the source proposal. They remain unconfirmed
        # interpretations and never turn unknown cells into known values.
        draft = build_outline(request, proposal)
        unknowns = unresolved_items(draft['structure'])
        matrix = [{'fact_id': f['id'], 'field': name, 'path': f'{path}/fields/{name}',
                   'module': module, 'cell': deepcopy(cell), 'source': deepcopy(f['source']),
                   'review_status': 'pending_independent_review'}
                  for module, path, f in iter_facts(structure) for name, cell in f['fields'].items()]
        statuses = {'statement/' + s['id']: s['status'] for s in structure['statements']}
        blockers = [t for t in required if statuses[t] != 'mapped']
        audit = {'revision': 2, 'case_id': identity, 'annotation_kind': 'analyst_revision_pending_review',
            'human_confirmation': False, 'independent_semantic_review': False, 'runtime_admission_granted': False,
            'normal_generation_eligible': False, 'reviewed_correct_label_issued': False,
            'source_context_expanded': source != case['natural_language'],
            'source_sha256': text_sha256(source), 'parent_source_sha256': text_sha256(parent),
            'proposal_sha256': canonical_sha256(proposal), 'draft_sha256': draft['draft_sha256'],
            'parent_spans': parent_spans, 'original_unknown_dispositions': dispositions,
            'unresolved_fields_and_scopes': unknowns, 'field_matrix': matrix,
            'task_sufficiency': {'task_id': 'complete_protocol_model', 'required_targets': required,
                'blocking_targets': blockers, 'status': 'incomplete' if blockers else 'unreviewed',
                'basis': 'Necessary unresolved statements already block this task; this is not a complete inventory of requirements.'},
            'previous_files_sha256': {p.name: digest(p) for p in old.glob(identity + '-*.json')},
            'logical_checks': {'alternatives_not_conjoined': True, 'conditions_preserved_in_proposal': True,
                'permissions_not_promoted_to_requirements': True, 'prohibition_keeps_same_object_and_success_condition': True,
                'assessment_kind': 'analyst_field_review_not_independent_proof'},
            'model_calls': 0, 'prover_calls': 0, 'workflow_submissions': 0,
            'remaining_scope': 'Partial source interpretation; no complete RFC model, exhaustive gold labels or proof.'}
        results[identity] = {'request': request, 'proposal': proposal, 'draft': draft, 'audit': audit}
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir', type=Path, default=ROOT / 'artifacts/layer1-handoff-20260922/real-source-review-v2')
    args = parser.parse_args()
    cases = prepare_revision()
    contents = {f'{identity}-{kind}.json': json.dumps(value, ensure_ascii=False, indent=2) + '\n'
                for identity, case in cases.items() for kind, value in case.items()}
    # Preflight every file before any write; never rewrite a historical revision.
    for name, content in contents.items():
        path = args.output_dir / name
        if path.exists() and path.read_text(encoding='utf8') != content:
            raise ValueError('Existing revision differs; choose a new output directory: ' + name)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    for name, content in contents.items():
        path = args.output_dir / name
        if not path.exists():
            path.write_text(content, encoding='utf8')
    print(json.dumps({'cases': len(cases), 'original_unknowns_classified': sum(len(c['audit']['original_unknown_dispositions']) for c in cases.values()),
        'model_calls': 0, 'prover_calls': 0, 'reviewed_correct_real_cases': 0, 'output': str(args.output_dir)}, ensure_ascii=False))


if __name__ == '__main__':
    main()
