"""Source-led generation hints and untrusted, field-level model accounting.

The existing source-language ledger is the only source parser. This module
packages it without truncation and checks references, not English entailment.
The output envelope leaves the existing six-module candidate schema unchanged.
"""
from copy import deepcopy
import re

from sylph_tr.generation.json_schema import validate_json_schema
from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_language_relations import build_language_relation_record
from sylph_tr.requirements.layer1_language_alignment import _cites
from sylph_tr.requirements.layer1_schema import FIELDS, GAP_CAUSES, closed, iter_facts

VERSION = 'sylph-tr.layer1-statement-generation-plan/1.0'
OUTPUT_VERSION = 'sylph-tr.layer1-statement-generation-output/1.0'
FACETS = ('actor', 'action', 'object', 'scope', 'condition', 'exception', 'logic',
          'temporal', 'success_prerequisite', 'modality', 'negation', 'quantifier')
INSTRUCTIONS = (
    'Use statement_generation_plan as a complete source-led checklist, not a gold interpretation. '
    'Read every source statement in the full protocol context; lexical proposals may be wrong. '
    'Generate one coordinated six-module candidate, not independent fragments. '
    'Return the requested output envelope with candidate and statement_accounting. '
    'For every source_statement_id, identify concrete field/relation/logic-group paths and '
    'candidate statement IDs, then list remaining facets and their gap causes. '
    'Keep actor, object, scope, conditions, exceptions, logical scope, successful prerequisites, '
    'modality and negation explicit. A fact ID, summary or quotation alone is not field coverage. '
    'Use only declared object IDs; do not merge by name or split a shared key by owner. '
    'Do not introduce storage, keys, trust, state or protocol steps to fill a gap. '
    'An unresolved parser proposal stays uncertain until the source justifies a reading. '
    'Accounting is an unreviewed model claim and never a semantic approval. '
)


def build_statement_generation_plan(source, *, registry=None):
    record = build_language_relation_record(source)
    field_names = {
        'actor': {'actor', 'subject', 'sender', 'receiver', 'holder', 'owner', 'role', 'peer'},
        'action': {'primitive', 'behavior', 'predicate', 'duties', 'access'},
        'object': {'inputs', 'outputs', 'data', 'key', 'state', 'message', 'contents'},
        'scope': {'scope', 'instance_scope', 'execution_scope'},
        'condition': {'when', 'predicate', 'conditions', 'repeat_condition', 'branch'},
        'exception': {'exceptions', 'on_failure'},
        'success_prerequisite': {'when', 'on_success', 'predicate'},
        'modality': {'behavior', 'property', 'duties', 'when', 'conditions'},
        'negation': {'behavior', 'property', 'predicate', 'conditions', 'exceptions'},
        'quantifier': {'behavior', 'property', 'conditions', 'knowers_complete', 'instance_scope'},
    }
    options = {facet: [kind+'.'+field for kind, fields in FIELDS.items() for field in fields
                      if field in names] for facet, names in field_names.items()}
    options.update(logic=['logic_groups', 'function.when', 'function.exceptions'],
                   temporal=['relations.before', 'relations.depends_on', 'function.when'])
    rows = []
    for statement in record['statements']:
        sid = statement['statement_id']
        relations = [r for r in record['relations'] if r['statement_id'] == sid]
        requirements = [r for r in record['requirements'] if r['statement_id'] == sid]
        required_facets = {'actor', 'action', 'object', 'scope'}
        for relation in relations:
            kind = relation['type']
            if kind in {'conditional_trigger', 'necessary_condition', 'exception'}:
                required_facets.add('exception' if kind == 'exception' else 'condition')
            if kind == 'requires_success':
                required_facets.update({'success_prerequisite', 'temporal'})
            if kind in {'before', 'after', 'temporal_before', 'temporal_after'}:
                required_facets.add('temporal')
            if (relation.get('condition') or {}).get('operator') in {'AND', 'OR', 'NOT'}:
                required_facets.add('logic')
        if requirements:
            required_facets.add('modality')
        if any(r['requirement_kind'] in {'prohibition', 'no_obligation'} for r in requirements):
            required_facets.add('negation')
        if any(b['statement_id'] == sid and b['kind'] == 'negation' for b in record['context_bindings']):
            required_facets.add('negation')
        rows.append({'source_statement_id': sid, 'source': deepcopy(statement),
            **{key: deepcopy([row for row in record.get(key, []) if row['statement_id'] == sid])
               for key in ['events', 'relations', 'requirements', 'unresolved_cues', 'context_bindings']},
            'facets_to_account_for': sorted(required_facets),
            'unresolved_actor_object_scope': 'Resolve from the source or record a gap; do not infer from IDs.'})
    body = {'schema_version': VERSION, 'source_sha256': record['source_sha256'],
        'source_version_sha256': record['source_version_sha256'],
        'source_record_sha256': record['record_sha256'], 'statements': rows,
        'field_options': options, 'objects': deepcopy(registry['objects']) if registry else [],
        'object_table_supplied': registry is not None,
        'omitted_source_statements': [], 'model_calls': 0,
        'semantic_fidelity_passed': False,
        'authority': 'unverified_source_proposals_not_gold_or_repair_permission'}
    return {**body, 'plan_sha256': canonical_sha256(body)}


def _accounting_schema(plan):
    text = {'type': 'string', 'minLength': 1, 'maxLength': 3000}
    def array(items, maximum=256):
        return {'type': 'array', 'items': items, 'maxItems': maximum}
    facet = {'enum': list(FACETS)}
    row = closed({'source_statement_id': {'enum': [r['source_statement_id'] for r in plan['statements']]},
        'outcome': {'enum': ['mapped', 'partial', 'unresolved', 'unsupported', 'not_modeling_relevant']},
        'candidate_statement_ids': array(text),
        'targets': array(closed({'kind': {'enum': ['field', 'relation', 'logic_group']},
                                'path': text, 'facets': {**array(facet, len(FACETS)), 'minItems': 1, 'uniqueItems': True}})),
        'gaps': array(closed({'facet': facet, 'cause': {'enum': list(GAP_CAUSES)}, 'description': text})),
        'reason': text})
    return array(row, max(1, len(plan['statements'])*2))


def statement_generation_schema(candidate_schema, plan):
    candidate = deepcopy(candidate_schema)
    definitions = candidate.pop('$defs', {})
    result = closed({'schema_version': {'const': OUTPUT_VERSION},
        'plan_sha256': {'const': plan['plan_sha256']}, 'candidate': candidate,
        'statement_accounting': _accounting_schema(plan)})
    result['properties']['statement_accounting']['minItems'] = len(plan['statements'])
    result['$defs'] = definitions
    return result


def split_statement_generation_output(parsed):
    if isinstance(parsed, dict) and parsed.get('schema_version') == OUTPUT_VERSION:
        return deepcopy(parsed.get('candidate')), True
    return deepcopy(parsed), False


def _at(candidate, path):
    value = candidate
    for part in path.split('/')[1:]:
        value = value[int(part)] if isinstance(value, list) else value[part]
    return value


def _candidate_cites(candidate_statement, source_statement):
    # This sidecar is produced before the normal candidate schema inspection.
    # Invalid source containers must remain diagnostics, not parser exceptions.
    try:
        return _cites(candidate_statement, source_statement)
    except (KeyError, TypeError, AttributeError):
        return False


def inspect_statement_accounting(parsed, plan, candidate):
    _, present = split_statement_generation_output(parsed)
    diagnostics, entries, seen = [], [], set()
    source_rows = {row['source_statement_id']: row for row in plan['statements']}
    structure = candidate.get('structure') if isinstance(candidate, dict) else None
    structure = structure if isinstance(structure, dict) else {}
    statements = {row['id']: row for row in structure.get('statements', [])
                  if isinstance(row, dict) and isinstance(row.get('id'), str)} if isinstance(structure.get('statements', []), list) else {}
    try:
        facts = {'/structure'+path: row for _, path, row in iter_facts(structure) if isinstance(row, dict)}
    except (KeyError, TypeError, AttributeError):
        facts = {}

    def issue(code, sid=None, path=None, detail=None):
        diagnostics.append({'code': code, 'source_statement_id': sid, 'candidate_path': path,
                            'detail': detail, 'repair_authorized': False})

    if present:
        if parsed.get('plan_sha256') != plan['plan_sha256']:
            issue('accounting.plan_binding')
        if parsed.get('candidate') != candidate:
            issue('accounting.parent_binding')
        claims = parsed.get('statement_accounting')
        schema_check = validate_json_schema(claims, _accounting_schema(plan))
        if not schema_check['passed']:
            issue('accounting.schema', detail=schema_check['violations'])
    else:
        claims = []
        issue('accounting.absent', detail='Historical or nonconforming output; no per-statement model accounting.')
    for claim in claims if isinstance(claims, list) else []:
        if not isinstance(claim, dict) or not isinstance(claim.get('source_statement_id'), str):
            continue
        sid = claim['source_statement_id']
        if sid not in source_rows:
            issue('accounting.source_reference', sid); continue
        if sid in seen:
            issue('accounting.duplicate_statement', sid)
        seen.add(sid)
        linked = claim.get('candidate_statement_ids', [])
        linked = linked if isinstance(linked, list) else []
        fact_ids = set()
        for identity in linked:
            item = statements.get(identity) if isinstance(identity, str) else None
            if item is None:
                issue('accounting.statement_reference', sid, detail=identity)
            elif not _candidate_cites(item, source_rows[sid]['source']):
                issue('accounting.statement_source', sid, detail=identity)
            else:
                references = item.get('fact_ids', [])
                if not isinstance(references, list):
                    issue('accounting.statement_fact_ids', sid, detail=identity)
                else:
                    fact_ids.update(i for i in references if isinstance(i, str))
        snapshots = []
        accounted_facets = {g['facet'] for g in claim.get('gaps', [])
                            if isinstance(g, dict) and isinstance(g.get('facet'), str)} if isinstance(claim.get('gaps'), list) else set()
        targets = claim.get('targets', [])
        for target in targets if isinstance(targets, list) else []:
            if not isinstance(target, dict):
                continue
            path = target.get('path'); kind = target.get('kind')
            valid = isinstance(path, str) and (
                (kind == 'field' and re.fullmatch(r'/structure/modules/[a-z_]+/[a-z_]+/\d+/fields/[a-z_]+', path))
                or (kind == 'relation' and re.fullmatch(r'/structure/relations/\d+', path))
                or (kind == 'logic_group' and re.fullmatch(r'/structure/logic_groups/\d+', path)))
            if not valid:
                issue('accounting.target_path', sid, path); continue
            try:
                value = _at(candidate, path)
            except (KeyError, TypeError, IndexError, ValueError):
                issue('accounting.target_missing', sid, path); continue
            if kind == 'field':
                fact = facts.get(path.split('/fields/')[0], {})
                if not isinstance(fact.get('id'), str) or fact['id'] not in fact_ids:
                    issue('accounting.target_not_mapped', sid, path)
                if not isinstance(value, dict) or value.get('status') != 'specified':
                    issue('accounting.target_unresolved', sid, path)
                field_key = str(fact.get('kind')) + '.' + path.rsplit('/', 1)[1]
                facets = target.get('facets', []) if isinstance(target.get('facets'), list) else []
                for facet in facets:
                    if not isinstance(facet, str) or field_key not in plan['field_options'].get(facet, []):
                        issue('accounting.target_facet_mismatch', sid, path, facet)
                    else:
                        accounted_facets.add(facet)
            elif not isinstance(value, dict) or not _candidate_cites(value, source_rows[sid]['source']):
                issue('accounting.target_source', sid, path)
            else:
                facets = target.get('facets', []) if isinstance(target.get('facets'), list) else []
                accounted_facets.update(f for f in facets if isinstance(f, str))
            snapshots.append({'path': path, 'facets': deepcopy(target.get('facets')),
                              'value': deepcopy(value)})
        if claim.get('outcome') == 'mapped' and (not snapshots or claim.get('gaps')):
            issue('accounting.incomplete_mapping_claim', sid)
        if claim.get('outcome') in {'partial', 'unresolved', 'unsupported'} and not claim.get('gaps'):
            issue('accounting.gap_reason_missing', sid)
        missing_facets = sorted(set(source_rows[sid]['facets_to_account_for'])-accounted_facets)
        if missing_facets and claim.get('outcome') != 'not_modeling_relevant':
            issue('accounting.facet_unaccounted', sid, detail=missing_facets)
            diagnostics[-1]['kind'] = 'semantic_suspicion'
        entries.append({'source_statement_id': sid, 'source': deepcopy(source_rows[sid]['source']),
            'model_claim': deepcopy(claim), 'target_values': snapshots,
            'assessment': 'model_accounting_requires_source_review', 'human_decision': None})
    missing = sorted(set(source_rows)-seen)
    for sid in missing:
        issue('accounting.statement_missing', sid)
    body = {'schema_version': 'sylph-tr.layer1-statement-accounting/1.0',
        'plan_sha256': plan['plan_sha256'], 'candidate_sha256': canonical_sha256(candidate),
        'model_output_sha256': canonical_sha256(parsed), 'accounting_available': present,
        'entries': entries, 'missing_statement_ids': missing, 'diagnostics': diagnostics,
        'semantic_fidelity_passed': False, 'handoff_authorized': False,
        'authority': 'model_self_report_and_reference_checks_not_source_semantic_verdict'}
    return {**body, 'report_sha256': canonical_sha256(body)}
