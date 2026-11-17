"""Read-only statement diagnostics and exact, source-bound expectation checks.

Lexical source hints are suspicions, never entailment decisions. A contract is
an externally supplied expectation, not proof of reviewer authority. This module
cannot grant repairs, resolve a source review, or authorize a Layer 2 handoff.
"""
from copy import deepcopy
import re

from sylph_tr.generation.json_schema import validate_json_schema
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_extraction import source_catalog
from sylph_tr.requirements.layer1_schema import FIELDS, MODULE_BUCKETS, value_schema, cell_schema
from sylph_tr.requirements.layer1_source_language import validate_new_english_source

VERSION = 'sylph-tr.statement-semantics/1.0'
CONTRACT_VERSION = 'sylph-tr.statement-semantic-contract/1.0'
_OBJECT_KINDS = {'role', 'key', 'data', 'message', 'session', 'state'}
_VERIFY = {'verify_signature', 'signature verification', 'verify_mac', 'mac verification'}


def _source(source):
    if isinstance(source, str):
        validate_new_english_source(source)
        if not 0 < len(source) <= 40000:
            raise ValueError('semantic.source.size: require 1-40000 characters')
        catalog = source_catalog(source, granularity='sentence')
        return text_sha256(source), None, catalog['segments']
    from sylph_tr.requirements.layer1_source_versions import validate_source_version, source_version_catalog
    manifest = validate_source_version(source)
    for document in manifest['documents']:
        validate_new_english_source(document['text'])
    return (manifest['original_source_sha256'], manifest['source_version_sha256'],
            source_version_catalog(manifest)['segments'])


def _value(fact, field):
    fields = fact.get('fields') if isinstance(fact, dict) else None
    cell = fields.get(field) if isinstance(fields, dict) else None
    return cell.get('value') if isinstance(cell, dict) and cell.get('status') == 'specified' else None


def _positions(row, segments):
    source = row.get('source') if isinstance(row, dict) else None
    if not isinstance(source, dict):
        return []
    citations = source.get('citation_ids')
    if isinstance(citations, list):
        return [deepcopy(segments[key]) for key in citations if isinstance(key, str) and key in segments]
    spans = source.get('spans')
    if not isinstance(spans, list):
        return []
    return [deepcopy(segment) for segment in segments.values() if any(
        isinstance(span, dict) and type(span.get('start')) is int and type(span.get('end')) is int
        and segment.get('document_id', 'original') == source.get('document_id')
        and max(span['start'], segment['start']) < min(span['end'], segment['end'])
        for span in spans)]


def _diagnostic(code, path, *, actual=None, expected=None, positions=(), statement_ids=(),
                fact_ids=(), object_ids=(), kind='source_hint', reason=''):
    return {'code': code, 'path': path, 'actual': deepcopy(actual), 'expected': deepcopy(expected),
            'statement_ids': list(statement_ids), 'fact_ids': list(fact_ids), 'object_ids': list(object_ids),
            'source_positions': deepcopy(list(positions)), 'source_segment_ids': [p['id'] for p in positions],
            'kind': kind, 'state': 'pending_review', 'reason': reason, 'repair_authorized': False}


def _inventory(candidate):
    wrapper = isinstance(candidate, dict) and 'structure' in candidate
    structure = candidate.get('structure') if wrapper else candidate
    prefix = '/structure' if wrapper else ''
    issues, objects, facts, statements = [], {}, {}, {}

    def invalid(path, actual):
        issues.append(_diagnostic('semantic.input_shape', path, actual=actual,
            expected='well-shaped Layer 1 candidate', kind='input_validation'))

    if not isinstance(structure, dict):
        invalid(prefix or '/', structure)
        return objects, facts, statements, issues
    if wrapper and not isinstance(candidate.get('sections'), dict):
        invalid('/sections', candidate.get('sections'))
    if (not isinstance(structure.get('schema_version'), str)
            or structure['schema_version'] not in {'sylph-tr.layer1-structure/' + v for v in ('1.0','1.1','1.2','1.3')}):
        invalid(prefix + '/schema_version', structure.get('schema_version'))

    def rows(owner, key, path, target):
        value = owner.get(key) if isinstance(owner, dict) else None
        if not isinstance(value, list) or len(value) > 256:
            invalid(path, value); return
        for index, row in enumerate(value):
            current_path = path + '/' + str(index)
            if (not isinstance(row, dict) or not isinstance(row.get('id'), str)
                    or not row['id'] or row['id'] in target or not isinstance(row.get('source'), dict)):
                invalid(current_path, row); continue
            target[row['id']] = (row, current_path)

    rows(structure, 'objects', prefix + '/objects', objects)
    rows(structure, 'statements', prefix + '/statements', statements)
    modules = structure.get('modules')
    if not isinstance(modules, dict):
        invalid(prefix + '/modules', modules)
    else:
        for module, buckets in MODULE_BUCKETS.items():
            for bucket in buckets:
                rows(modules.get(module), bucket, prefix + '/modules/' + module + '/' + bucket, facts)
    for row, path in objects.values():
        if not isinstance(row.get('kind'), str) or row['kind'] not in _OBJECT_KINDS:
            invalid(path + '/kind', row.get('kind'))
    for row, path in facts.values():
        if (not isinstance(row.get('kind'), str) or row['kind'] not in FIELDS
                or not isinstance(row.get('fields'), dict)):
            invalid(path + '/fields', row.get('fields'))
            continue
        for field, cell in row['fields'].items():
            descriptor = FIELDS[row['kind']].get(field)
            if descriptor is not None and not validate_json_schema(cell, cell_schema(descriptor))['passed']:
                invalid(path+'/fields/'+field, cell)
    for row, path in statements.values():
        if not isinstance(row.get('fact_ids'), list) or any(not isinstance(x, str) for x in row.get('fact_ids', [])):
            invalid(path + '/fact_ids', row.get('fact_ids'))
    return objects, facts, statements, issues


def _validate_contract(contract, candidate, bindings, segments, objects, facts, statements):
    keys = {'schema_version','checker_version','source_sha256','source_version_sha256',
            'candidate_sha256','rules','contract_sha256'}
    if (not isinstance(contract, dict) or set(contract) != keys
            or contract.get('schema_version') != CONTRACT_VERSION or contract.get('checker_version') != VERSION
            or contract.get('source_sha256') != bindings[0] or contract.get('source_version_sha256') != bindings[1]
            or contract.get('candidate_sha256') != canonical_sha256(candidate)
            or contract.get('contract_sha256') != canonical_sha256({k:v for k,v in contract.items() if k!='contract_sha256'})
            or not isinstance(contract.get('rules'), list) or len(contract['rules']) > 256):
        raise ValueError('semantic.contract.binding: stale or malformed source/candidate/checker contract')
    seen = set()
    for rule in contract['rules']:
        if (not isinstance(rule, dict) or set(rule) != {'id','statement_id','source_segment_ids','kind','target','expected','reason'}
                or not isinstance(rule['id'], str) or not rule['id'] or rule['id'] in seen
                or not isinstance(rule['statement_id'], str) or rule['statement_id'] not in statements
                or not isinstance(rule['reason'], str) or not rule['reason'].strip()
                or not isinstance(rule['target'], dict) or not isinstance(rule['kind'], str)
                or rule['kind'] not in {'object_kind','field_value','check_targets'}):
            raise ValueError('semantic.contract.rule: invalid expectation')
        seen.add(rule['id'])
        statement = statements[rule['statement_id']][0]
        cited = {row['id'] for row in _positions(statement, segments)}
        ids = rule['source_segment_ids']
        if (not isinstance(ids, list) or not ids or any(not isinstance(x, str) for x in ids)
                or len(set(ids)) != len(ids) or not set(ids) <= cited):
            raise ValueError('semantic.contract.source: rule must cite its statement source')
        target = rule['target']
        if rule['kind'] == 'object_kind':
            if (set(target) != {'object_id'} or not isinstance(target['object_id'], str)
                    or not isinstance(rule['expected'], str) or rule['expected'] not in _OBJECT_KINDS):
                raise ValueError('semantic.contract.rule: invalid object-kind expectation')
            obj = objects.get(target['object_id'])
            if obj is not None and not cited & {p['id'] for p in _positions(obj[0], segments)}:
                raise ValueError('semantic.contract.scope: object does not cite this statement')
        elif rule['kind'] == 'field_value':
            if (set(target) != {'fact_id','field'} or not isinstance(target['fact_id'], str)
                    or not isinstance(target['field'], str) or target['fact_id'] not in statement['fact_ids']):
                raise ValueError('semantic.contract.scope: field must belong to a mapped statement fact')
            fact = facts.get(target['fact_id'])
            if fact is not None:
                descriptor = FIELDS.get(fact[0].get('kind'), {}).get(target['field'])
                if descriptor is None or not validate_json_schema(rule['expected'], value_schema(descriptor))['passed']:
                    raise ValueError('semantic.contract.rule: expected value does not match the field type')
        else:
            if (set(target) != {'message_fact_id','check_fact_id'}
                    or any(not isinstance(v, str) for v in target.values())
                    or target['message_fact_id'] not in statement['fact_ids']
                    or not isinstance(rule['expected'], list) or not rule['expected']
                    or any(not isinstance(x, str) or x not in objects for x in rule['expected'])):
                raise ValueError('semantic.contract.scope: invalid message/check target expectation')


def _compare_rules(contract, facts, objects, statements, segments):
    results, issues = [], []
    for rule in contract['rules']:
        target, kind = rule['target'], rule['kind']
        expected, actual, path, status = rule['expected'], None, '/', 'information_needed'
        if kind == 'object_kind':
            entry = objects.get(target['object_id'])
            if entry:
                actual = entry[0].get('kind'); path = entry[1] + '/kind'
                status = 'matched' if actual == expected else 'mismatch'
        elif kind == 'field_value':
            entry = facts.get(target['fact_id'])
            if entry:
                path = entry[1] + '/fields/' + target['field']; actual = _value(entry[0], target['field'])
                if actual is not None:
                    status = 'matched' if canonical_sha256(actual) == canonical_sha256(expected) else 'mismatch'
        else:
            message, check = facts.get(target['message_fact_id']), facts.get(target['check_fact_id'])
            if message and check:
                path = message[1] + '/fields/checks'; actual = _value(check[0], 'inputs')
                links = _value(message[0], 'checks')
                if isinstance(actual, list) and isinstance(links, list):
                    status = ('matched' if target['check_fact_id'] in links and set(expected) <= set(actual) else 'mismatch')
        results.append({'rule_id':rule['id'], 'statement_id':rule['statement_id'],
                        'kind':kind, 'path':path, 'actual':deepcopy(actual), 'expected':deepcopy(expected), 'result':status})
        if status != 'matched':
            positions = [segments[x] for x in rule['source_segment_ids']]
            issues.append(_diagnostic('semantic.' + ('requirement_information_needed' if status=='information_needed' else kind+'_mismatch'),
                path, actual=actual, expected=expected, positions=positions,
                statement_ids=[rule['statement_id']], kind='pinned_contract_comparison', reason=rule['reason']))
    return results, issues


def _source_hints(objects, facts, statements, segments):
    issues = []
    def add(code, row, path, actual, expected, **related):
        positions = _positions(row, segments)
        source_ids = {p['id'] for p in positions}
        linked = [key for key, (s, _) in statements.items()
                  if source_ids & {p['id'] for p in _positions(s, segments)}]
        issues.append(_diagnostic(code, path, actual=actual, expected=expected,
            positions=positions, statement_ids=linked,
            reason='Bounded source hint; confirm against context before any modification.', **related))

    for identity, (obj, path) in objects.items():
        name = str(obj.get('name', '')).lower()
        text = ' '.join(p['text'] for p in _positions(obj, segments))
        if obj.get('kind') == 'key' and (
                re.search(r'\bnonce\b', name) and re.search(r'\bnonce\b', text, re.I)
                or name == 'jti' and re.search(r'\bidentifier\b', text, re.I)
                or name == 'iat' and re.search(r'\btimestamp\b', text, re.I)
                or name == 'htm' and re.search(r'\bHTTP method\b', text, re.I)
                or name == 'htu' and re.search(r'\bURI\b', text, re.I)
                or name == 'ath' and re.search(r'\bhash\b', text, re.I)):
            add('semantic.object_kind_suspect', obj, path+'/kind', 'key', 'data', object_ids=[identity])
        algorithms = re.findall(r'\bdefine\s+([A-Za-z][A-Za-z0-9_-]*)\s+as\b', text, re.I)
        algorithms += re.findall(r'\balgorithm\s+(?:MUST\s+)?use\s+([A-Za-z][A-Za-z0-9_-]*)\b', text, re.I)
        if obj.get('kind') == 'role' and name in {a.lower() for a in algorithms}:
            add('semantic.algorithm_as_role_suspect', obj, path+'/kind', 'role',
                'algorithm/primitive; do not invent an acting role', object_ids=[identity])

    for identity, (fact, path) in facts.items():
        if fact.get('kind') == 'key' and _value(fact, 'knowers_complete') is True:
            text = ' '.join(p['text'] for p in _positions(fact, segments))
            if not re.search(r'\b(?:only|exclusively|sole|alone|nobody else|no one else)\b', text, re.I):
                add('semantic.knower_exclusivity_suspect', fact, path+'/fields/knowers_complete', True,
                    'explicit source evidence of an exhaustive knower set', fact_ids=[identity])
        if fact.get('kind') != 'message':
            continue
        message_id, contents, checks = _value(fact, 'message'), _value(fact, 'contents'), _value(fact, 'checks')
        if not isinstance(checks, list):
            continue
        for check_id in checks:
            entry = facts.get(check_id) if isinstance(check_id, str) else None
            if not entry or str(_value(entry[0], 'primitive')).lower() not in _VERIFY:
                continue
            inputs = _value(entry[0], 'inputs')
            if not isinstance(inputs, list):
                continue
            other_messages = [x for x in inputs if isinstance(x, str) and x in objects
                              and objects[x][0].get('kind') == 'message'
                              and x != message_id and x not in (contents if isinstance(contents,list) else [])]
            if other_messages:
                add('semantic.check_target_suspect', fact, path+'/fields/checks',
                    {'check_id':check_id,'inputs':inputs}, {'message':message_id,'contents':contents},
                    fact_ids=[identity,check_id], object_ids=other_messages)
    return issues


def check_statement_semantics(candidate, *, source_text, contract=None):
    """Return source-bound read-only diagnostics; never approve semantic fidelity."""
    source_hash, version_hash, catalog = _source(source_text)
    segments = {row['id']:row for row in catalog}
    objects, facts, statements, issues = _inventory(candidate)
    invalid = bool(issues)
    results = []
    if contract is not None:
        if invalid:
            raise ValueError('semantic.contract.input: candidate containers are malformed')
        _validate_contract(contract, candidate, (source_hash,version_hash), segments, objects, facts, statements)
        results, comparisons = _compare_rules(contract, facts, objects, statements, segments)
        issues.extend(comparisons)
    if not invalid:
        issues.extend(_source_hints(objects, facts, statements, segments))
    ledger = []
    structure = candidate.get('structure', candidate) if isinstance(candidate, dict) else {}
    groups = structure.get('logic_groups') if isinstance(structure, dict) else None
    groups = groups if isinstance(groups, list) else []
    for identity, (statement, path) in statements.items():
        positions = _positions(statement, segments)
        source_text_for_statement = ' '.join(p['text'] for p in positions)
        if not positions:
            issues.append(_diagnostic('semantic.statement_source_missing', path+'/source', statement_ids=[identity], kind='input_validation'))
        if statement.get('status') != 'mapped':
            issues.append(_diagnostic('semantic.statement_unmapped', path+'/status', actual=statement.get('status'),
                expected='task-relative source coverage review', positions=positions, statement_ids=[identity]))
        mapped_groups = [group['id'] for group in groups if isinstance(group, dict)
            and isinstance(group.get('id'), str) and isinstance(group.get('statement_ids'), list)
            and identity in group['statement_ids'] and isinstance(group.get('alternatives'), list)
            and len(group['alternatives']) >= 2]
        if statement.get('status') == 'mapped' and not statement.get('fact_ids') and not mapped_groups:
            issues.append(_diagnostic('semantic.statement_mapping_empty', path+'/fact_ids',
                actual=[], expected='mapped fact or logic-group evidence', positions=positions,
                statement_ids=[identity], kind='coverage_check'))
        dimensions = []
        if re.search(r'\b(?:if|when|unless|after|before|provided that)\b', source_text_for_statement, re.I):
            dimensions.append('condition')
        if re.search(r'\b(?:each|every|unique|exactly|at most|at least|only)\b', source_text_for_statement, re.I):
            dimensions.append('quantifier_or_scope')
        if re.search(r'\b(?:MUST|SHOULD|MAY|RECOMMEND)\b', source_text_for_statement):
            dimensions.append('modality')
        for dimension in dimensions:
            issues.append(_diagnostic('semantic.'+dimension+'_requires_review', path,
                positions=positions, statement_ids=[identity],
                expected='source meaning preserved, including '+dimension,
                reason='Free-text facts do not mechanically prove preservation of this source dimension.'))
        ledger.append({'statement_id':identity, 'path':path, 'source_positions':positions,
            'fact_ids':deepcopy(statement.get('fact_ids',[])), 'coverage_status':statement.get('status'),
            'logic_group_ids':mapped_groups,
            'checked_rule_ids':[r['rule_id'] for r in results if r['statement_id']==identity],
            'review_dimensions':dimensions, 'semantic_assessment':'unassessed'})
    covered = {p['id'] for row in ledger for p in row['source_positions']}
    body = {'schema_version':VERSION, 'source_sha256':source_hash, 'source_version_sha256':version_hash,
        'candidate_sha256':canonical_sha256(candidate),
        'contract_sha256':contract['contract_sha256'] if contract is not None else None,
        'status':'invalid_input' if invalid else 'needs_review',
        'statement_results':ledger, 'rule_results':results, 'diagnostics':issues,
        'coverage':{'unassessed_statement_ids':list(statements),
                    'unclassified_source_segments':[deepcopy(p) for p in catalog if p['id'] not in covered]},
        'repair_authorized_paths':[], 'handoff_authorized':False, 'semantic_fidelity_passed':False,
        'security_verified':False, 'model_calls':0,
        'authority':'source_hints_and_exact_expectation_comparisons_not_semantic_approval'}
    return {**body, 'report_sha256':canonical_sha256(body)}


def validate_statement_semantic_report(report, candidate, *, source_text, contract=None):
    expected = check_statement_semantics(candidate, source_text=source_text, contract=contract)
    if report != expected:
        raise ValueError('semantic.report.binding: source, candidate, checker or derived report changed')
    return report
