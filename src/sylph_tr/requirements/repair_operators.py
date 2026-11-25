"""Finite requirement-repair operators. No source judgment or editing authority.

The controller uses this registry before delegation and checks the resulting
typed transaction through apply_repair_correction/build_review as usual.
"""
from copy import deepcopy
import re

from sylph_tr.hashing import canonical_sha256
from sylph_tr.compiler.semantic_analysis import dependency_neighborhood
from sylph_tr.requirements.review_dependencies import (
    IDS, VALUE_FIELDS, VALUE_OUTPUT_FIELDS, dependency_model, dependency_digest, evidence_binding,
)

OPERATOR_POLICY_VERSION = 'sylph-tr.requirement-repair-operators/2.0'
OPERATOR_CATALOGUE = (
    dict(operator_id='locate_metadata', groups=['issues', 'provenance'],
         trigger='invalid exact quotation or uniquely mapped indexed address',
         deterministic='unique original substring / stable address only',
         delegated='unlocated evidence remains a proposal',
         postcondition='same protocol and question; exact source; no dismissal'),
    dict(operator_id='replace_reference', groups=list(VALUE_FIELDS),
         trigger='wrong typed input reference',
         deterministic='validate namespace and all explicit alias consumers',
         delegated='source-located replacement identity',
         postcondition='typed reference resolves; affected consumers agree'),
    dict(operator_id='compose_inputs', groups=['transcripts', 'hash_bindings', 'pairs', 'pair_projections'],
         trigger='incorrect ordered tuple or hash recipe',
         deterministic='complete explicit hash formula with unique existing atoms',
         delegated='other source-located ordered recipe',
         postcondition='complete ordered input; output connected; no duplicate identity'),
    dict(operator_id='connect_crypto', groups=['encryptions', 'authentications', 'messages'],
         trigger='missing or disconnected supported cryptographic construction',
         deterministic='typed assembly checks; never choose keys, trust or initialization',
         delegated='complete source-located relation and wire/receive connections',
         postcondition='key identity, inputs, outputs and actual consumers checked'),
    dict(operator_id='reuse_declared_relation', groups=list(VALUE_OUTPUT_FIELDS),
         trigger='append repeats an identical existing declaration',
         deterministic='reuse only byte-equal row under the same typed identity',
         delegated='different declarations are conflicts, never merged',
         postcondition='no new identity or instance allocation'),
    dict(operator_id='revise_declared_constraint', groups=['behavior_constraints', 'atomic_groups', 'states', 'base_values', 'shared_keys'],
         trigger='source-located unconfirmed constraint error',
         deterministic='complete affected constraint/resource checks',
         delegated='explicit proposal; no inferred safety measures',
         postcondition='source, permissions, instances and observable effects preserved'),
)
OPERATOR_CATALOGUE = tuple({**entry,
    'input_contract': 'current RequirementSemanticPlan v3 and host-advertised typed patch fields',
    'source_requirement': 'exact current source location; no new user choices from an example',
    'authorization': 'explicit current write set; read/impact edges confer no authority',
    'failure_reasons': ['ambiguous_identity', 'missing_source', 'missing_authorization',
        'protected_field', 'incomplete_transaction', 'new_conflict', 'content_regression'],
    'idempotency': 'same effective patch is no progress; independent metadata has its own fingerprint',
    'conflicts': 'different writes to the same field fail the existing atomic patch contract',
} for entry in OPERATOR_CATALOGUE)


def operators_for(target):
    group = target.split('/')[0]
    return [r['operator_id'] for r in OPERATOR_CATALOGUE if group in r['groups']]


def unique_quote(source, quote):
    """Whitespace repair is location, not entailment; ambiguous spans stay unknown."""
    if not isinstance(quote, str) or not quote.strip():
        return None
    if quote in source:
        return quote
    words = re.split(r'\s+', quote.strip())
    matches = list(re.finditer(r'\s+'.join(re.escape(w) for w in words), source))
    return matches[0].group() if len(matches) == 1 else None


def metadata_patch(draft, targets):
    from sylph_tr.requirements.requirement_review_correction import correction_fields
    from sylph_tr.requirements.structured_requirement_review import nodes, _address
    fields = {r['target']: r for r in correction_fields(draft)}
    patches = []
    for target in targets:
        parts = target.split('/')
        if len(parts) != 3 or parts[0] not in ('issues', 'provenance') or target not in fields:
            continue
        old = fields[target]['value']
        if parts[2] == 'quotes':
            value = [unique_quote(draft['input']['natural_language'], q) for q in old]
            if not value or any(v is None for v in value):
                continue
        elif parts[2] == 'target' and isinstance(old, str):
            path = old.removeprefix('semantic_plan/').removeprefix('/').split('/')
            if len(path) > 1 and path[0] in IDS and path[1].isdigit():
                rows = draft['semantic_plan'].get(path[0], [])
                if int(path[1]) >= len(rows):
                    continue
                path[1] = rows[int(path[1])][IDS[path[0]]]
            try:
                value = _address('/'.join(path), nodes(draft['semantic_plan']), target)
            except (ValueError, KeyError, TypeError):
                continue
        else:
            continue
        if old != value:
            patches.append(dict(target=target, value=value, source_quotes=[], supplement_quotes=[]))
    return {'patches': patches} if patches else None


def _formula_recipe(draft, row):
    """A uniquely quoted complete formula, never facts inferred from an ID."""
    from sylph_tr.requirements.repair_obligations import source_commitments, source_hash_claim, Terms
    claim = source_hash_claim(draft, row, source_commitments(draft['input']['natural_language']))
    if claim is None:
        return None
    expression = claim['expression']
    def recipe(term):
        if term[0] == 'atom':
            return term[1]
        if term[0] == 'tuple':
            return [recipe(t) for t in term[1]]
        raise ValueError('formula requires an independently declared derived input')
    try:
        tree = recipe(expression)
    except ValueError:
        return None
    # Literal notation symbols must have exactly one producer. No speculative
    # identity alias, value declaration, initial knowledge or recipe is added.
    registry = {}
    for group, identity in IDS.items():
        for obj in draft['semantic_plan'].get(group, []):
            for field in (['value_id'] if group == 'base_values' else VALUE_OUTPUT_FIELDS.get(group, [])):
                if isinstance(obj.get(field), str):
                    registry.setdefault(obj[field], set()).add(f'{group}/{obj[identity]}')
    def flatten(t):
        return [t] if isinstance(t, str) else [v for child in t for v in flatten(child)]
    atoms = flatten(tree)
    if any(len(registry.get(a, set())) != 1 for a in atoms):
        return None
    model = Terms(draft['semantic_plan'])
    if any(model.ref(a)[0] in ('unknown', 'ambiguous', 'cycle') for a in atoms):
        return None
    return tree, claim['quote']


def existing_recipe(tree, transcripts):
    if isinstance(tree, str):
        return tree
    parts = [existing_recipe(t, transcripts) for t in tree]
    matches = [r['transcript_id'] for r in transcripts if r.get('components') == parts]
    return matches[0] if all(parts) and len(matches) == 1 else None


def formula_patch(draft, targets):
    """Construct an ordered tuple+hash input transaction from a complete formula."""
    from sylph_tr.requirements.requirement_review_correction import correction_fields
    fields = {r['target']: r for r in correction_fields(draft)}
    plan = draft['semantic_plan']
    patches, additions = [], []
    occupied = {r.get(identity) for group, identity in IDS.items() for r in plan.get(group, [])}
    occupied |= {r.get(f) for g, fs in VALUE_OUTPUT_FIELDS.items() for r in plan.get(g, []) for f in fs}
    for row in plan.get('hash_bindings', []):
        target = f"hash_bindings/{row['output_ref']}/input_ref"
        if target not in targets or target not in fields:
            continue
        recipe = _formula_recipe(draft, row)
        if recipe is None:
            continue
        tree, quote = recipe
        pending = []
        def assemble(t):
            existing = existing_recipe(t, [*plan.get('transcripts', []), *additions, *pending])
            if existing:
                return existing
            if 'transcripts' not in targets or 'transcripts' not in fields:
                raise ValueError('tuple authorization missing')
            components = [assemble(part) for part in t]
            if sum(r.get('components') == components for r in plan.get('transcripts', [])) > 1:
                raise ValueError('ambiguous aggregate identity')
            value = 'RepairTuple_' + canonical_sha256(dict(atoms=t, source=draft['source_sha256']))[:12]
            if value in occupied:
                raise ValueError('tuple identity collision')
            occupied.add(value)
            pending.append(dict(transcript_id=value, components=components))
            return value
        try:
            value = assemble(tree)
        except ValueError:
            continue
        additions.extend(pending)
        if row.get('input_ref') != value:
            patches.append(dict(target=target, value=value, source_quotes=[quote], supplement_quotes=[]))
    if additions:
        patches.insert(0, dict(target='transcripts', value=additions,
            source_quotes=list(dict.fromkeys(q for p in patches for q in p['source_quotes'])), supplement_quotes=[]))
    return {'patches': patches} if patches else None


def deterministic_patch(draft, targets):
    # Independent metadata precedes content; each uses the same complete review.
    patch = metadata_patch(draft, targets)
    if patch:
        return dict(operator_id='locate_metadata', output=patch)
    patch = formula_patch(draft, targets)
    return dict(operator_id='compose_inputs', output=patch) if patch else None


def prepare_operator_patch(parent, output, targets):
    """Bounded adaptation of a model transaction, not a second patch language."""
    cleaned, records = deepcopy(output), []
    if not isinstance(cleaned, dict) or not isinstance(cleaned.get('patches'), list):
        return cleaned, records
    patches = []
    for patch in cleaned['patches']:
        group = patch.get('target') if isinstance(patch, dict) else None
        if group in IDS and group in targets and isinstance(patch.get('value'), list):
            old = {r[IDS[group]]: r for r in parent['semantic_plan'].get(group, [])}
            retained = []
            for row in patch['value']:
                identity = row.get(IDS[group]) if isinstance(row, dict) else None
                if identity in old and old[identity] == row:
                    records.append(dict(operator_id='reuse_declared_relation', target=f'{group}/{identity}',
                        declaration_sha256=canonical_sha256(row), semantic_change=False))
                else:
                    retained.append(row)  # Different rows still fail the ordinary duplicate check.
            if not retained:
                continue
            patch['value'] = retained
        patches.append(patch)
    if not patches and records:
        raise ValueError('repair.no_progress: identical existing declarations require no append')
    cleaned['patches'] = patches
    return cleaned, records


def _neighborhood(model, roots):
    # Collections are append authorities, not nodes in the declaration graph.
    # Include their current typed rows without granting edits to those rows.
    focus = {address for root in roots for address in model['objects']
             if address == root or root in IDS and address.startswith(root + '/')}
    return dependency_neighborhood(model['objects'], model['edges'], focus)


def _dependency_binding(draft, roots, model):
    # Bind raw collection shape too: an empty, malformed or ambiguous collection
    # must not disappear merely because the typed graph omitted its rows.
    collections = {root: draft['semantic_plan'].get(root) for root in roots if root in IDS}
    return dict(
        collections=collections,
        collection_evidence={root: evidence_binding(draft.get('provenance', {}), root)
                             for root in collections},
        dependencies={root: dependency_digest(draft['semantic_plan'], root,
            draft.get('provenance'), _model=model) for root in sorted(roots)})


def work_plan(draft, targets):
    from sylph_tr.requirements.requirement_review_correction import correction_fields
    from sylph_tr.requirements.repair_obligations import connection_obligations
    fields = {r['target']: r for r in correction_fields(draft)}
    plan = draft['semantic_plan']
    from sylph_tr.requirements.review_recovery import recovery_index
    blocked = recovery_index(plan)[2]['blocked_fragments']
    if blocked:
        # Local, source-bound recovery fields remain available. A multi-step
        # automatic content transaction cannot assert complete dependencies
        # while semantic identities are ambiguous.
        raise ValueError('repair.recovery_required: retain ambiguous fragments and use source-bound local recovery; '
                         'complete automatic dependency checking requires unique identities: ' +
                         ', '.join(row['path'] for row in blocked[:8]))
    model = dependency_model(plan)
    consumers = {}
    for group, names in VALUE_FIELDS.items():
        for row in plan.get(group, []):
            for field in names:
                address = f'{group}/{row[IDS[group]]}/{field}'
                raw = row.get(field)
                for ref in raw if isinstance(raw, list) else [raw]:
                    if isinstance(ref, str):
                        consumers.setdefault(ref, set()).add(address)
    connections = {r['target']: r for r in connection_obligations(plan)}
    items = []
    for target in targets:
        root = '/'.join(target.split('/')[:2])
        required, reasons = {target}, {}
        raw = fields.get(target, {}).get('value')
        if target.endswith(('/verified_ref', '/verified_refs')):
            for ref in raw if isinstance(raw, list) else [raw]:
                for consumer in consumers.get(ref, ()):
                    required.add(consumer); reasons[consumer] = 'verification_alias_consumer'
        # A receive declaration that explicitly binds the same wire fields is
        # part of a payload replacement. Distinct local receive aliases remain
        # read/impact dependencies: their mapping cannot be guessed here.
        if target.startswith('messages/') and target.endswith('/fields'):
            for receive in plan.get('behavior_constraints', []):
                if (receive.get('message_id') == root.split('/')[1]
                        and receive.get('direction') == 'receive_message'
                        and receive.get('receive_fields') == raw):
                    address = f"behavior_constraints/{receive[IDS['behavior_constraints']]}/receive_fields"
                    required.add(address); reasons[address] = 'explicit_wire_receive_binding'
        # A source-known ordered hash recipe needs a tuple declaration when no
        # existing aggregate represents it. Plan this before any provider call.
        if target.startswith('hash_bindings/') and target.endswith('/input_ref'):
            row = model['objects'].get(root, {})
            recipe = _formula_recipe(draft, row)
            if recipe and existing_recipe(recipe[0], plan.get('transcripts', [])) is None:
                required.add('transcripts'); reasons['transcripts'] = 'ordered_hash_input_recipe'
        # Completing an existing cryptographic row needs its still-empty fields.
        # Existing nonempty declarations remain read dependencies, not edit grants.
        connection = connections.get(root)
        if connection and root.split('/')[0] in ('encryptions', 'authentications'):
            for field in connection['missing']:
                if f'{root}/{field}' in fields:
                    required.add(f'{root}/{field}'); reasons[f'{root}/{field}'] = 'required_construction_field'
        missing = sorted(required - set(targets))
        unavailable = sorted(t for t in required if t not in fields)
        issues = [i for i in draft.get('issues', []) if i.get('target') == root or
                  str(i.get('target', '')).startswith(target + '/') or i.get('target') == target]
        unsupported = any(i.get('kind') == 'unsupported_semantics' for i in issues)
        metadata = target.startswith(('issues/', 'provenance/'))
        source_present = bool(draft.get('input', {}).get('natural_language', '').strip())
        status = ('scope_incomplete' if missing else 'protected_dependency' if unavailable else
                  'unsupported' if unsupported and not metadata else
                  'source_review_required' if not source_present else 'scoped')
        neighborhood = _neighborhood(model, [root])
        read_set = sorted(set(neighborhood['focus'] + neighborhood['backward_inputs']))
        impact_set = neighborhood['forward_impact']
        item = dict(work_id=canonical_sha256(dict(target=target, required=sorted(required))),
            selected_target=target, targets=sorted(required), write_set=sorted(required),
            read_set=read_set, impact_set=impact_set,
            missing_authorization=missing, authorization_reasons=reasons, unavailable_targets=unavailable,
            category='metadata' if metadata else 'content', allowed_operators=operators_for(target),
            append_owned_row_followup=fields.get(target, {}).get('operation') == 'append_rows',
            status=status, remaining_obligations=[connection] if connection and connection['missing'] else [],
            expected_issue_keys=[canonical_sha256({k: i.get(k) for k in ('code','target','kind','common_cause')}) for i in issues],
            source_evidence=deepcopy(draft.get('provenance', {}).get(root, {}).get('source_spans', [])),
            preconditions=['current_source_and_parent', 'typed_identity', 'authorized_atomic_write_set'],
            completion_conditions=['actual_change', 'complete_typed_connections', 'no_scoped_blocker', 'preservation_checks'],
            rollback_boundary='whole_content_transaction_independent_metadata',
            recovery=('authorize_listed_fields_or_use_explicit_revision' if missing or unavailable else
                'retain_source_and_review_support_boundary' if unsupported else 'review_current_source_and_proposal'),
            binding=dict(source_sha256=draft['source_sha256'], parent_draft_sha256=draft['draft_sha256'],
                operator_policy_version=OPERATOR_POLICY_VERSION,
                semantic_dependency_sha256=canonical_sha256(
                    _dependency_binding(draft, {root, *read_set, *impact_set}, model)),
                old_values_sha256=canonical_sha256({t:fields.get(t, {}).get('value') for t in sorted(required)})),
            authority='typed_dependencies_not_edit_permission_or_runtime_causality')
        items.append(item)
    return dict(policy_version=OPERATOR_POLICY_VERSION, items=items,
        required_additional_targets=sorted({t for i in items for t in i['missing_authorization']}),
        blocked_targets=[i['selected_target'] for i in items if i['status'] != 'scoped'],
        grants_edit_authority=False, source_entailment_proved=False)


def completion_dependency(draft, item):
    """Rechecking a projection never grants confirmation or edit permission."""
    model = dependency_model(draft['semantic_plan'])
    targets = ['/'.join(t.split('/')[:2]) for t in item['targets']]
    neighborhood = _neighborhood(model, targets)
    roots = sorted(set(item['read_set'] + item['impact_set'] + targets +
        neighborhood['focus'] + neighborhood['backward_inputs'] + neighborhood['forward_impact']))
    return canonical_sha256(dict(source=draft['source_sha256'], policy=OPERATOR_POLICY_VERSION,
        roots=roots, **_dependency_binding(draft, roots, model)))


def complete_work_items(parent, child, items, checks, changes):
    from sylph_tr.requirements.review_auto_repair import overlap, issue_key
    records = {}
    for item in items:
        neighborhood = _neighborhood(dependency_model(child['semantic_plan']),
            ['/'.join(t.split('/')[:2]) for t in item['targets']])
        relevant = set(item['targets'] + item['read_set'] + item['impact_set'] +
            neighborhood['focus'] + neighborhood['backward_inputs'] + neighborhood['forward_impact'])
        remaining = [i for i in child.get('issues', []) if i.get('blocking', True)
            and any(overlap(i.get('target', ''), t) for t in relevant)]
        touched = any(r.get('target') in item['targets'] and r.get('before_value') != r.get('value')
                      for r in changes)
        incomplete = [o for o in checks['content_checks']['incomplete_obligations']
                      if any(overlap(t, o['target']) for t in relevant)]
        incomplete += [o for o in checks['content_checks'].get('source_formula_obligations', [])
                       if o['status'] != 'finite_shape_matched' and any(overlap(t, o['target']) for t in relevant)]
        records[item['work_id']] = dict(selected_target=item['selected_target'], binding=item['binding'],
            completion_dependency_sha256=completion_dependency(child, item),
            candidate_sha256=child['draft_sha256'], remaining_obligations=incomplete,
            remaining_issue_keys=[issue_key(i) for i in remaining],
            status='metadata_progress' if touched and item['category'] == 'metadata' else
                'metadata_progress' if touched and checks.get('representation_comparison', {}).get('representation_only') else
                'incomplete_proposal' if incomplete else
                'work_item_satisfied_pending_review' if touched and not remaining else
                'content_progress' if touched else 'not_changed',
            grants_confirmation=False, grants_fidelity=False)
    return records
