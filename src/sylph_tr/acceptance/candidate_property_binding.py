"""Compare frozen obligations under a bounded, backend-owned label bijection.

Only HostDerivedExecutability marker names and producer_transition metadata may
move. Business fact names, terms, binders, ordering, goals and coverage remain
exact. This is NOT protocol equivalence, a structural refinement, or permission
to reuse a proof: the queue must prove the candidate's actual formula/model.
"""
from copy import deepcopy
import re
from typing import Mapping

from sylph_tr.hashing import canonical_sha256
from sylph_tr.acceptance.host_contracts import required_targets
from sylph_tr.acceptance.host_contracts import validate_compiled_property_document

BINDING_SCHEMA = 'sylph-tr.candidate-property-binding/1.0'
_COVERAGE = 'HostDerivedExecutability'
_PREFIX = 'HostStepReached_'


def _coverage(properties):
    rows = [p for p in properties if p['id'] == _COVERAGE]
    if len(rows) != 1 or rows[0]['kind'] != 'exists_trace':
        raise ValueError('label binding requires one host coverage witness')
    return rows[0]


def _marker(event):
    step = event.get('producer_transition')
    if (not isinstance(step, str) or not re.fullmatch(r'[A-Za-z][A-Za-z0-9_]*', step)
            or event.get('action') != _PREFIX + step):
        raise ValueError('host coverage marker is not bound to a unique source step')
    return step, event['action']


def _rename_formula_actions(value, facts):
    # Typed Formula AST traversal, never textual/variable substitution.
    if isinstance(value, list):
        return [_rename_formula_actions(v, facts) for v in value]
    if isinstance(value, Mapping):
        result = {k: _rename_formula_actions(v, facts) for k, v in value.items()}
        if result.get('kind') == 'action':
            fact = result['fact']
            fact['name'] = facts.get(fact['name'], fact['name'])
        return result
    return value


def _binding(frozen, candidate):
    from sylph_tr.compiler.protocol_dsl import _tamarin_action_name
    if required_targets(frozen) != required_targets(candidate):
        raise ValueError('candidate changes frozen targets or quantifiers')
    steps, markers = {}, {}
    if frozen != candidate:
        old, new = _coverage(frozen), _coverage(candidate)
        if len(old['events']) != len(new['events']):
            raise ValueError('candidate changes frozen step coverage')
        for source, target in zip(old['events'], new['events']):
            a, x = _marker(source)
            b, y = _marker(target)
            if a in steps or b in steps.values():
                raise ValueError('source step mapping is not bijective')
            steps[a], markers[x] = b, y
        transformed = deepcopy(frozen)
        facts = {_tamarin_action_name(a): _tamarin_action_name(b) for a, b in markers.items()}
        for prop in transformed:
            for event in prop['events']:
                if 'producer_transition' in event:
                    producer = event['producer_transition']
                    if producer not in steps:
                        raise ValueError('property provenance is outside host coverage')
                    event['producer_transition'] = steps[producer]
                if prop['id'] == _COVERAGE:
                    event['action'] = markers[event['action']]
            if prop['id'] == _COVERAGE:
                prop['formula_ast'] = _rename_formula_actions(prop['formula_ast'], facts)
        if transformed != candidate:
            raise ValueError('candidate properties differ beyond source label renaming')
    body = {'schema_version': BINDING_SCHEMA,
            'mode': 'exact' if frozen == candidate else 'step_label_bijection',
            'frozen_properties_sha256': canonical_sha256(frozen),
            'candidate_properties_sha256': canonical_sha256(candidate),
            'step_mapping': steps, 'marker_mapping': markers,
            'scope': 'same goals, formulas, terms, order and coverage; source labels only'}
    return {**body, 'binding_sha256': canonical_sha256(body)}


def bind_candidate_properties(frozen, candidate):
    """For the compiler boundary; neither list is an authorization or proof."""
    return _binding(frozen, candidate)


def bind_property_documents(frozen, candidate):
    """Strict gate: validate BOTH identities and their entire event maps too."""
    from sylph_tr.compiler.protocol_dsl import _tamarin_action_name
    validate_compiled_property_document(frozen)
    validate_compiled_property_document(candidate)
    report = _binding(frozen['properties'], candidate['properties'])
    markers = report['marker_mapping']
    transformed = deepcopy(frozen)
    transformed['properties'] = deepcopy(candidate['properties'])
    for field in ('action_signatures', 'tamarin_action_fact_map'):
        mapped = {}
        for name, value in frozen[field].items():
            renamed = markers.get(name, name)
            if renamed in mapped:
                raise ValueError('event mapping collides after step renaming')
            if field == 'tamarin_action_fact_map' and name in markers:
                if value != _tamarin_action_name(name):
                    raise ValueError('host marker has unexpected backend fact mapping')
                value = _tamarin_action_name(renamed)
            mapped[renamed] = value
        transformed[field] = mapped
    # Digests are verified above. Compare material, not equal digests of
    # deliberately different candidate-bound documents.
    transformed.pop('property_ast_sha256')
    if transformed != {k: v for k, v in candidate.items() if k != 'property_ast_sha256'}:
        raise ValueError('candidate event mapping differs from frozen task')
    return report
