"""Actual canonical model -> independently checked, versioned direct kernel.

The closed numeric encoding preserves ordered fact arguments and variable
occurrences. It is not Tamarin's equational/MSR semantics or an NL certificate.
The source operation checker, parser and this adapter remain explicit TCB.
"""
from __future__ import annotations

from copy import deepcopy
import json
import hashlib
import os
from pathlib import Path
from typing import Any, Mapping

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.verification.checker_sources import source_manifest
from sylph_tr.domain.msr_state import DirectTamarinState
from sylph_tr.domain.msr_types import (ActionRequirement, App1Term, App2Term,
    BinderDecl, FactKind, FactOccurrence, FactSignature, FunctionSignature, PairTerm,
    PublicConstantTerm, RuleFragment, RulePosition, TamSort, VariableTerm)
from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment
from sylph_tr.verification.canonical_source_obligations import (
    PROFILE, BridgeRejected, check_source_obligations, require)
from sylph_tr.verification.lean_kernel_client import LeanKernelClient, LeanKernelError, _lean_state, _lean_contract
from sylph_tr.verification.lean_kernel_client import render_probe_source, verify_checker_identity
from sylph_tr.runtime.workflow.task_runtime import TaskCancelledError
from sylph_tr.verification.tamarin_surface_parser import parse_tamarin_surface, parse_surface_term
from sylph_tr.verification.canonical_local_refinement import build_local_refinement, refinement_summary
from sylph_tr.verification.canonical_trace_refinement import (
    build_trace_refinement, trace_summary, lean_trace_declarations)
from sylph_tr.verification.canonical_bisimulation import (
    build_bisimulation, bisimulation_summary, lean_bisimulation_declarations)

REPORT_VERSION = 'sylph-tr.canonical-kernel-check/4.0'
WITNESS_VERSION = 'sylph-tr.canonical-kernel-witness/4.0'
_EXPRESSION = '(CanonicalBridgeV1.checkB probeSurface probeState probeContract && CanonicalRefinementV2.checkB probeSurface probeLocalFacts && CanonicalRefinementV2.checkTermsB probeComputations probeLocalTerms && CanonicalTraceV3.checkB probeTraceSource probeTraceTarget && probeRegistrations.all (CanonicalTraceV3.registrationCheckB probeTraceSource) && CanonicalTraceV4.checkB probeV4Source probeV4Target && probeV4SharedRegistrations.all (SharedRegistrationV4.checkB probeV4Source))'
_CLAIM = 'finite source-rule obligations and complete numeric constructor correspondence'
_THEOREMS = ['CanonicalBridgeV1.encode_preserves_variables', 'CanonicalBridgeV1.encodeFact_preserves_header', 'CanonicalBridgeV1.checkB_sound']
_REPORT_FIELDS = frozenset({'schema_version', 'profile', 'status', 'passed', 'applicable',
    'static_kernel', 'source_target', 'formal_reflection', 'full_refinement_proved',
    'protocol_security_proved', 'natural_language_fidelity_proved', 'proof_authority',
    'diagnostics', 'binding', 'witness', 'direct_state', 'local_refinement',
    'trace_refinement', 'bidirectional_refinement', 'kernel_authority', 'kernel_execution'})
ROOT = Path(__file__).resolve().parents[3]
FORMAL = ROOT / 'formal/SylphTRFormal/CanonicalBridgeV1.lean'
_SYMBOLS = {('pk', 1): 0, ('sign', 2): 1, ('verify', 3): 2, ('mac', 2): 3}
_SECTIONS = {'premises': RulePosition.PREMISE, 'actions': RulePosition.ACTION, 'conclusions': RulePosition.CONCLUSION}


def _bounded(value):
    count = 0
    def visit(node, depth=0):
        nonlocal count
        count += 1
        require(count <= 100000 and depth <= 48, 'input.size', 'input nesting/node limit exceeded')
        if isinstance(node, Mapping):
            require(all(isinstance(k, str) for k in node), 'input.key', 'JSON object keys must be strings')
            for child in node.values(): visit(child, depth + 1)
        elif isinstance(node, (list, tuple)):
            for child in node: visit(child, depth + 1)
        else:
            require(node is None or type(node) in (str, int, float, bool), 'input.type', 'non JSON certificate value')
    visit(value)
    require(len(json.dumps(value, ensure_ascii=False, allow_nan=False)) <= 4_000_000, 'input.size', 'input byte limit exceeded')


def checker_identity():
    return {'version': REPORT_VERSION, 'files': source_manifest(ROOT)}


def discover_canonical_kernel():
    # The client prefers native ELAN/PATH and uses the repository WSL wrapper
    # only on Windows. An explicit host setting takes precedence on any OS.
    return LeanKernelClient.discover(formal_root=ROOT / 'formal', lake_path=_configured_lake())


def _configured_lake():
    current = os.environ.get('SYLPH_TR_LEAN_LAKE_PATH', '').strip()
    existing = os.environ.get('SYLPH_TR_LAKE_PATH', '').strip()
    if current and existing and Path(current).resolve() != Path(existing).resolve():
        raise LeanKernelError('SYLPH_TR_LEAN_LAKE_PATH and SYLPH_TR_LAKE_PATH select different tools', status='configuration_conflict')
    return current or existing or None


def _binding(projection, environment, plan):
    env = validate_requirement_environment(environment)
    compiled = projection['compiled_protocol']
    model = compiled['model_spthy']
    require(isinstance(model, str) and len(model) <= 2_000_000, 'model.size', 'bounded actual model text required')
    require(compiled.get('model_sha256') == text_sha256(model), 'model.hash', 'model hash differs from actual UTF-8 bytes')
    binding = {'environment_sha256': canonical_sha256(env.normalized), 'source_plan_sha256': canonical_sha256(plan),
        'typed_action_ir_sha256': canonical_sha256(projection.get('typed_action_ir')),
        'protocol_dsl_sha256': canonical_sha256(projection.get('protocol_dsl')),
        'property_ast_sha256': canonical_sha256(compiled.get('property_ast')),
        'model_sha256': text_sha256(model), 'checker_sha256': canonical_sha256(checker_identity()), 'profile': PROFILE}
    if compiled.get('surface_mapping') is not None:
        binding['surface_mapping_sha256'] = canonical_sha256(compiled['surface_mapping'])
    return binding


def _surface_encoding(model, env, *, compiled=None):
    # Refuse pathological recursive text before calling the finite parser.
    from sylph_tr.verification.surface_trivia import mask_comments
    depth = 0
    quote, escaped = None, False
    for character in mask_comments(model):
        if quote is not None:
            if escaped: escaped = False
            elif character == '\\': escaped = True
            elif character == quote: quote = None
            continue
        if character in "'\"":
            quote = character
            continue
        if character in '(<': depth += 1
        elif character in ')>': depth -= 1
        require(depth <= 32, 'term.depth', 'model term nesting limit exceeded')
    parsed = parse_tamarin_surface(model)
    if compiled is not None and compiled.get('surface_mapping') is not None:
        from sylph_tr.verification.canonical_formula_surface import actual_units
        _, parsed = actual_units(compiled, env.protocol_id)
    require(len(parsed['rules']) <= 128, 'model.rules', 'rule limit exceeded')
    public, functions = set(), set()
    def expanded(node, lets, level=0):
        require(level < 32, 'term.depth', 'expanded term nesting limit exceeded')
        if node['kind'] == 'variable' and node['name'] in lets:
            return deepcopy(lets[node['name']])
        node = deepcopy(node)
        if 'arguments' in node:
            node['arguments'] = [expanded(a, lets, level+1) for a in node['arguments']]
        if node['kind'] in {'public_name', 'builtin_constant'}:
            public.add(node.get('surface', node.get('name')))
        if node['kind'] == 'application':
            signature = (node['symbol'], len(node['arguments']))
            if signature not in _SYMBOLS:
                raise BridgeRejected('profile.function', 'unknown actual target function/arity: ' + str(signature), unsupported=True)
            functions.add(signature)
        require(node['kind'] in {'variable', 'fresh_variable', 'public_name', 'builtin_constant', 'tuple', 'application'},
            'term.constructor', 'unsupported actual term constructor')
        return node
    processed = []
    for rule in parsed['rules']:
        lets = {}
        for row in rule['let_bindings']:
            require(row['name'] not in lets, 'term.let', 'duplicate let alias')
            lets[row['name']] = expanded(parse_surface_term(row['term']), lets)
        sections = {section: [{**fact, 'terms': [expanded(parse_surface_term(text), lets) for text in fact['arguments']]} for fact in rule[section]] for section in _SECTIONS}
        processed.append((rule, sections, lets))
    constants = {name: index for index, name in enumerate(sorted(public))}
    signatures = {}
    for _, sections, _ in processed:
        for facts in sections.values():
            for fact in facts:
                signature = (len(fact['terms']), fact['persistent'], {'Fr': FactKind.FRESH, 'In': FactKind.INPUT, 'Out': FactKind.OUTPUT}.get(fact['name'], FactKind.ORDINARY))
                require(fact['name'] not in signatures or signatures[fact['name']] == signature, 'fact.signature', 'fact arity/persistence/kind drift')
                signatures[fact['name']] = signature
    signature_map = {name: FactSignature(index, name, *signature) for index, (name, signature) in enumerate(sorted(signatures.items()))}
    numeric_facts, rules, rule_maps, computations = [], [], [], []
    for rid, (raw_rule, sections, lets) in enumerate(processed):
        binders = {}
        def term(node):
            kind = node['kind']
            if kind in {'variable', 'fresh_variable'}:
                name, sort = node['name'], TamSort.FRESH if kind == 'fresh_variable' else TamSort.MESSAGE
                if name not in binders:
                    binders[name] = BinderDecl(len(binders), name, sort)
                require(binders[name].sort is sort, 'term.sort', 'same binder used at different sorts')
                item = binders[name]
                return {'kind': 'var', 'binder': item.binder_id, 'sort': item.sort.value}, VariableTerm(item.binder_id, item.sort)
            if kind in {'public_name', 'builtin_constant'}:
                slot = constants[node.get('surface', node.get('name'))]
                return {'kind': 'atom', 'slot': slot}, PublicConstantTerm(slot)
            children = [term(child) for child in node['arguments']]
            if kind == 'tuple':
                require(len(children) >= 2, 'term.tuple', 'tuple requires at least two fields')
                left, direct = children[-1]
                for item, dt in reversed(children[:-1]):
                    left, direct = {'kind': 'pair', 'left': item, 'right': left}, PairTerm(dt, direct)
                return left, direct
            count, f = len(children), _SYMBOLS[(node['symbol'], len(children))]
            if count == 1:
                return {'kind': 'app1', 'symbol': f, 'arguments': [children[0][0]]}, App1Term(3*f, children[0][1])
            if count == 2:
                return {'kind': 'app2', 'symbol': f, 'arguments': [c[0] for c in children]}, App2Term(3*f+1, children[0][1], children[1][1])
            return {'kind': 'app3', 'symbol': f, 'arguments': [c[0] for c in children]}, App2Term(3*f+2, children[0][1], PairTerm(children[1][1], children[2][1]))
        facts = []
        # All variables must originate in actual premises; let outputs were
        # substituted structurally, never introduced as arbitrary new binders.
        for section, position in _SECTIONS.items():
            for index, fact in enumerate(sections[section]):
                prior = set(binders)
                args = [term(t) for t in fact['terms']]
                require(section == 'premises' or set(binders) == prior, 'term.origin', 'action/conclusion variable lacks a premise source')
                signature = signature_map[fact['name']]
                facts.append(FactOccurrence(rid, position, signature, tuple(a[1] for a in args)))
                numeric_facts.append({'rule': rid, 'position': position.value, 'signature': signature.to_data(), 'arguments': [a[0] for a in args]})
        for alias, node in lets.items():
            prior = set(binders)
            numeric, _ = term(node)
            require(set(binders) == prior, 'term.origin', 'local computation contains a variable without a premise source')
            computations.append({'rule': rid, 'alias': alias, 'term': numeric})
        rules.append(RuleFragment(rid, raw_rule['name'], tuple(binders.values()), tuple(facts)))
        rule_maps.append({'rule_id': rid, 'rule_name': raw_rule['name'], 'source_span': raw_rule['source_span'],
            'binders': [b.to_data() for b in binders.values()], 'let_bindings_sha256': canonical_sha256(raw_rule['let_bindings'])})
    function_rows = tuple(FunctionSignature(3*_SYMBOLS[key]+key[1]-1, 'canonical_' + key[0] + '_' + str(key[1]), min(key[1], 2)) for key in sorted(functions))
    required = tuple(ActionRequirement(signature_map['Event_' + eid].fact_id, len(event['arguments'])) for eid, event in sorted(env.events.items()))
    state = DirectTamarinState(env.protocol_id, functions=function_rows, fact_signatures=tuple(signature_map.values()), sealed_rules=tuple(rules), required_actions=required)
    surface = {'facts': numeric_facts, 'binders': [[r.rule_id, b.binder_id] for r in rules for b in r.binders], 'sealed_rules': [r.rule_id for r in rules]}
    witness = {'surface': surface, 'rule_mapping': rule_maps, 'public_atoms': constants, 'computations': computations,
        'function_symbols': [{'name': k[0], 'arity': k[1], 'symbol': _SYMBOLS[k], 'kernel_function': 3*_SYMBOLS[k]+k[1]-1} for k in sorted(functions)]}
    if 'normalization' in parsed:
        witness['surface_normalization'] = parsed['normalization']
        # Encode the unchanged actual bytes a second time without the proposed
        # names. Ordered numeric terms/facts must be identical; declarations
        # below turn this candidate-specific equality into a closed Lean term.
        _, original = _surface_encoding(model, env)
        require(original['surface'] == surface, 'model.alpha_numeric',
                'normalization changed the complete indexed surface')
        witness['actual_numeric_surface'] = original['surface']
    return state, witness


def lower_candidate(requirement_environment, semantic_action_plan, *, projection=None, compiled_protocol=None, contract_sha256=None):
    """Pure candidate lowering; no compiler, model call, Lean call or authority.

    Search-only callers without an IR receive an explicitly limited inventory.
    They may submit its committed states for stable-certificate checks, never
    treat this pure projection as canonical verification or successful Finish.
    """
    _bounded([requirement_environment, semantic_action_plan, projection or compiled_protocol])
    if projection is None:
        require(isinstance(compiled_protocol, Mapping), 'projection.required', 'actual compiled protocol required')
        env = validate_requirement_environment(requirement_environment)
        state, witness = _surface_encoding(compiled_protocol['model_spthy'], env)
        binding = {'environment_sha256': canonical_sha256(env.normalized), 'source_plan_sha256': canonical_sha256(semantic_action_plan),
            'model_sha256': text_sha256(compiled_protocol['model_spthy']), 'input_kind': 'search_candidate_no_ir', 'contract_sha256': contract_sha256}
    else:
        env, _, obligations, _ = check_source_obligations(projection, requirement_environment, semantic_action_plan)
        state, witness = _surface_encoding(projection['compiled_protocol']['model_spthy'], env, compiled=projection['compiled_protocol'])
        binding = _binding(projection, requirement_environment, semantic_action_plan)
        witness['source_obligations'] = obligations
        witness['local_refinement'] = build_local_refinement(env, projection['typed_action_ir']['transitions'], witness)
        witness['trace_refinement'] = build_trace_refinement(env, projection['typed_action_ir']['transitions'], witness)
        witness['bidirectional_refinement'] = build_bisimulation(
            env, semantic_action_plan, projection['typed_action_ir']['transitions'], witness)
    witness.update(schema_version=WITNESS_VERSION, profile=PROFILE, binding=binding, direct_state=state.to_data())
    return {'state': state, 'witness': witness, 'binding': binding}


def _lean_surface_term(node):
    kind = node['kind']
    if kind == 'var':
        return '.var ' + str(node['binder']) + ' ' + {s.value: '.' + name for s, name in ((TamSort.MESSAGE, 'msg'), (TamSort.FRESH, 'fresh'))}[node['sort']]
    if kind == 'atom': return '.atom ' + str(node['slot'])
    if kind == 'pair': return '.pair (' + _lean_surface_term(node['left']) + ') (' + _lean_surface_term(node['right']) + ')'
    return '.' + kind + ' ' + str(node['symbol']) + ' ' + ' '.join('(' + _lean_surface_term(a) + ')' for a in node['arguments'])


def _lean_surface_fact(fact):
    from sylph_tr.verification.lean_kernel_client import _lean_kind, _lean_position
    sig = fact['signature']
    return ('{ rule := ' + str(fact['rule']) + ', position := ' + _lean_position(RulePosition(fact['position'])) +
            ', signature := {name := ' + str(sig['fact_id']) + ', arity := ' + str(sig['arity']) + ', persistent := ' + str(sig['persistent']).lower() +
            ', kind := ' + _lean_kind(FactKind(sig['kind'])) + '}, arguments := [' + ', '.join(_lean_surface_term(a) for a in fact['arguments']) + '] }')


def _declarations(state, witness):
    rows = [_lean_surface_fact(fact) for fact in witness['surface']['facts']]
    source = FORMAL.read_text(encoding='utf-8')
    require(source.startswith('import SylphTRFormal\n'), 'kernel.module', 'unexpected trusted Lean module imports')
    # The complete versioned theorem source is kernel-checked on each call.
    source = source.split('\n', 1)[1]
    refinement = FORMAL.with_name('CanonicalRefinementV2.lean').read_text(encoding='utf-8')
    require(refinement.startswith('import SylphTRFormal.CanonicalBridgeV1\n'), 'kernel.module', 'unexpected refinement module import')
    source += '\n' + refinement.split('\n', 1)[1]
    trace = FORMAL.with_name('CanonicalTraceV3.lean').read_text(encoding='utf-8')
    require(trace.startswith('import SylphTRFormal.CanonicalRefinementV2\n'), 'kernel.module', 'unexpected trace module import')
    source += '\n' + trace.split('\n', 1)[1]
    for module, dependency in (
        ('MessageTheoryV4', 'SylphTRFormal.TamarinConstruction'),
        ('AdversaryV4', 'SylphTRFormal.MessageTheoryV4'),
        ('CanonicalTraceV4', 'SylphTRFormal.AdversaryV4'),
        ('RegistrationPolicyV4', 'SylphTRFormal.CanonicalTraceV4'),
        ('SharedRegistrationV4', 'SylphTRFormal.CanonicalTraceV4'),
        ('RuleSchedulingV4', 'SylphTRFormal.CanonicalTraceV4'),
        ('PropertySemanticsV4', 'SylphTRFormal.CanonicalTraceV4'),
    ):
        text = FORMAL.with_name(module + '.lean').read_text(encoding='utf-8')
        require(text.startswith('import ' + dependency + '\n'),
                'kernel.module', 'unexpected V4 module import: ' + module)
        source += '\n' + text.split('\n', 1)[1]
    surface = '{facts := [' + ', '.join(rows) + '], binders := [' + ', '.join('(' + str(a) + ',' + str(b) + ')' for a, b in witness['surface']['binders']) + '], sealedRules := [' + ', '.join(map(str, witness['surface']['sealed_rules'])) + ']}'
    local = witness['local_refinement']
    local_facts = ', '.join('{source := ' + _lean_surface_fact(row['source']) + ', targetIndex := ' + str(row['target_index']) + '}' for row in local['fact_obligations'])
    local_terms = ', '.join('{source := ' + _lean_surface_term(row['source']) + ', targetIndex := ' + str(row['target_index']) + '}' for row in local['term_obligations'])
    actual_terms = ', '.join(_lean_surface_term(row['term']) for row in witness['computations'])
    alpha = ''
    if 'actual_numeric_surface' in witness:
        module = FORMAL.with_name('SurfaceAlphaV1.lean').read_text(encoding='utf-8')
        require(module.startswith('import SylphTRFormal.CanonicalBridgeV1\n'), 'kernel.module', 'unexpected alpha module import')
        source += '\n' + module.split('\n', 1)[1]
        actual = witness['actual_numeric_surface']
        raw = '{facts := [' + ', '.join(_lean_surface_fact(f) for f in actual['facts']) + '], binders := [' + ', '.join('(' + str(a) + ',' + str(b) + ')' for a,b in actual['binders']) + '], sealedRules := [' + ', '.join(map(str, actual['sealed_rules'])) + ']}'
        alpha = '\ndef actualUnrenamedSurface : CanonicalBridgeV1.Surface := ' + raw
        alpha += '\ntheorem actualAlphaSameLowering : CanonicalBridgeV1.lower actualUnrenamedSurface = CanonicalBridgeV1.lower probeSurface :=\n  SurfaceAlphaV1.checked_same_lowering (by decide)\n#print axioms actualAlphaSameLowering\n'
    return (source + '\nopen SylphTRFormal\n' + '\ndef probeSurface : CanonicalBridgeV1.Surface := ' + surface + alpha + '\ndef probeState : PartialTheory := ' + _lean_state(state) + '\ndef probeContract : ProtocolContract := ' + _lean_contract(state)
        + '\ndef probeLocalFacts : List CanonicalRefinementV2.Obligation := [' + local_facts + ']'
        + '\ndef probeComputations : List CanonicalBridgeV1.SurfaceTerm := [' + actual_terms + ']'
        + '\ndef probeLocalTerms : List CanonicalRefinementV2.TermObligation := [' + local_terms + ']'
        + lean_trace_declarations(witness, _lean_surface_term)
        + lean_bisimulation_declarations(witness))


def verify_report_binding(report, projection, environment, plan):
    """Read-only content recheck; host receipt/authority is a separate gate."""
    try:
        _bounded([report, projection, environment, plan])
        require(set(report) <= _REPORT_FIELDS, 'report.fields', 'unknown report claims are not accepted')
        require(report.get('schema_version') == REPORT_VERSION and report.get('profile') == PROFILE, 'report.version', 'unknown kernel report/profile')
        expected = _binding(projection, environment, plan)
        binding = report['binding']
        require(all(binding.get(k) == v for k, v in expected.items()), 'report.binding', 'kernel report is stale or bound to different actual artifacts/checker')
        status = report['status']
        require(status in {'passed', 'rejected', 'unsupported', 'dependency_unavailable', 'cancelled'}
            and report['passed'] is (status == 'passed') and report['applicable'] is (status != 'unsupported'),
            'report.status', 'inconsistent kernel report status')
        require(all(report.get(field) is False for field in ('full_refinement_proved', 'protocol_security_proved', 'natural_language_fidelity_proved'))
            and report.get('proof_authority') == 'none', 'report.scope', 'static reflection cannot be promoted to trace/protocol/NL authority')
        # Non-completion is evidence of no completed check. In particular, an
        # early return must not leave a channel for invented refinement claims.
        def require_unlowered():
            require(not any(key in report for key in ('local_refinement', 'trace_refinement', 'bidirectional_refinement',
                'kernel_authority', 'kernel_execution', 'witness', 'direct_state')),
                'report.unlowered_authority', 'unlowered report contains execution or refinement claims')
            require(binding == expected and report['static_kernel'] == {'checked': False, 'passed': False}
                and report['formal_reflection'] == {'checked': False, 'passed': False}
                and report['source_target'] == {'checked': False, 'passed': False, 'claim': _CLAIM},
                'report.unlowered_layers', 'unlowered report cannot close another obligation')
        if status == 'cancelled' and 'witness' not in report:
            require_unlowered()
            return True
        try:
            env, _, obligations, _ = check_source_obligations(projection, environment, plan)
            state, actual = _surface_encoding(projection['compiled_protocol']['model_spthy'], env, compiled=projection['compiled_protocol'])
            actual['local_refinement'] = build_local_refinement(env, projection['typed_action_ir']['transitions'], actual)
            actual['trace_refinement'] = build_trace_refinement(env, projection['typed_action_ir']['transitions'], actual)
            actual['bidirectional_refinement'] = build_bisimulation(
                env, plan, projection['typed_action_ir']['transitions'], actual)
        except BridgeRejected as exc:
            require(status == ('unsupported' if exc.unsupported else 'rejected'),
                'report.source', 'source/model rejection differs from independent replay')
            require_unlowered()
            require(report.get('diagnostics') == [{'code': exc.code, 'message': exc.detail}],
                'report.source_diagnostic', 'source/model rejection diagnostic differs from independent replay')
            return True
        require(status != 'unsupported', 'report.unsupported', 'supported input was falsely reported as unsupported')
        if status in {'passed', 'rejected', 'dependency_unavailable', 'cancelled'}:
            witness = report['witness']
            require(set(witness) == {*actual, 'schema_version', 'profile', 'binding', 'direct_state', 'source_obligations'},
                'witness.fields', 'missing or unknown witness fields')
            require(set(binding) == {*expected, 'kernel_state_sha256', 'witness_sha256'}, 'report.binding_fields', 'unknown or missing report binding fields')
            require(witness.get('schema_version') == WITNESS_VERSION and witness.get('profile') == PROFILE, 'witness.version', 'unknown witness version/profile')
            require(all(canonical_sha256(witness.get(k)) == canonical_sha256(v) for k, v in actual.items()), 'witness.model', 'numeric witness differs from actual parsed model')
            require(canonical_sha256(witness.get('direct_state')) == canonical_sha256(state.to_data()) and canonical_sha256(report.get('direct_state')) == canonical_sha256(state.to_data()), 'witness.state', 'claimed kernel state differs from actual terms/facts')
            require(canonical_sha256(witness.get('binding')) == canonical_sha256(expected) and canonical_sha256(witness.get('source_obligations')) == canonical_sha256(obligations),
                'witness.source', 'witness source obligations or source binding were changed')
            require(report['source_target'] == {'checked': True, 'passed': True, 'claim': _CLAIM, 'obligations': obligations},
                'report.source', 'source/target obligation verdict differs from independently checked source')
            require(binding.get('kernel_state_sha256') == state.state_sha256 and binding.get('witness_sha256') == canonical_sha256(witness), 'witness.hash', 'kernel state/witness hash mismatch')
            completed = status in {'passed', 'rejected'}
            require(report.get('trace_refinement') == trace_summary(witness, passed=status == 'passed',
                real=report.get('kernel_authority') == 'lean_kernel', checked=completed),
                'report.trace_refinement', 'trace claims differ from independently rebuilt operational inventory')
            require(report.get('bidirectional_refinement') == bisimulation_summary(witness, passed=status == 'passed',
                real=report.get('kernel_authority') == 'lean_kernel', checked=completed),
                'report.bidirectional_refinement', 'V4 claims differ from independently rebuilt operational inventory')
            if not completed:
                require('local_refinement' not in report
                    and report['static_kernel'] == {'checked': False, 'passed': False}
                    and report['formal_reflection'] == {'checked': False, 'passed': False},
                    'report.incomplete_layers', 'unfinished execution cannot grant refinement or reflection')
                execution = report.get('kernel_execution', {})
                require(execution.get('status') != 'checked' and 'value' not in execution,
                    'report.incomplete_execution', 'unfinished execution cannot contain a checked Boolean')
            if status in {'passed', 'rejected'}:
                passed = status == 'passed'
                require(report.get('local_refinement') == refinement_summary(witness, passed=passed, real=report.get('kernel_authority') == 'lean_kernel'),
                        'report.local_refinement', 'local refinement claims differ from independently rebuilt obligations')
                require(report['static_kernel'] == {'checked': True, 'passed': passed, 'ready_to_finish': passed, 'contract_covered': passed}
                    and report['formal_reflection'] == {'checked': True, 'passed': passed, 'theorems': _THEOREMS},
                    'report.layers', 'static/reflection claims do not match actual checked response')
                execution = report['kernel_execution']
                probe_hash = text_sha256(render_probe_source(_declarations(state, witness), _EXPRESSION))
                require(execution.get('status') == 'checked' and execution.get('value') is passed
                    and execution.get('probe_sha256') == probe_hash and execution['execution'].get('probe_sha256') == probe_hash
                    and execution['execution'].get('status') == 'checked' and execution['execution'].get('return_code') == 0,
                    'report.execution', 'kernel response is not bound to this exact complete numeric probe')
                if report.get('kernel_authority') == 'lean_kernel':
                    require(type(execution['execution'].get('kernel_process_calls')) is int and execution['execution']['kernel_process_calls'] == 1 and execution['execution'].get('lean_version')
                        and verify_checker_identity(execution.get('checker_identity'), formal_root=ROOT / 'formal',
                            lake_path=_configured_lake()),
                        'report.checker_identity', 'actual Lean/checker source/compiled identity is stale or absent')
                else:
                    require(report.get('kernel_authority') == 'test_double' and execution['execution'].get('kernel_process_calls') == 0,
                        'report.test_double', 'synthetic control flow is not a real Lean result')
        return True
    except (KeyError, TypeError, ValueError, RecursionError, LeanKernelError) as exc:
        raise ValueError('canonical kernel report binding rejected: ' + str(exc)) from exc


def check_canonical_kernel(projection, environment, plan, *, kernel=None, cancelled=None, witness=None):
    report = {'schema_version': REPORT_VERSION, 'profile': PROFILE, 'status': 'rejected', 'passed': False, 'applicable': True,
        'static_kernel': {'checked': False, 'passed': False}, 'source_target': {'checked': False, 'passed': False,
            'claim': _CLAIM},
        'formal_reflection': {'checked': False, 'passed': False}, 'full_refinement_proved': False,
        'protocol_security_proved': False, 'natural_language_fidelity_proved': False,
        'proof_authority': 'none', 'diagnostics': []}
    try:
        _bounded([projection, environment, plan, witness])
        report['binding'] = _binding(projection, environment, plan)
        if cancelled and cancelled():
            report.update(status='cancelled')
            return report
        material = lower_candidate(environment, plan, projection=projection)
        state, actual = material['state'], material['witness']
        if witness is not None:
            require(canonical_sha256(witness) == canonical_sha256(actual), 'witness.content', 'supplied witness differs from independently checked actual source/model')
        report.update(witness=actual, direct_state=state.to_data())
        report['trace_refinement'] = trace_summary(actual)
        report['bidirectional_refinement'] = bisimulation_summary(actual)
        report['binding'].update(kernel_state_sha256=state.state_sha256, witness_sha256=canonical_sha256(actual))
        report['source_target'].update(checked=True, passed=True, obligations=actual['source_obligations'])
        if kernel is None:
            kernel = discover_canonical_kernel()
        report['kernel_authority'] = 'lean_kernel' if isinstance(kernel, LeanKernelClient) else 'test_double'
        checked = kernel.evaluate_bool_checked(_declarations(state, actual), _EXPRESSION, cancelled=cancelled)
        if not (isinstance(checked, Mapping) and checked.get('status') == 'checked'
                and type(checked.get('value')) is bool):
            # Unknown/malformed responses are unfinished tool execution, never
            # a completed negative proof (and never success from a stray value).
            raise LeanKernelError('invalid independent kernel response', status='invalid_response')
        report['kernel_execution'] = deepcopy(dict(checked))
        require(all(report['binding'].get(k) == v for k, v in _binding(projection, environment, plan).items()),
            'checker.identity_changed', 'canonical source/checker identity changed during the kernel call')
        passed = checked['value'] is True
        report['local_refinement'] = refinement_summary(actual, passed=passed, real=isinstance(kernel, LeanKernelClient))
        report['trace_refinement'] = trace_summary(actual, passed=passed, real=isinstance(kernel, LeanKernelClient), checked=True)
        report['bidirectional_refinement'] = bisimulation_summary(
            actual, passed=passed, real=isinstance(kernel, LeanKernelClient), checked=True)
        report['static_kernel'].update(checked=True, passed=passed, ready_to_finish=passed, contract_covered=passed)
        report['formal_reflection'].update(checked=True, passed=passed, theorems=_THEOREMS)
        report.update(status='passed' if passed else 'rejected', passed=passed)
        if not passed: report['diagnostics'].append({'code': 'kernel.rejected', 'message': 'actual direct state failed reflected Finish/coverage or correspondence'})
    except BridgeRejected as exc:
        report.update(status='unsupported' if exc.unsupported else 'rejected', applicable=not exc.unsupported)
        report['diagnostics'].append({'code': exc.code, 'message': exc.detail})
    except LeanKernelError as exc:
        report.update(status='cancelled' if cancelled and cancelled() else 'dependency_unavailable')
        report['kernel_execution'] = {'status': getattr(exc, 'status', 'execution_error'), 'execution': deepcopy(getattr(exc, 'execution', {}))}
        report['diagnostics'].append({'code': 'kernel.execution', 'message': str(exc), 'status': getattr(exc, 'status', 'execution_error')})
    except TaskCancelledError as exc:
        report.update(status='cancelled')
        report['kernel_execution'] = {'status': 'cancelled', 'execution': deepcopy(getattr(exc, 'execution', {}))}
        report['diagnostics'].append({'code': 'kernel.cancelled', 'message': str(exc)})
    except (KeyError, TypeError, ValueError, RecursionError, AttributeError, OSError) as exc:
        report['diagnostics'].append({'code': 'kernel.malformed', 'message': type(exc).__name__ + ': ' + str(exc)})
    return report


__all__ = ['REPORT_VERSION', 'WITNESS_VERSION', 'PROFILE', 'BridgeRejected', 'check_canonical_kernel',
    'lower_candidate', 'verify_report_binding', 'checker_identity', 'discover_canonical_kernel']
