"""Closed footprint certificate from actual parent/child and frozen operands.

JSON encoding and the declaration lookup are trusted Python. The compiled
theorem concerns exact insertion, not protocol trace equivalence or acceptance.
"""
from dataclasses import replace
from pathlib import Path
from time import monotonic
import json

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.verification.lean_kernel_client import LeanKernelClient, LeanKernelError

ROOT = Path(__file__).resolve().parents[3]
MODULE = ROOT/'formal/SylphTRFormal/RepairComparisonV1.lean'


def _bytes(value):
    return list(json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf-8'))


def numeric_witness(parent, child, environment, parameters):
    row = next(r for r in environment.normalized['source_semantics']['behavior_constraints']
               if r['kind'] == 'compare' and r['constraint_id'] == parameters['constraint_id'])
    def encode(plan):
        metadata = {k:v for k,v in plan.items() if k != 'steps'}
        return [{'header': _bytes({'plan': metadata, 'step': {k:v for k,v in step.items() if k != 'operations'}}),
                 'operations': [_bytes(op) for op in step['operations']]} for step in plan['steps']]
    before, after = encode(parent), encode(child)
    index = next(i for i, step in enumerate(parent['steps']) if step['step_id'] == parameters['step_id'])
    slot = parameters['operation_index']
    return {'before': before, 'after': after, 'index': index, 'header': before[index]['header'],
        'required': _bytes({'kind':'compare_bound_field','left_ref':row['left_ref'],'right_ref':row['right_ref']}),
        'front': before[index]['operations'][:slot], 'tail': before[index]['operations'][slot:]}


def render_certificate(numeric):
    def bounded(node, depth=0):
        if depth > 8:
            raise ValueError('comparison witness nesting limit')
        if isinstance(node, dict):
            for item in node.values(): bounded(item, depth+1)
        elif isinstance(node, list):
            for item in node: bounded(item, depth+1)
        elif type(node) is not int or node < 0 or node > 1_000_000:
            raise ValueError('comparison witness needs bounded natural numbers')
    bounded(numeric)
    if len(json.dumps(numeric)) > 1_000_000:
        raise ValueError('comparison witness byte limit')
    source = MODULE.read_text(encoding='utf-8')
    if not source.startswith('import Std\n'):
        raise LeanKernelError('comparison module import changed', status='identity_changed')
    declarations = 'set_option maxRecDepth 10000\nset_option maxHeartbeats 4000000\n' + source.split('\n', 1)[1]
    def steps(rows):
        return '[' + ','.join('{header := '+json.dumps(r['header'])+', operations := '+json.dumps(r['operations'])+'}' for r in rows) + ']'
    for name in ('before', 'after'):
        declarations += '\ndef comparison'+name+' : List SylphTRFormal.RepairComparisonV1.Step := '+steps(numeric[name])+'\n'
    for name in ('header', 'required', 'front', 'tail'):
        typ = 'List (List Nat)' if name in ('front','tail') else 'List Nat'
        declarations += 'def comparison'+name+' : '+typ+' := '+json.dumps(numeric[name])+'\n'
    args = 'comparisonbefore comparisonafter '+str(numeric['index'])+' comparisonheader comparisonrequired comparisonfront comparisontail'
    declarations += '\ntheorem actualComparisonFootprint : SylphTRFormal.RepairComparisonV1.Corrected '+args+' :=\n'
    declarations += '  (SylphTRFormal.RepairComparisonV1.check_reflects '+args+').mp (by decide)\n'
    declarations += '#print axioms actualComparisonFootprint\n'
    return declarations, 'SylphTRFormal.RepairComparisonV1.check '+args


def check_comparison_footprint(numeric, *, cancel_event=None, deadline=None):
    from sylph_tr.verification.canonical_kernel_bridge import discover_canonical_kernel
    before = text_sha256(MODULE.read_text(encoding='utf-8'))
    declarations, expression = render_certificate(numeric)
    client = discover_canonical_kernel()
    timeout = max(.001, deadline-monotonic()) if deadline is not None else 30.
    if isinstance(client, LeanKernelClient):
        client = replace(client, timeout_seconds=min(client.timeout_seconds, timeout))
    result = client.evaluate_bool_checked(declarations, expression,
        cancelled=cancel_event.is_set if cancel_event is not None else None)
    if text_sha256(MODULE.read_text(encoding='utf-8')) != before:
        raise LeanKernelError('comparison source changed during check', status='identity_changed')
    if result.get('status') != 'checked' or result.get('value') is not True:
        raise LeanKernelError('comparison footprint not proved', status='rejected')
    return {**result, 'numeric_witness_sha256':canonical_sha256(numeric),
        'authority': 'lean_process' if isinstance(client, LeanKernelClient) else 'test_double',
        'closed_theorem': 'actualComparisonFootprint',
        'claim': 'exact inserted operation and unchanged remaining bytes; no protocol security authority'}
