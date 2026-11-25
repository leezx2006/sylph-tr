"""Reconstruct and kernel-check an actual V6 export; never strict acceptance.

Saved records are observations, not reusable proof authority. Every check
reconstructs the witness and complete Lean source from the caller's actual
candidate, then runs the installed pinned tool on an isolated copy. Python
parsing/translation and the tool/OS remain explicit trusted dependencies.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import re
import tempfile
import time

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.verification.canonical_source_obligations import require
from sylph_tr.verification.proof_input_json import strict_json_loads
from sylph_tr.verification.source_stateful_v6 import VERSION, prepare, render, required_transcript_declarations
from sylph_tr.verification.authentication_proposals import required_declarations
from sylph_tr.verification.source_contract_v7 import required_contract_declarations
from sylph_tr.verification.surface_syntax_certificate import required_syntax_declarations
from sylph_tr.verification.rule_core_certificate import required_rule_core_declarations
from sylph_tr.verification.full_theory_certificate import required_full_theory_declarations, required_execution_declarations
from sylph_tr.verification.reference_syntax_certificate import required_reference_declarations
from sylph_tr.verification.intruder_reference_certificate import required_intruder_declarations

VERSION_BUNDLE = 'sylph-tr.source-proof-recheck/1.8'
NAMES = ('source-stateful-v6-inputs.json', 'source-stateful-v6-request.json',
         'ActualSourceStatefulV6.lean', 'actual-model.spthy')


def reconstruct_bundle(directory, environment, plan, projection):
    """No Lean dispatch. Hashes alone cannot bless a rehashed replacement."""
    root = Path(directory).resolve()
    paths = [root / name for name in NAMES]
    require(all(p.is_file() and not p.is_symlink() and p.resolve().parent == root for p in paths),
            'v6.bundle_files', 'complete confined candidate bundle required')
    bodies = []
    for path in paths:
        with path.open('rb') as stream:
            body = stream.read(4_000_001)
        require(len(body) <= 4_000_000, 'v6.bundle_size', 'bounded proof files required')
        bodies.append(body)
    actual_inputs = strict_json_loads(bodies[0])
    require(canonical_sha256(actual_inputs) == canonical_sha256({'environment': environment, 'plan': plan, 'projection': projection}),
            'v6.bundle_inputs', 'export must match the actual caller candidate')
    witness = prepare(environment, plan, projection)
    source = render(witness)
    expected = {'schema_version': VERSION, 'witness': witness, 'witness_sha256': canonical_sha256(witness),
        'lean_source_sha256': text_sha256(source),
        'model_utf8_sha256': text_sha256(projection['compiled_protocol']['model_spthy']),
        'lean_file': NAMES[2], 'proof_status': 'not_compiled', 'proof_authority': 'none', 'discharged_blockers': []}
    require(canonical_sha256(strict_json_loads(bodies[1])) == canonical_sha256(expected), 'v6.bundle_request',
            'stale, rehashed or cross-candidate request cannot replace reconstructed obligations')
    require(bodies[2] == source.encode('utf-8'), 'v6.bundle_source', 'actual proof source differs from reconstruction')
    require(bodies[3] == projection['compiled_protocol']['model_spthy'].encode('utf-8'),
            'v6.bundle_model', 'actual model differs from the candidate')
    return {'witness': witness, 'source': source,
        'files': {name: hashlib.sha256(body).hexdigest() for name, body in zip(NAMES, bodies)},
        'binding': witness['binding']}


def audit_output(source, stdout):
    expected = re.findall(r'^#print axioms\s+(\w+)\s*$', source, re.MULTILINE)
    matches = re.findall(r"'([^']+)'\s+(?:depends on axioms:\s*\[([^]]*)\]|does not depend on any axioms)", stdout)
    require(bool(expected) and [name for name, _ in matches] == expected,
            'v6.bundle_axiom_audit', 'exact ordered theorem audit output required')
    axioms = sorted({word.strip() for _, names in matches for word in names.split(',') if word.strip()})
    require(set(axioms) <= {'propext', 'Quot.sound', 'Classical.choice'} and 'sorryAx' not in stdout,
            'v6.bundle_axioms', 'unexpected proof dependency')
    return {'declarations': expected, 'axioms': axioms, 'kernel_proof_terms': True,
            'scope': 'the stated Lean propositions only; not Python parser or official Tamarin correctness'}


def check_bundle(directory, environment, plan, projection, *, output, timeout=120, cancelled=None, tool=None,
                 require_authentication=False, require_input_contract=False, require_surface_syntax=False,
                 require_rule_core=False, require_full_theory=False, require_reference_syntax=False,
                 require_intruder_reference=False):
    """Run actual Lean or reject a supplied test double, preserving all failures.

    The optional host-selected tool is for lifecycle tests; only the exact
    production class is dispatched. No caller-controlled executable is read
    from the bundle and no stored `passed` field is accepted.
    """
    from sylph_tr.verification.lean_development import LeanDevelopmentTool
    from sylph_tr.verification.lean_kernel_client import LeanKernelError
    from sylph_tr.runtime.workflow.task_runtime import TaskCancelledError
    if type(timeout) not in (int, float) or not math.isfinite(timeout) or not 0 < timeout <= 300:
        raise ValueError('proof timeout must be finite and in (0, 300] seconds')
    if type(require_authentication) is not bool:
        raise ValueError('require_authentication must be Boolean')
    if type(require_input_contract) is not bool:
        raise ValueError('require_input_contract must be Boolean')
    if type(require_surface_syntax) is not bool:
        raise ValueError('require_surface_syntax must be Boolean')
    if type(require_full_theory) is not bool:
        raise ValueError('require_full_theory must be Boolean')
    if type(require_reference_syntax) is not bool:
        raise ValueError('require_reference_syntax must be Boolean')
    if type(require_intruder_reference) is not bool:
        raise ValueError('require_intruder_reference must be Boolean')
    if type(require_rule_core) is not bool:
        raise ValueError('require_rule_core must be Boolean')
    out = Path(output)
    out.mkdir(parents=True, exist_ok=False)
    start = time.monotonic()
    report = dict(schema_version=VERSION_BUNDLE, status='not_started', kernel_checked=False,
        accepted=False, proof_authority='none', discharged_blockers=[], model_calls=0, tamarin_calls=0,
        authentication_required=require_authentication, custom_core_authentication_proved=False,
        input_contract_required=require_input_contract, decoded_contract_correspondence_proved=False,
        named_contract_authentication_proved=False, named_contract_executability_proved=False,
        raw_json_correctness_proved=False,
        actual_transcript_local_semantics_proved=False,
        surface_syntax_required=require_surface_syntax, restricted_rule_syntax_proved=False,
        rule_core_required=require_rule_core, decoded_rule_core_components_proved=False,
        full_theory_required=require_full_theory, complete_restricted_theory_proved=False,
        projected_rule_runs_proved=False,
        reference_syntax_required=require_reference_syntax, reference_grammar_embedding_proved=False,
        signing_reference_algebra_proved=False,
        intruder_reference_required=require_intruder_reference, reference_intruder_coverage_proved=False,
        reference_input_runs_proved=False, reverse_core_deduction_proved=False,
        official_KU_KD_adequacy_proved=False, official_MSR_adequacy_proved=False,
        official_tamarin_refinement_proved=False, protocol_security_proved=False,
        started_at=datetime.now(timezone.utc).isoformat(), saved_report_is_reusable_authority=False)
    try:
        bound = reconstruct_bundle(directory, environment, plan, projection)
        report.update(binding=bound['binding'], files=bound['files'], remaining=bound['witness']['remaining'],
                      verification_origin_sites=bound['witness']['verification_origin_sites'],
                      authentication_profiles=bound['witness']['authentication_profiles'])
        profiles=bound['witness']['authentication_profiles']
        transcript_required=required_transcript_declarations(bound['witness'])
        report['required_transcript_declarations']=transcript_required
        authentication_scope=(bool(profiles) and all(p['eligible'] for p in profiles)
            and not bound['witness']['boundaries'] and not bound['witness']['uncovered_candidate_rules'])
        required=required_declarations(profiles) if authentication_scope else []
        report['required_authentication_declarations']=required
        contract=bound['witness']['source_contract_v7']
        contract_required=required_contract_declarations(contract)
        report.update(source_contract=contract, surface_contract=bound['witness']['surface_contract'],
                      required_input_contract_declarations=contract_required)
        syntax = bound['witness']['surface_syntax']
        syntax_required = required_syntax_declarations(syntax)
        report.update(surface_syntax=syntax, required_surface_syntax_declarations=syntax_required)
        rule_core = bound['witness']['rule_core']
        rule_core_required = required_rule_core_declarations(rule_core)
        report.update(rule_core=rule_core, required_rule_core_declarations=rule_core_required)
        full_theory = bound['witness']['full_theory']
        full_required = required_full_theory_declarations(full_theory) + required_execution_declarations(bound['witness'])
        report.update(full_theory=full_theory, required_full_theory_declarations=full_required)
        reference = bound['witness']['reference_connection']
        reference_required = required_reference_declarations(reference)
        report.update(reference_connection=reference, required_reference_declarations=reference_required)
        intruder = bound['witness']['intruder_connection']
        intruder_required = required_intruder_declarations(intruder)
        report.update(intruder_connection=intruder, required_intruder_declarations=intruder_required)
        if require_intruder_reference:
            require(intruder['complete'] and bool(intruder_required), 'v12.intruder_scope',
                    'complete actual signing profile and reference deduction/run coverage required')
        if require_reference_syntax:
            require(reference['complete'] and bool(reference_required), 'v11.reference_scope',
                    'complete fixed reference syntax and scoped signing algebra required')
        if require_full_theory:
            require(full_theory['complete'] and bool(full_required), 'v10.full_theory_scope',
                    'complete actual text grammar, rule and formula connections required')
        if require_rule_core:
            require(syntax['complete_rule_subset'] and rule_core['complete'] and bool(rule_core_required),
                    'v9.rule_core_scope', 'all actual rule trees and core occurrences must fit the checked interpretation')
        if require_surface_syntax:
            require(syntax['complete_rule_subset'] and bool(syntax_required), 'v8.surface_syntax_scope',
                    'all actual rules must fit the explicitly restricted grammar')
        if require_input_contract:
            require(contract['complete'], 'v7.input_contract_scope',
                    'complete supported decoded source contract required')
            require(authentication_scope, 'v7.input_authentication_scope',
                    'complete authentication instance required for the named contract claim')
            contract_required += ['actualNamedInjectiveAgreement'+str(i) for i in range(len(profiles))]
            contract_required += ['actualNamedOperationalExecutability', 'actualOperationalExecutability']
        if require_authentication:
            require(authentication_scope, 'v6.authentication_scope',
                    'all actual goals and source operations must fit the explicit authentication proof profile')
        if cancelled is not None and cancelled():
            raise TaskCancelledError('source proof cancelled before tool discovery')
        if tool is not None and type(tool) is not LeanDevelopmentTool:
            report['status'] = 'test_double_rejected'
        else:
            tool = tool if tool is not None else LeanDevelopmentTool()
            identity = tool.client.checker_identity()
            report.update(tool_identity=identity, version_execution=tool.version_execution)
            with tempfile.TemporaryDirectory(prefix='sylph-v6-proof-') as temp:
                source = Path(temp) / NAMES[2]
                source.write_bytes(bound['source'].encode('utf-8'))
                completed = tool.run([str(source)], timeout=timeout, cancelled=cancelled)
                (out/'lean.stdout.log').write_text(completed.stdout, encoding='utf-8')
                (out/'lean.stderr.log').write_text(completed.stderr, encoding='utf-8')
                report.update(returncode=completed.returncode, execution=completed.execution)
                require(source.read_bytes() == bound['source'].encode('utf-8'),
                        'v6.bundle_executed_source', 'executed proof bytes changed')
            require(tool.client.checker_identity() == identity, 'v6.bundle_tool_changed', 'tool/source identity changed')
            require(reconstruct_bundle(directory, environment, plan, projection) == bound,
                    'v6.bundle_changed', 'candidate changed during proof checking')
            if completed.returncode:
                report['status'] = 'compilation_failed'
            else:
                if cancelled is not None and cancelled():
                    raise TaskCancelledError('source proof cancelled during final binding checks')
                require(completed.execution.get('status') == 'exited', 'v6.bundle_execution', 'normal owned execution required')
                report['axiom_audit'] = audit_output(bound['source'], completed.stdout)
                require(set(transcript_required) <= set(report['axiom_audit']['declarations']),
                        'v13.transcript_declarations', 'a required actual transcript semantics theorem was omitted')
                report['actual_transcript_local_semantics_proved']=bool(transcript_required)
                if syntax['complete_rule_subset']:
                    require(set(syntax_required) <= set(report['axiom_audit']['declarations']),
                            'v8.surface_syntax_declarations', 'a required raw syntax or meaning theorem was omitted')
                    report['restricted_rule_syntax_proved'] = True
                if rule_core['complete']:
                    require(set(rule_core_required) <= set(report['axiom_audit']['declarations']),
                            'v9.rule_core_declarations', 'a required rule meaning or component theorem was omitted')
                    report['decoded_rule_core_components_proved'] = True
                if full_theory['complete']:
                    require(set(full_required) <= set(report['axiom_audit']['declarations']),
                            'v10.full_theory_declarations', 'a required whole theory or formula theorem was omitted')
                    report['complete_restricted_theory_proved'] = True
                    report['projected_rule_runs_proved'] = True
                if reference['complete']:
                    require(set(reference_required) <= set(report['axiom_audit']['declarations']),
                            'v11.reference_declarations', 'a required reference theorem was omitted')
                    report['reference_grammar_embedding_proved'] = True
                    report['signing_reference_algebra_proved'] = True
                if intruder['complete']:
                    require(set(intruder_required) <= set(report['axiom_audit']['declarations']),
                            'v12.intruder_declarations', 'a required reference intruder theorem was omitted')
                    report['reference_intruder_coverage_proved'] = True
                    report['reference_input_runs_proved'] = True
                if authentication_scope:
                    require(set(required) <= set(report['axiom_audit']['declarations']),
                            'v6.authentication_declarations', 'a requested authentication theorem was omitted')
                    report['custom_core_authentication_proved']=True
                if contract['complete']:
                    audited=set(report['axiom_audit']['declarations'])
                    require(set(contract_required) <= audited,
                            'v7.input_contract_declarations', 'a required named contract theorem was omitted')
                    report['decoded_contract_correspondence_proved']=True
                    report['named_contract_authentication_proved']=(authentication_scope and all(
                        'actualNamedInjectiveAgreement'+str(i) in audited for i in range(len(profiles))))
                    report['named_contract_executability_proved']='actualNamedOperationalExecutability' in audited
                report.update(status='kernel_checked_scoped_instance', kernel_checked=True,
                              proof_authority='scoped_closed_Lean_propositions_only')
    except TaskCancelledError as error:
        report.update(status='cancelled', error=str(error))
        if getattr(error, 'execution', None) is not None:
            report['execution'] = error.execution
    except LeanKernelError as error:
        report.update(status=error.status, error=str(error), execution=error.execution)
    except (ValueError, TypeError, KeyError, OSError) as error:
        report.update(status='invalid_or_stale_bundle', error=str(error), code=getattr(error, 'code', None))
    report['seconds'] = time.monotonic()-start
    report['record_sha256'] = canonical_sha256(report)
    (out/'report.json').write_text(json.dumps(report, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
    return report
