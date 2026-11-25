"""Current public development preparation; no model or Tamarin dispatch.

This calls the production compiler, independent lowering and correction entry.
It issues neither confirmations nor proof/fidelity/acceptance credentials.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import time
from types import SimpleNamespace

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.compiler.semantic_action_compilation import compile_semantic_action_plan
from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan
from sylph_tr.requirements.semantic_action_environment import validate_canonical_requirement_environment
from sylph_tr.verification.canonical_kernel_bridge import lower_candidate
from sylph_tr.verification.canonical_formula_surface import actual_units
from sylph_tr.verification.tamarin_surface_parser import crosscheck_codegen_surface

VERSION = 'sylph-tr.competition-preparation/1'
MANIFEST = 'benchmarks/competition-v1/manifest.json'


def _read(path):
    return json.loads(path.read_text(encoding='utf-8'))


def _digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def source_identity(root):
    """All package/formal sources plus the actual public preparation inputs."""
    root = Path(root).resolve()
    paths = set((root/'src/sylph_tr').rglob('*.py')) | set((root/'formal').glob('*.lean'))
    paths |= set((root/'formal/SylphTRFormal').rglob('*.lean'))
    paths |= {root/MANIFEST, root/'examples/lora-v7/request.json',
              root/'tools/evaluation/prepare_competition.py', root/'formal/lean-toolchain',
              root/'configs/training/v7-release.json',root/'benchmarks/lora-v7/evidence/test-manifest.json'}
    files = {p.relative_to(root).as_posix(): _digest(p) for p in sorted(paths)}
    return {'files': files, 'sha256': canonical_sha256(files),
            'scope': 'package+formal+preparation_entry+public_manifest+public_request'}


def case_inputs(root):
    root = Path(root)
    manifest = _read(root/MANIFEST)
    path = root/'examples/lora-v7/request.json'
    if _digest(path) != manifest['request_sha256']:
        raise ValueError('competition.public_input_digest_changed')
    original = _read(path)
    result = []
    for declared in manifest['cases']:
        request = deepcopy(original)
        variant = declared['variant']
        if variant == 'unsigned_challenge':
            request['source_text'] = request['source_text'].replace(
                '(alice_id, bob_id, challenge)', '(alice_id, bob_id)').replace(
                'from the public identities and that stored challenge', 'from the public identities only')
            request['source_text'] += ('\nNegative development contract: the signed transcript omits the challenge. '
                'Running and Commit still record both identities, the challenge, and the transcript. '
                'The unchanged injective-agreement goal is deliberately conjectured to fail. '
                'No repair or security result is asserted.\n')
            for transcript in request['requirement_semantic_plan']['transcripts']:
                transcript['components'].remove('challenge')
            for step in request['semantic_action_plan']['steps']:
                for op in step['operations']:
                    if op['kind'] == 'build_transcript':
                        op['components'].remove('challenge')
        elif variant == 'missing_comparison':
            step = request['semantic_action_plan']['steps'][-1]
            step['operations'] = [op for op in step['operations'] if op['kind'] != 'compare_bound_field']
        elif variant == 'conditional_compromise':
            text = 'The signing key is not compromised before the first session.'
            request['source_text'] += '\nUnresolved amendment: '+text
            request['requirement_semantic_plan']['threat_assumptions'] = [text]
        elif variant == 'signature_forging':
            text = 'Dolev-Yao without key compromise; the attacker can forge signatures.'
            request['source_text'] += '\nUnresolved amendment: '+text
            request['requirement_semantic_plan']['threat_assumptions'] = [text]
        elif variant not in {'canonical', 'target_state_drift'}:
            raise ValueError('competition.unknown_variant')
        result.append((declared, request))
    return manifest, result


def _observe(declared, request):
    started = time.perf_counter()
    row = {'case_id': declared['case_id'], 'protocol_family': 'SignedChallenge',
        'provenance': 'public_hand_authored_development', 'request': request,
        'request_sha256': canonical_sha256(request), 'requirement_version': request['requirement_semantic_plan']['schema_version'],
        'requirement': {'status': 'not_reached'}, 'compilation': {'status': 'not_reached'},
        'source_target': {'status': 'not_reached'}, 'security': {'status': 'not_executed'},
        'executability': {'status': 'not_executed'}, 'accepted': False, 'user_confirmed': False,
        'expected_discovery_layer': declared['discovery_layer'], 'diagnostic': None,
        'protocol_attack_observed': False, 'model_calls': 0, 'tamarin_calls': 0}
    try:
        env = elaborate_requirement_semantic_plan(request['requirement_semantic_plan'],
            source_text=request['source_text'])['requirement_environment']
        environment = validate_canonical_requirement_environment(env, source_text=request['source_text'])
        row.update(environment=env, environment_sha256=canonical_sha256(env))
        row['requirement']['status'] = 'structurally_checked_unconfirmed'
        projection = compile_semantic_action_plan(request['semantic_action_plan'], environment)
        row['compilation']['status'] = 'passed'
        if declared['variant'] == 'target_state_drift':
            row['original_projection'] = deepcopy(projection)
            compiled = projection['compiled_protocol']
            original = compiled['model_spthy']
            changed, count = re.subn(r'(?<!!)\b(State_)?PendingChallenge\(', r'!\g<0>', original)
            if count != 2:
                raise ValueError('competition.state_fault_precondition')
            compiled['model_spthy'] = changed
            compiled['model_sha256'] = text_sha256(changed)
            compiled['codegen_units'], _ = actual_units(compiled, env['protocol_id'])
            crosscheck_codegen_surface(compiled)
        row.update(projection=projection, model_sha256=projection['compiled_protocol']['model_sha256'])
        material = lower_candidate(env, request['semantic_action_plan'], projection=projection)
        row['source_target'] = {'status': 'passed', 'witness': material['witness'], 'binding': material['binding']}
        from sylph_tr.acceptance.refinement_policy import concrete_refinement_blockers
        row['remaining_refinement_blockers'] = concrete_refinement_blockers(environment,
            projection['typed_action_ir'], request['semantic_action_plan'])
    except ValueError as error:
        code = getattr(error, 'code', 'competition.input_error')
        row['diagnostic'] = {'code': code, 'message': str(error)}
        if row['requirement']['status'] == 'not_reached':
            row['requirement']['status'] = ('needs_clarification' if 'threat_unknown' in code
                else 'unsupported' if 'threat_unsupported' in code else 'rejected')
        elif row['compilation']['status'] == 'not_reached':
            row['compilation']['status'] = 'rejected'
        else:
            row['source_target']['status'] = 'unsupported' if getattr(error, 'unsupported', False) else 'rejected'
    layer = declared['expect_layer']
    observed_code = row['diagnostic']['code'] if row['diagnostic'] else None
    row['offline_expectation_met'] = (row[layer]['status'] == declared['expect_status']
        and observed_code == declared['expect_diagnostic'])
    row['elapsed_seconds'] = time.perf_counter()-started
    return row


def correction_control(request):
    """One paired deterministic correction; no model/prover or timing speedup claim."""
    from sylph_tr.generation.repair.semantic_repair_authority import apply_registered_semantic_repair
    from sylph_tr.generation.repair.semantic_repair_contract import TRANSCRIPT
    source = request['source_text']
    raw = elaborate_requirement_semantic_plan(request['requirement_semantic_plan'], source_text=source)['requirement_environment']
    env = validate_canonical_requirement_environment(raw, source_text=source)
    before = canonical_sha256(env.normalized)
    parent = deepcopy(request['semantic_action_plan'])
    parent['steps'][1]['operations'][1]['components'] = ['alice_id', 'bob_id']
    started = time.perf_counter()
    try:
        compile_semantic_action_plan(parent, env)
    except ValueError as error:
        baseline = {'status': 'rejected', 'source_target_status': 'not_reached',
            'diagnostic': getattr(error, 'code', type(error).__name__), 'compiler_calls': 1,
            'elapsed_seconds': time.perf_counter()-started}
    else:
        raise ValueError('competition.correction_negative_did_not_fail')
    job = SimpleNamespace(workflow_id='public-competition-correction', natural_language=source,
        task_mode='synthesize_new', fixed_semantic_action_plan=None, document_contract=None)
    host = {'task_id': job.workflow_id, 'natural_language': source, 'requirement_environment': deepcopy(env.normalized),
        'task_mode': job.task_mode, 'document_contract': None}
    started = time.perf_counter()
    result = apply_registered_semantic_repair(parent, env, template_id=TRANSCRIPT,
        parameters={'step_id':'AliceResponse','operation_index':1}, job=job, host_contract=host)
    projection = compile_semantic_action_plan(result['plan'], env)
    lower_candidate(env.normalized, result['plan'], projection=projection)
    return {'scope': 'single deterministic public transcript-correction control, not LLM effectiveness',
        'independent_protocol_families': 1, 'parent_plan': parent, 'repaired_plan': result['plan'],
        'without_correction': baseline, 'with_correction': {'status':'compiled', 'source_target_status':'passed',
            'elapsed_seconds':time.perf_counter()-started}, 'repair_contract_check':result['repair_contract_check'],
        'frozen_environment_sha256_before':before, 'frozen_environment_sha256_after':canonical_sha256(env.normalized),
        'accepted':False, 'model_calls':0, 'tamarin_calls':0, 'speedup_claimed':False}


def experiment_plan(cases, manifest):
    """Preregister code-proposal comparisons; scheduling is not execution."""
    from sylph_tr.training.v7 import prepare_candidate_input
    selected = [row for row in cases if row['case_id'] in {'signed-challenge','unsigned-challenge'}]
    conditions = ['direct_code_proposal','canonical_candidate_checks','canonical_no_transcript_correction']
    trials = []
    for row in selected:
        prompt = prepare_candidate_input(row['request'])
        for condition in conditions:
            for repeat in range(2):
                trials.append({'trial_id': f"{row['case_id']}.{condition}.{repeat}", 'case_id':row['case_id'],
                    'condition':condition, 'repeat':repeat, 'request_sha256':row['request_sha256'],
                    'model_messages':prompt['messages'], 'prompt_sha256':canonical_sha256(prompt['messages']),
                    'status':'not_executed','accepted':False})
    return {'schema_version':'sylph-tr.competition-experiment-plan/1', 'trials':trials,
        'trial_ids':[row['trial_id'] for row in trials], 'protocol_families':['SignedChallenge'],
        'unit':'code proposal from an identical public hand-authored frozen draft and action plan; not NL extraction',
        'condition_execution_status':'prospective_runtime_adapters_not_implemented; no execute flag',
        'offline_control':'separately executed transcript-correction pair',
        'strict_acceptance_unchanged':True, 'retrieval_scope':'atomic_only_all_arms',
        'budget_per_trial':manifest['budget_per_trial'], 'authorized':False,
        'model_identity':manifest['model_identity'], 'paid_cost_cap':None,
        'total_model_requests_max':len(trials)*manifest['budget_per_trial']['model_requests_max'],
        'total_tamarin_dispatches_max':len(trials)*manifest['budget_per_trial']['tamarin_dispatches_max'],
        'denominator_policy':'all scheduled trials; missing=not_executed, no posthoc exclusions',
        'generalization_claimed':False, 'hidden_evaluation_eligible':False}


def prepare(root):
    root = Path(root).resolve()
    before = source_identity(root)
    manifest, inputs = case_inputs(root)
    cases = [_observe(declared, request) for declared, request in inputs]
    control = correction_control(inputs[0][1])
    plan = experiment_plan(cases, manifest)
    after = source_identity(root)
    if after != before:
        raise ValueError('competition.source_changed_during_preparation')
    return {'schema_version':VERSION, 'created_utc':datetime.now(timezone.utc).isoformat(),
        'source_identity':before, 'cases':cases, 'correction_control':control, 'experiment_plan':plan,
        'independent_protocol_families':1, 'hidden_evaluation_eligible':False,
        'all_offline_expectations_met':all(row['offline_expectation_met'] for row in cases),
        'actual_model_calls':0, 'actual_tamarin_calls':0, 'accepted':False,
        'proof_authority':'none', 'user_confirmed':False,
        'scope':'current v3 public development preparation, not protocol safety or generalization',
        'source_fidelity':'not automatically proved; source-only amendments require independent review',
        'dataset_audit':{'legacy_pilot':'internal requirement v1; not substituted for current v3',
            'lora_v7_test_manifest_sha256':_digest(root/'benchmarks/lora-v7/evidence/test-manifest.json'),
            'historical_v7_cases':6, 'historical_scope':'related-family synthetic holdout; not independent current samples',
            'training_rows_loaded':False, 'hidden_answers_loaded':False,
            'public_development_cases_cannot_be_holdout':True,
            'external_family_admission':'pending provenance, split and support review; no independent generalization dataset yet'}}


def write_bundle(report, output):
    """Only material produced from the fixed public fixtures belongs here."""
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    def save(name, value):
        path = output/name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value,ensure_ascii=False,indent=2,allow_nan=False)+'\n',encoding='utf-8')
    save('preparation.json', report)
    save('experiment-plan.json', report['experiment_plan'])
    public={'schema_version':'sylph-tr.public-observation/1','observation_kind':'offline_public_preparation',
        'source_snapshot':report['source_identity']['sha256'], 'cases':[
            {'case_id':r['case_id'],'requirement':r['requirement']['status'],
             'compilation':r['compilation']['status'],'source_target':r['source_target']['status'],
             'security':r['security']['status'],'execution_state':'completed'} for r in report['cases']],
        'counts':{'model_calls':report['actual_model_calls'],'tamarin_calls':report['actual_tamarin_calls']},
        'accepted':False,'proof_authority':'none'}
    payload=json.dumps(public,ensure_ascii=False,separators=(',',':'))
    save('public-observation.json',{'schema_version':'sylph-tr.public-observation-envelope/1',
        'payload':payload,'payload_sha256':text_sha256(payload)})
    save('observations-template.json',[
        {'trial_id':row['trial_id'],'status':'not_executed','analysis_correct':False}
        for row in report['experiment_plan']['trials']])
    save('measurement-template.json', {'status':'not_executed', 'trial_id':None,
        'confirmation':{'status':'missing','source_sha256':None,'requirement_sha256':None},
        'requirements':{'support':None,'independent_fidelity':None,'fidelity_report_sha256':None},
        'compilation':{'status':None,'candidate_sha256':None,'checker_sha256':None,'remaining_refinement_blockers':[]},
        'tools':{'executability':None,'required_security_goals':[],'identity':None,'raw_record_paths':[]},
        'strict_acceptance':{'status':'not_evaluated','accepted':False,'authority':'host_gate_only'},
        'usage':{'model_requests':0,'tamarin_dispatches':0,'candidate_count':0,'check_count':0,
            'elapsed_seconds':None,'peak_memory_bytes':None,'peak_memory_method':None,
            'provider_input_tokens':None,'provider_output_tokens':None,'estimated_context_tokens':None,
            'paid_cost':None,'manual_edits':None},
        'analysis':'Not imported as trusted evidence; record actual host artifacts separately.'})
    for row in report['cases']:
        case_id = row['case_id']
        if not re.fullmatch('[a-z][a-z0-9-]{0,63}',case_id):
            raise ValueError('competition.invalid_case_id')
        save(f'cases/{case_id}/request.json',row['request'])
        if 'environment' in row: save(f'cases/{case_id}/environment.json',row['environment'])
        if 'projection' in row:
            save(f'cases/{case_id}/projection.json',row['projection'])
            (output/f'cases/{case_id}/model.spthy').write_text(row['projection']['compiled_protocol']['model_spthy'],encoding='utf-8')
    files = {p.relative_to(output).as_posix():_digest(p) for p in sorted(output.rglob('*')) if p.is_file()}
    index={'schema_version':'sylph-tr.competition-bundle/1','files':files,
           'source_identity':report['source_identity'],'proof_authority':'none','accepted':False}
    save('bundle-index.json',index)
    return index


def verify_bundle(output, repository_root):
    """Integrity and current source identity only, including rehashed-index limits."""
    output = Path(output).resolve()
    index = _read(output/'bundle-index.json')
    if index.get('schema_version')!='sylph-tr.competition-bundle/1' or not isinstance(index.get('files'),dict):
        raise ValueError('competition.invalid_bundle')
    if not {'preparation.json','experiment-plan.json','public-observation.json'} <= set(index['files']):
        raise ValueError('competition.incomplete_bundle')
    actual={p.relative_to(output).as_posix() for p in output.rglob('*') if p.is_file() and p!=output/'bundle-index.json'}
    if actual!=set(index['files']): raise ValueError('competition.bundle_inventory')
    for name, digest in index['files'].items():
        relative = Path(name)
        path = output/relative
        if (relative.is_absolute() or '\\' in name or ':' in name or '..' in relative.parts
                or path.is_symlink() or not path.resolve().is_relative_to(output) or not path.is_file()):
            raise ValueError('competition.bundle_path')
        if _digest(path)!=digest: raise ValueError('competition.bundle_digest')
    if index['source_identity']!=source_identity(repository_root):
        raise ValueError('competition.stale_source_identity')
    return {'status':'integrity_checked_not_proof','files_checked':len(index['files']),
        'accepted':False,'authenticity_proved':False,'proof_authority':'none',
        'limitation':'A rewritten manifest and all hashes do not authenticate claims or grant proof/acceptance.'}
