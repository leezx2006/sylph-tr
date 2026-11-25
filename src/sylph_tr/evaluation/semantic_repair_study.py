"""Prepared A/B/C study and bounded local observations, never model dispatch.

The public inputs are development cases from one ancestor. Counterfactual
checker decisions have no production authority. Historical model failures are
kept in a separate stratum with their original input/log identities.
"""
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
import hashlib
import json
import time

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.evaluation.competition_readiness import source_identity
from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan
from sylph_tr.requirements.semantic_action_environment import validate_canonical_requirement_environment, validate_requirement_environment
from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan, semantic_action_plan_contract
from sylph_tr.generation.planning.source_atomic_plan import propose_source_atomic_plan
from sylph_tr.generation.repair import semantic_repair_contract as repair
from sylph_tr.generation.repair.comparison_repair import discover_declared_comparison
from sylph_tr.verification.canonical_source_obligations import check_source_obligations
from sylph_tr.verification.canonical_kernel_bridge import check_canonical_kernel, verify_report_binding
from sylph_tr.verification.canonical_formula_surface import actual_units
from sylph_tr.verification.tamarin_surface_parser import crosscheck_codegen_surface

VERSION = 'sylph-tr.semantic-repair-study/1.1'
VARIANTS = ('unchanged','whitespace','premise_order','private_binder_alpha','state_persistent','event_arguments_swapped',
            'verification_removed','wrong_key_identity','goal_weakened','extra_restriction','missing_end')
ARMS = ('finite_surface_parser','metadata_structure','independent_source','canonical_kernel')
REPAIR_VARIANTS = ('clean','missing_transcript_component','missing_declared_comparison','missing_verification',
                   'missing_transcript_and_comparison')


def repair_parent(plan, variant):
    parent = deepcopy(plan)
    if variant == 'missing_transcript_and_comparison':
        return repair_parent(repair_parent(plan, 'missing_transcript_component'), 'missing_declared_comparison')
    if variant == 'missing_declared_comparison':
        for step in parent['steps']: step['operations']=[o for o in step['operations'] if o['kind']!='compare_bound_field']
    elif variant == 'missing_transcript_component':
        next(o for s in parent['steps'] for o in s['operations'] if o['kind']=='build_transcript')['components'].pop()
    elif variant == 'missing_verification':
        for step in parent['steps']: step['operations']=[o for o in step['operations'] if o['kind']!='verify_registered_signature']
    elif variant != 'clean':
        raise ValueError('study.unknown_repair_variant')
    return parent


def dump(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x', encoding='utf-8') as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)


def identity(root):
    result = source_identity(root)
    entry = 'tools/evaluation/run_semantic_repair_study.py'
    result['files'][entry] = hashlib.sha256((root/entry).read_bytes()).hexdigest()
    result['sha256'] = canonical_sha256(result['files'])
    return result


def prepare(root, output):
    root, output = Path(root), Path(output)
    output.mkdir(parents=True, exist_ok=False)
    request = json.loads((root/'examples/lora-v7/request.json').read_text(encoding='utf-8'))
    raw = elaborate_requirement_semantic_plan(request['requirement_semantic_plan'], source_text=request['source_text'])['requirement_environment']
    raw['source_semantics']['task_mode'] = 'model_existing'
    env = validate_canonical_requirement_environment(raw, source_text=request['source_text'])
    plan = propose_source_atomic_plan(env)
    projection = compile_semantic_action_plan(plan, env)
    dump(output/'input.json', dict(request=request, environment=env.normalized, plan=plan, projection=projection,
                                  user_confirmed=False, origin='public_hand_authored_development',
                                  plan_origin='deterministic_source_atomic_planner_not_model_output'))
    # Both generation arms receive identical facts. No reference model/plan,
    # checker labels or answer paths enter either prospective model prompt.
    common = dict(source_text=request['source_text'], requirement_environment=env.normalized, rag_context=[])
    common_text = json.dumps(common, ensure_ascii=False, sort_keys=True)
    prompts = {
        'direct_spthy': {'system':'Model the frozen protocol exactly. Preserve unsafe behavior and all declared goals. Return one complete Tamarin theory, without Markdown.', 'user':common_text},
        'action_plan': {'system':'Model the frozen protocol exactly. Preserve unsafe behavior and all declared goals. Return one semantic_action_plan JSON matching the supplied output schema.', 'user':common_text, 'output_schema':semantic_action_plan_contract(env)},
    }
    dump(output/'prompts.json', prompts)
    generic = {'system':'Correct only representation errors against the unchanged requirement. Do not redesign the protocol or weaken any goal.',
        'frozen_input':common, 'candidate_slot':'actual faulty action plan, never corrected reference',
        'feedback_slot':'the same first independent diagnostic given to the contract arm'}
    dump(output/'generic-repair-prompt-template.json', generic)
    repair_prompts=[]
    for variant in REPAIR_VARIANTS:
        parent=repair_parent(plan,variant)
        observation=_attempt(lambda:compile_semantic_action_plan(parent,env))
        diagnostic=None if observation['status']=='passed' else repair._parent_diagnostic(parent,env)
        repair_prompts.append(dict(trial_id='C-'+variant,system=generic['system'],user=dict(
            frozen_input=common,parent_plan=parent,first_diagnostic=diagnostic),
            parent_sha256=canonical_sha256(parent),status='not_executed'))
    dump(output/'generic-repair-prompts.json',repair_prompts)
    dump(output/'research-contract.json', {
        'inputs': ['frozen_requirement_environment', 'actual_action_plan', 'actual_target_bytes'],
        'public_fixture_user_confirmed': False,
        'scope': 'current SignedChallenge source/target profile; one exposed development ancestor',
        'decisions': ['satisfied_scoped_obligations', 'modeling_deviation', 'unsupported', 'inconclusive'],
        'obligations': [
            {'id':'key_source', 'preserves':'owner, private/public pair, actual registered fact and binding'},
            {'id':'state', 'preserves':'owner, ordered payload, persistence and consumption multiplicity'},
            {'id':'transcript', 'preserves':'source-declared ordered references and current local values'},
            {'id':'acceptance', 'preserves':'required comparison, verification, input binding and event parameters'},
            {'id':'threat_goal', 'preserves':'attacker, compromise assumptions, complete restrictions and goals'}],
        'legitimate_controls': list(VARIANTS[:4]),
        'repair_templates': [repair.TRANSCRIPT, repair.COMPARE],
        'repair_semantics': 'restore source obligations; no equivalence to erroneous parent is claimed',
        'outside_claim': ['raw English entailment', 'arbitrary equivalent model discovery',
                          'official Tamarin semantic adequacy', 'protocol redesign', 'strict acceptance'],
        'unconfirmed_fixture_authority': 'offline research only; no production admission'})
    dump(output/'user-study-plan.json', {
        'status':'not_executed', 'participants':[], 'human_time_seconds':None,
        'unit':'participant and frozen task; protocol family is the generalization unit',
        'task_ids':[r['trial_id'] for r in repair_prompts],
        'conditions':['model_and_tool_diagnostics', 'same_model_with_contract_diagnostics_and_repair'],
        'assignment':'counterbalance condition order; do not show the same answer twice to one participant',
        'record':['participant_background','task_id','condition','time_to_locate','time_to_correct',
                  'interventions','final_candidate_hash','outcome','failure_reason'],
        'label_basis':'predeclared mutation plus independent review; checker output is not ground truth',
        'exclusions':'retain incomplete and unsupported tasks; record interruptions separately'})
    trials = [{'trial_id':f'A-{arm}-{repeat}', 'arm':arm, 'repeat':repeat, 'status':'not_executed'}
              for repeat in range(1,3) for arm in prompts]
    history = []
    prior = root/'artifacts/finetuning-decision-20261021-034320'
    # Exact, previously authorized public outputs; no oracle/hidden answer scan.
    for job in ('09-signed_challenge_control-base-no-rag','11-signed_challenge_control-v7-no-rag'):
        files = []
        for name in ('raw-output.txt','parse.log','result.json'):
            path = prior/'inference'/job/name
            if path.is_file():
                files.append({'path':str(path.relative_to(root)), 'sha256':hashlib.sha256(path.read_bytes()).hexdigest(), 'bytes':path.stat().st_size})
        history.append({'job_id':job, 'stratum':'historical_real_generation', 'files':files,
                        'input_contract':'historical v3 control; not rebound to this study', 'current_result':'not_revalidated'})
    manifest = dict(schema_version=VERSION, created_utc=datetime.now(timezone.utc).isoformat(),
        source_identity=identity(root), input_sha256=canonical_sha256(common), plan_sha256=canonical_sha256(plan), prompt_sha256=canonical_sha256(prompts),
        family_lineage=['SignedChallenge'], independent_test_families=0, development_exposure=True,
        study_A=trials, study_B={'variants':list(VARIANTS),'arms':list(ARMS),'unit':'same actual candidate bytes',
            'labels':'predeclared interventions; finite independent source/target replay where applicable',
            'official_tamarin_parser':False},
        study_C={'variants':list(REPAIR_VARIANTS),
            'arms':['no_repair','generic_feedback','contract_repair'], 'generic_feedback_status':'not_executed',
            'source_unsafe_control':'remove source comparison and retain identical parent; not a claim of NL fidelity'},
        historical_real_failures=history,
        resources={'model':'unselected_requires_current_authorization_and_identity', 'max_model_calls':9,
            'max_output_tokens_per_call':6000,'max_model_seconds_per_call':240,'model_memory_gib':32,
            'planned_calls':{'generation_A':4,'generic_repair_C':5}, 'max_tamarin_calls':0,
            'local_lean_seconds_per_call':60, 'local_lean_max_calls':24, 'max_wall_seconds':1200,
            'stop_conditions':['cancel','identity_drift','resource_limit','unknown','timeout','tool_failure'],
            'actual_model_calls':0,'actual_tamarin_calls':0},
        measurement={'exclusions':'none; unsupported/unknown/timeout/cancel/tool failure stay in registered denominators',
            'repeats':2,'first_attempts_separate':True,'statistics':'descriptive paired counts only; no significance or speedup claim',
            'truth':'mutation specification and independent replay are complementary; checker under study is not sole label oracle'},
        authorization=None, accepted=False)
    dump(output/'result-template.json',dict(trial_id=None,status='not_executed',source_fidelity='not_reviewed',user_confirmed=False,
        support='not_checked', compilation='not_executed', independent_check='not_executed',executability='not_executed',
        goals=[],strict_accepted=False,false_accept=None,false_reject=None, human_interventions=None,
        human_measurement='not_measured',candidate_count=0,
        model_calls=0,proof_calls=0,input_tokens=None,output_tokens=None,seconds=None,resource_peak=None,failure_reason=None))
    manifest['prepared_files'] = {p.name:hashlib.sha256(p.read_bytes()).hexdigest()
                                  for p in sorted(output.iterdir()) if p.is_file()}
    manifest['manifest_sha256'] = canonical_sha256(manifest)
    dump(output/'manifest.json',manifest)
    return manifest


def _attempt(operation):
    start = time.perf_counter()
    try:
        operation()
        row = {'status':'passed','would_allow':True}
    except ValueError as error:
        row = {'status':'unsupported' if getattr(error,'unsupported',False) else 'rejected',
               'would_allow':False,'diagnostic':getattr(error,'code',type(error).__name__),'detail':str(error)}
    row['seconds'] = time.perf_counter()-start
    return row


def run_offline(root, prepared, output, *, lean=False):
    root, prepared, output = Path(root), Path(prepared), Path(output)
    manifest = json.loads((prepared/'manifest.json').read_text(encoding='utf-8'))
    expected = manifest['manifest_sha256']
    if expected != canonical_sha256({k:v for k,v in manifest.items() if k!='manifest_sha256'}):
        raise ValueError('study.manifest_identity')
    if identity(root) != manifest['source_identity']:
        raise ValueError('study.source_changed; prepare a new bound run')
    for name, digest in manifest['prepared_files'].items():
        if Path(name).name != name or hashlib.sha256((prepared/name).read_bytes()).hexdigest() != digest:
            raise ValueError('study.prepared_file_changed: '+name)
    data = json.loads((prepared/'input.json').read_text(encoding='utf-8'))
    source, env, plan = data['request']['source_text'], data['environment'], data['plan']
    common = dict(source_text=source, requirement_environment=env, rag_context=[])
    if canonical_sha256(common) != manifest['input_sha256'] or canonical_sha256(plan) != manifest['plan_sha256']:
        raise ValueError('study.input_changed')
    projection = compile_semantic_action_plan(plan, env)
    if canonical_sha256(projection) != canonical_sha256(data['projection']):
        raise ValueError('study.projection_changed')
    output.mkdir(parents=True, exist_ok=False)
    rows, repairs = [], []
    from sylph_tr.evaluation.compiler_v4_cases import target_variant, CONTROLS
    from sylph_tr.evaluation.structure_utility import schedules, replay_oracle
    case = dict(environment=env,plan=plan)
    choices = schedules(case,projection['compiled_protocol']['model_spthy'])
    acceptance_steps = [step['step_id'] for step in plan['steps']
                        if any(op['kind']=='emit_commit' for op in step['operations'])]
    if len(acceptance_steps) != 1:
        raise ValueError('study requires one explicit acceptance transition')
    for variant in manifest['study_B']['variants']:
        candidate, meta = target_variant(projection,env,variant,accept_rule_name='Step_'+acceptance_steps[0])
        model = candidate['compiled_protocol']['model_spthy']
        dump(output/'candidates'/(variant+'.json'),candidate)
        (output/'candidates'/(variant+'.spthy')).write_text(model,encoding='utf-8')
        label = 'preserving' if variant in CONTROLS else 'deviation'
        oracle = (replay_oracle(case,model,choices) if variant not in {'goal_weakened','extra_restriction','missing_end'}
                  else {'status':'not_applicable_property_or_syntax_intervention','exhaustive':False})
        dump(output/'candidates'/(variant+'-replay.json'),oracle)
        for arm in ARMS:
            base = dict(trial_id='B-'+variant+'-'+arm,variant=variant,arm=arm,label=label,
                model_sha256=text_sha256(model),origin='controlled_mutation',oracle_status=oracle['status'],accepted=False)
            if arm == 'canonical_kernel' and not lean:
                observed = dict(status='not_executed',would_allow=None,seconds=0)
            elif arm == 'canonical_kernel':
                start = time.perf_counter()
                checked = check_canonical_kernel(candidate,env,plan)
                dump(output/'candidates'/(variant+'-kernel.json'),checked)
                status = checked['status']
                if status not in {'passed','rejected','unsupported'}:
                    raise RuntimeError('study kernel failed: '+status)
                observed = dict(status=status,would_allow=checked['passed'],seconds=time.perf_counter()-start,
                    kernel_process_calls=checked.get('kernel_execution',{}).get('execution',{}).get('kernel_process_calls',0))
            else:
                operation = {'finite_surface_parser':lambda:actual_units(candidate['compiled_protocol'],env['protocol_id']),
                    'metadata_structure':lambda:crosscheck_codegen_surface(candidate['compiled_protocol']),
                    'independent_source':lambda:check_source_obligations(candidate,env,plan)}[arm]
                observed = _attempt(operation)
            rows.append({**base,**observed})
            dump(output/'observations'/(base['trial_id']+'.json'),rows[-1])
    validated = validate_canonical_requirement_environment(env, source_text=source)
    job = SimpleNamespace(natural_language=source,task_mode='model_existing',fixed_semantic_action_plan=None,
                          document_contract=None,workflow_id='semantic-repair-study')
    host = dict(task_id=job.workflow_id,natural_language=source,requirement_environment=deepcopy(env),
                task_mode=job.task_mode,document_contract=None)
    for variant in manifest['study_C']['variants']:
        parent = repair_parent(plan,variant)
        dump(output/'repairs'/(variant+'-parent.json'),parent)
        baseline = _attempt(lambda:compile_semantic_action_plan(parent,validated))
        repairs.append(dict(variant=variant,arm='no_repair',**baseline,accepted=False))
        repairs.append(dict(variant=variant,arm='generic_feedback',status='not_executed',would_allow=None,accepted=False))
        if baseline['status']=='passed':
            repairs.append(dict(variant=variant,arm='contract_repair',status='unchanged_valid_control',would_allow=True,accepted=False))
            continue
        diagnostic = repair._parent_diagnostic(parent,validated)
        parameters = discover_declared_comparison(parent,validated,diagnostic)
        template = repair.COMPARE
        if variant in {'missing_transcript_component','missing_transcript_and_comparison'}:
            step = next(s for s in parent['steps'] if any(o['kind']=='build_transcript' for o in s['operations']))
            parameters = {'step_id':step['step_id'],'operation_index':next(i for i,o in enumerate(step['operations']) if o['kind']=='build_transcript')}
            template = repair.TRANSCRIPT
        if parameters is None or template == repair.COMPARE and not lean:
            repairs.append(dict(variant=variant,arm='contract_repair',status='unsupported_template' if parameters is None else 'not_executed',would_allow=None,accepted=False))
            continue
        start = time.perf_counter()
        changed = repair.apply_semantic_repair_template(parent,validated,template_id=template,parameters=parameters,job=job,host_contract=host)
        dump(output/'repairs'/(variant+'-correction.json'),changed)
        stages = [changed]
        if variant == 'missing_transcript_and_comparison':
            # The first exact delta is useful but still rejected by elaboration.
            # Only the next CURRENT diagnostic can authorize the second edit.
            if not lean:
                repairs.append(dict(variant=variant,arm='contract_repair',status='partially_corrected_requires_lean',
                    would_allow=None,accepted=False,completed_edits=1,
                    remaining_diagnostic=changed['repair_contract_check']['elaboration_diagnostic'],
                    parent_sha256=canonical_sha256(parent),child_sha256=canonical_sha256(changed['plan'])))
                continue
            current = changed['plan']
            parameters = discover_declared_comparison(current,validated,repair._parent_diagnostic(current,validated))
            if parameters is None:
                raise ValueError('study.composed_repair_no_current_permission')
            changed = repair.apply_semantic_repair_template(current,validated,template_id=repair.COMPARE,
                parameters=parameters,job=job,host_contract=host)
            stages.append(changed)
            dump(output/'repairs'/(variant+'-second-correction.json'),changed)
            dump(output/'repairs'/(variant+'-chain.json'),dict(
                parent_sha256=canonical_sha256(parent),final_sha256=canonical_sha256(changed['plan']),
                stages=[r['repair_contract_check'] for r in stages],accepted=False,
                proof_reuse_authorized=False,formal_edit_composition_proved=False))
        compiled = compile_semantic_action_plan(changed['plan'],validated)
        checked = _attempt(lambda:check_source_obligations(compiled,env,changed['plan']))
        repairs.append(dict(variant=variant,arm='contract_repair',**checked,accepted=False,repair_seconds=time.perf_counter()-start,
                            parent_sha256=canonical_sha256(parent),child_sha256=canonical_sha256(changed['plan'])))
        if variant in {'missing_declared_comparison','missing_transcript_and_comparison'} and lean:
            _actual_proofs(output/('actual-proof' if variant=='missing_declared_comparison' else 'actual-proof-composed'),env,changed,compiled,parameters)
    # A distinct structured-source counterfactual. It is explicitly NOT a
    # translation of the unchanged public English description. The same unsafe
    # plan is compilable, and the repair policy must leave its defect intact.
    unsafe_env = deepcopy(env)
    unsafe_env['source_semantics']['behavior_constraints'] = [r for r in unsafe_env['source_semantics']['behavior_constraints'] if r['kind'] != 'compare']
    for group in unsafe_env['source_semantics']['atomic_groups']:
        group['operations'] = [o for o in group['operations'] if o['kind'] != 'compare_bound_field']
    unsafe_plan = deepcopy(plan)
    for step in unsafe_plan['steps']:
        step['operations'] = [o for o in step['operations'] if o['kind'] != 'compare_bound_field']
    unsafe_projection = compile_semantic_action_plan(unsafe_plan,unsafe_env)
    check_source_obligations(unsafe_projection,unsafe_env,unsafe_plan)
    unsafe_checked = validate_requirement_environment(unsafe_env)
    try:
        repair._parent_diagnostic(unsafe_plan,unsafe_checked)
    except repair.SemanticRepairContractError as error:
        if error.code != 'repair.precondition' or 'well-formed model' not in str(error):
            raise
    else:
        raise ValueError('study unsafe control no longer isolates source comparison')
    dump(output/'source-unsafe-control.json', dict(environment=unsafe_env,plan=unsafe_plan,projection=unsafe_projection,
        original_english_applicable=False,source_fidelity='not_claimed_structured_counterfactual',
        user_confirmed=False,contract_repair='refused_well_formed_source',
        protocol_security='not_checked',accepted=False))
    counts=[]
    for arm in ARMS:
        selected=[r for r in rows if r['arm']==arm]
        counts.append(dict(arm=arm,registered=len(selected),passed=sum(r['would_allow'] is True for r in selected),
            false_allow=sum(r['label']=='deviation' and r['would_allow'] is True for r in selected),
            false_reject=sum(r['label']=='preserving' and r['would_allow'] is False for r in selected),
            valid_controls=sum(r['label']=='preserving' for r in selected),
            valid_retained=sum(r['label']=='preserving' and r['would_allow'] is True for r in selected),
            unresolved=sum(r['would_allow'] is None for r in selected),seconds=sum(r['seconds'] for r in selected)))
        rejected = sum(r['status']=='rejected' for r in selected)
        counts[-1].update(unsupported=sum(r['status']=='unsupported' for r in selected),
            rejected=rejected,
            parse_rejections=rejected if arm=='finite_surface_parser' else 0,
            structural_rejections=rejected if arm=='metadata_structure' else 0,
            semantic_rejections=rejected if arm in {'independent_source','canonical_kernel'} else 0,
            not_executed=sum(r['status']=='not_executed' for r in selected))
    result=dict(manifest_sha256=expected,study_A=manifest['study_A'],study_B=rows,study_C=repairs,counts=counts,
        real_model_calls=0,real_tamarin_calls=0,accepted=False,independent_fidelity='not_executed',
        user_confirmed=False,source_identity_unchanged=identity(root)==manifest['source_identity'])
    dump(output/'results.json',result)
    if not result['source_identity_unchanged']: raise ValueError('study source drift; results do not bind final tree')
    return result


def _actual_proofs(output, env, changed, projection, parameters):
    from sylph_tr.verification.source_stateful_v6 import export, verify_binding, required_transcript_declarations
    from sylph_tr.verification.lean_development import LeanDevelopmentTool
    from sylph_tr.verification.comparison_repair_proof import render_certificate
    from sylph_tr.verification.lean_kernel_client import render_probe_source
    from sylph_tr.acceptance.refinement_policy import concrete_refinement_blockers
    from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment
    import re
    output=Path(output).resolve()
    exported=export(output,env,changed['plan'],projection)
    verify_binding(exported['witness'],env,changed['plan'],projection)
    kernel=check_canonical_kernel(projection,env,changed['plan'])
    verify_report_binding(kernel,projection,env,changed['plan'])
    dump(output/'canonical-kernel.json',kernel)
    numeric=changed['repair_contract_check']['witness']['numeric']
    declarations,expression=render_certificate(numeric)
    (output/'ActualComparisonFootprint.lean').write_text(render_probe_source(declarations,expression),encoding='utf-8')
    tool=LeanDevelopmentTool()
    process=tool.run([exported['lean_path']],timeout=60)
    (output/'actual.stdout.log').write_text(process.stdout,encoding='utf-8')
    (output/'actual.stderr.log').write_text(process.stderr,encoding='utf-8')
    expected=Path(exported['lean_path']).read_text(encoding='utf-8').count('#print axioms ')
    blocks=re.findall(r'depends on axioms:\s*\[([^]]*)\]',process.stdout,re.DOTALL)
    observed=len(blocks)+len(re.findall(r'does not depend on any axioms',process.stdout))
    axioms={name.strip() for block in blocks for name in block.split(',') if name.strip()}
    ok=(process.returncode==0 and expected==observed and axioms<={'propext','Quot.sound','Classical.choice'} and 'sorryAx' not in process.stdout)
    required_transcripts=required_transcript_declarations(exported['witness'])
    # The new local result cannot be silently omitted from a successful export.
    from sylph_tr.verification.source_proof_bundle import audit_output
    audit=audit_output(Path(exported['lean_path']).read_text(encoding='utf-8'),process.stdout) if ok else {}
    ok=ok and set(required_transcripts)<=set(audit.get('declarations',[]))
    dump(output/'receipt.json',dict(argv=process.args,exit_code=process.returncode,execution=process.execution,
        tool_version=tool.version_result.stdout,tool_version_execution=tool.version_execution,
        lean_source_sha256=exported['lean_source_sha256'],model_sha256=projection['compiled_protocol']['model_sha256'],
        proof_terms_compiled=ok,audited_declarations=observed,expected_declarations=expected,axioms=sorted(axioms),
        nonempty_core_execution_proved=ok and 'actualOperationalExecutability' in process.stdout,
        actual_transcript_local_semantics_proved=ok and bool(required_transcripts),
        required_transcript_declarations=required_transcripts,
        authentication_profiles=exported['witness']['authentication_profiles'],
        remaining_blockers=concrete_refinement_blockers(validate_requirement_environment(env),projection['typed_action_ir'],changed['plan']),
        accepted=False,official_tamarin_security=False,discharged_blockers=[]))
    if not ok or not kernel['passed']: raise RuntimeError('actual proof failed; preserved raw logs')
    footprint=tool.run([output/'ActualComparisonFootprint.lean'],timeout=30)
    (output/'footprint.stdout.log').write_text(footprint.stdout,encoding='utf-8')
    (output/'footprint.stderr.log').write_text(footprint.stderr,encoding='utf-8')
    # The exported standalone file is compiled again for a durable raw log.
    # Runtime qualification already required the same closed proof, not #eval.
    footprint_ok=footprint.returncode==0
    footprint_blocks=re.findall(r'depends on axioms:\s*\[([^]]*)\]',footprint.stdout,re.DOTALL)
    footprint_count=len(footprint_blocks)+len(re.findall(r'does not depend on any axioms',footprint.stdout))
    footprint_axioms={name.strip() for block in footprint_blocks for name in block.split(',') if name.strip()}
    footprint_ok=footprint_ok and footprint_count==1 and footprint_axioms<={'propext','Quot.sound','Classical.choice'} and 'sorryAx' not in footprint.stdout
    audit=dict(declarations=footprint_count,axioms=sorted(footprint_axioms))
    dump(output/'footprint-receipt.json',dict(argv=footprint.args,exit_code=footprint.returncode,
        execution=footprint.execution,proof_terms_compiled=footprint_ok,axiom_audit=audit,accepted=False))
    if not footprint_ok: raise RuntimeError('actual footprint failed; preserved raw logs')
