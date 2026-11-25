// Current TS helpers/TSX and real callbacks; API and provider results are doubles.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import ts from 'typescript';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {loadSource} from './helpers/render-source.mjs';
const lib=loadSource(fileURLToPath(new URL('../app/lib/requirementAutoRepair.ts',import.meta.url)));
const review=loadSource(fileURLToPath(new URL('../app/lib/requirementClarification.ts',import.meta.url)));
const panel=loadSource(fileURLToPath(new URL('../app/components/RequirementAutoRepair.tsx',import.meta.url)));
const target='messages/M/fields';
function draft(){return {schema_version:'sylph-tr.requirement-clarification/1.0',review_kind:'protocol_requirement_outline',
  review_version:review.structuredReviewVersion,diagnostic_policy_version:'sylph-tr.review-diagnostics/17.0',
  clarification_id:'a'.repeat(24),draft_sha256:'b'.repeat(64),source_sha256:'c'.repeat(64),
  status:'extraction_invalid',accepted:false,semantic_fidelity_passed:false,
  input:{natural_language:'Bob -> Alice: challenge.',protocol_id:'Example',task_mode:'model_existing'},
  correction_fields:[{target,operation:'replace',value:['wrong'],before_sha256:'d'.repeat(64),format:'json'}]};}
const options={max_rounds:2,max_model_calls:3,max_wall_seconds:60,requestId:'f'.repeat(24),authorize:true,
  source:'Bob -> Alice: challenge.',protocolId:'Example',taskMode:'model_existing',provider:'deepseek',model:'fixture',reasoning:'low'};
function job(d=draft()){return {clarification_id:'f'.repeat(24),review_kind:'requirement_auto_repair',policy_version:lib.autoRepairPolicy,
  job_sha256:'e'.repeat(64),source_sha256:d.source_sha256,parent_clarification_id:d.clarification_id,parent_draft_sha256:d.draft_sha256,
  current_clarification_id:d.clarification_id,current_draft_sha256:d.draft_sha256,authorized_targets:[target],
  status:'stopped',state:'completed',stop_reason:'human_review_required',read_only:false,accepted:false,semantic_fidelity_passed:false,ready_to_resolve:false,
  rounds:[],budget:{host_model_calls:1,max_host_model_calls:3,elapsed_seconds:1,max_wall_seconds:60,observed_provider_tokens:0,usage_missing_host_calls:1},
  assessment:{items:[]}};}

test('bounded request binds parent, source and selected host fields without confirmation authority',()=>{
  const body=lib.requirementAutoRepairRequest(draft(),[target],options);
  assert.equal(body.intent,'start_requirement_auto_repair');assert.equal(body.max_model_calls,3);
  assert.equal(body.strategy,'case_guided');assert.equal(lib.autoRepairPolicy,'sylph-tr.requirement-auto-repair/5.0');
  assert.equal(body.draft_sha256,draft().draft_sha256);assert.equal(body.source_sha256,draft().source_sha256);
  for(const key of ['confirmed','accepted','semantic_fidelity_passed','supplement'])assert.equal(key in body,false);
});
for(const fault of ['unauthorized','confirmed','source','scope','duplicate','rounds','calls','time'])test('request rejects '+fault,()=>{
  const d=draft(),o={...options};let scope=[target];
  if(fault==='unauthorized')o.authorize=false;
  if(fault==='confirmed')d.resolution_sha256='x';
  if(fault==='source')o.source+=' changed';
  if(fault==='scope')scope=['threat_model'];
  if(fault==='duplicate')scope=[target,target];
  if(fault==='rounds')o.max_rounds=6;
  if(fault==='calls')o.max_model_calls=11;
  if(fault==='time')o.max_wall_seconds=0;
  assert.throws(()=>lib.requirementAutoRepairRequest(d,scope,o));
});
test('resume preserves original budget and rejects stale policy or forged acceptance',()=>{
  const d=draft(),j=job(d);j.status='interrupted';j.state='interrupted';
  assert.deepEqual(lib.requirementRepairResumeRequest(j,d,true),{intent:'resume_requirement_auto_repair',
    clarification_id:j.clarification_id,job_sha256:j.job_sha256,confirm_model_calls:true});
  assert.throws(()=>lib.requirementRepairResumeRequest(j,d,false));
  j.policy_version='old';assert.throws(()=>lib.requirementRepairResumeRequest(j,d,true));
  j.accepted=true;assert.throws(()=>lib.assertRepairJobBinding(j,d));
});

test('continuation requires a fresh bounded request and pins stopped remaining work',()=>{
  const d=draft(),j=job(d),body=lib.requirementAutoRepairRequest(d,[target],options);
  const next=lib.bindRepairContinuation(body,j,d);
  assert.equal(next.continuation_of,j.clarification_id);assert.equal(next.continuation_job_sha256,j.job_sha256);
  assert.equal(next.max_model_calls,body.max_model_calls);assert.equal(next.confirm_model_calls,true);
  j.status='cancelled';assert.throws(()=>lib.bindRepairContinuation(body,j,d));
  j.status='stopped';j.read_only=true;assert.throws(()=>lib.bindRepairContinuation(body,j,d));
});

test('render distinguishes failed patches, incomplete obligations and quarantined cases',()=>{
  const j=job();j.stop_reason='scope_incomplete';j.work_plan={required_additional_targets:['security_intents/G/verified_ref'],items:[]};
  j.rounds=[{round_index:1,targets:[target],outcome:'preservation_or_progress_rejected',
    reason_code:'repair.content_removed',violations:[{removed_atoms:['nonce']}],
    checks:{quality:'incomplete_proposal'},retention:{eligible_for_retrieval:false,quality:'quarantined_semantic_proposal'},
    retrieval:{selected:null,selection_reason:'no_applicable_case'}}];
  const html=renderToStaticMarkup(createElement(panel.RequirementAutoRepair,{job:j,disabled:false,authorized:true,
    scope:[target],restoreId:'',onRestoreId(){},onStart(){},onCancel(){},onRestore(){},onResume(){},onParent(){},onContinue(){}}));
  for(const text of ['失败补丁','案例质量与隔离状态','依赖工作项','新授权','未确认需求'])assert.ok(html.includes(text),text);
});
test('render exposes budget, stop reasons, recovery and review boundary',()=>{
  const html=renderToStaticMarkup(createElement(panel.RequirementAutoRepair,{job:job(),disabled:false,authorized:true,
    scope:[target],restoreId:'f'.repeat(24),onRestoreId(){},onStart(){},onCancel(){},onRestore(){},onResume(){},onParent(){}}));
  for(const text of ['自动修复提取问题','需要人工核对或补充','费用未知','尚未确认需求','返回原父草案','读取历史'])assert.ok(html.includes(text),text);
});

test('work items separate edit authority, impact, host progress and incomplete attempts',()=>{
  const j=job();j.budget.host_model_calls=0;
  j.work_plan={required_additional_targets:['behavior_constraints/R/receive_fields'],items:[{
    work_id:'one',selected_target:target,status:'scope_incomplete',category:'content',
    read_set:['transcripts/T'],write_set:[target],impact_set:['security_intents/G'],
    allowed_operators:['replace_reference'],missing_authorization:['behavior_constraints/R/receive_fields'],
    unavailable_targets:[],recovery:'authorize_listed_fields_or_use_explicit_revision',source_evidence:[],remaining_obligations:[]}]};
  j.completion_records={one:{selected_target:target,status:'metadata_progress',remaining_obligations:[]}};
  j.rounds=[{round_index:1,targets:[target],outcome:'incomplete_transaction',phase:'host_operator'}];
  const html=renderToStaticMarkup(createElement(panel.RequirementAutoRepair,{job:j,disabled:false,authorized:true,
    scope:[target],restoreId:'',onRestoreId(){},onStart(){},onCancel(){},onRestore(){},onResume(){},onParent(){}}));
  for(const text of ['读取依据','不授予修改权限','缺少授权','本轮不调用模型','原语义阻断仍保留','不会替换当前有效草案'])
    assert.ok(html.includes(text),text);
});

test('old work-item projections remain readable without new execution authority',()=>{
  const j=job();j.policy_version='sylph-tr.requirement-auto-repair/3.0';j.read_only=true;
  j.work_plan={required_additional_targets:[],items:[{work_id:'legacy',targets:[target],status:'scoped'}]};
  const html=renderToStaticMarkup(createElement(panel.RequirementAutoRepair,{job:j,disabled:false,authorized:true,
    scope:[target],restoreId:'',onRestoreId(){},onStart(){},onCancel(){},onRestore(){},onResume(){},onParent(){}}));
  assert.ok(html.includes('历史工作项缺少当前依赖合同'));
  assert.throws(()=>lib.requirementRepairResumeRequest(j,draft(),true));
});

function actualCallback(name,env){
  const source=readFileSync(fileURLToPath(new URL('../app/components/ProtocolRequirementReview.tsx',import.meta.url)),'utf8');
  const ast=ts.createSourceFile('review.tsx',source,ts.ScriptTarget.ES2022,true,ts.ScriptKind.TSX);let body;
  function visit(n){if(ts.isFunctionDeclaration(n)&&n.name?.text===name)body=n.getText(ast);ts.forEachChild(n,visit);}visit(ast);
  assert.ok(body,'actual callback exists');
  const js=ts.transpileModule(body+`\nreturn ${name};`,{compilerOptions:{target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.None}}).outputText;
  return new Function(...Object.keys(env),js)(...Object.values(env));
}
for(const late of [false,true])test('actual orchestration submits once and controls late publication '+late,async()=>{
  const d=draft(),j=job(d),calls=[],displayed=[],saved=[];let release;
  const pending=new Promise(resolve=>{release=resolve;});
  j.current_clarification_id='1'.repeat(24);j.current_draft_sha256='2'.repeat(64);
  const child={...d,clarification_id:j.current_clarification_id,draft_sha256:j.current_draft_sha256};
  const gate=new review.ReviewRequestGate();
  const env={...lib,...review,draft:d,ensureSaved:()=>true,requestSerial:{current:gate},alive:{current:true},
    onInvalidate(){},setBusy(){},setError(){},setConfirmed(){},setAuthorize(){},setRepairJob(){},setRepairRestoreId(){},
    extractionPollController:{current:null},correctionTargets:[target],authorize:true,source:options.source,protocolId:options.protocolId,
    taskMode:options.taskMode,provider:options.provider,model:options.model,reasoning:'low',repairJob:null,repairRestoreId:'',
    window:{localStorage:{setItem:(...args)=>saved.push(args)}},
    api:{baseUrl:'local',startRequirementAutoRepair:async body=>{calls.push(body);await pending;return j;},
      waitRequirementAutoRepair:async()=>j,getRequirementClarification:async()=>child},remember:async()=>{},display:x=>displayed.push(x)};
  const run=actualCallback('runAutoRepair',env),limits={max_rounds:2,max_model_calls:3,max_wall_seconds:60};
  const first=run(limits);await run(limits);assert.equal(calls.length,1);assert.equal(saved[0][1],calls[0].request_id);
  if(late)gate.invalidate();release();await first;
  assert.equal(displayed.length,late?0:1);assert.equal(calls[0].confirm_model_calls,true);
});
test('actual cancel callback targets the current task and displays its durable status',async()=>{
  const j=job(),calls=[],seen=[];const cancelled={...j,status:'cancelled',stop_reason:'cancelled'};
  const run=actualCallback('cancelAutoRepair',{repairJob:j,alive:{current:true},setRepairJob:x=>seen.push(x),setError(){},
    api:{cancelRequirementAutoRepair:async id=>{calls.push(id);return cancelled;}}});
  await run();assert.deepEqual(calls,[j.clarification_id]);assert.equal(seen[0].status,'cancelled');
});
test('recovery locators separate identical prose under different protocol IDs and task modes',()=>{
  const a=lib.repairRecoveryKey('local','same-source','ProtocolA','model_existing');
  assert.notEqual(a,lib.repairRecoveryKey('local','same-source','ProtocolB','model_existing'));
  assert.notEqual(a,lib.repairRecoveryKey('local','same-source','ProtocolA','synthesize_new'));
});
