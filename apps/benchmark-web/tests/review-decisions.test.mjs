import test from 'node:test';
import assert from 'node:assert/strict';
import {fileURLToPath} from 'node:url';
import {writeFileSync} from 'node:fs';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {loadSource} from './helpers/render-source.mjs';
import * as review from '../app/lib/requirementClarification.ts';

const target = 'security_intents/Goal/kind';
const question = {target, kind:'needs_clarification', question:'Which strength?', code:'review.model_question', issue_id:'q1', authority:'model_proposal', blocking:true};
const overlap = {...question, issue_id:undefined, code:'review.unresolved_choice', source_issue_id:'q1', authority:'host_diagnostic', proposed_value:'injective_agreement', effective_value:null};
const relation = {...question, target:'security_intents/Goal/verified_ref', issue_id:undefined, code:'review.needs_clarification', authority:'host_diagnostic'};
const candidate = {verified_ref:'V', authentication_id:'Sig', verifier_role:'Alice', producer_role:'Bob', kind:'signature', message_ref:'Payload',
  state_ids:['Pending'], binding_fields:['nonce'], status:'needs_clarification', reasons:['目标参与者与会话尚待用户明确'], label:'Alice 验证 Bob 的签名；内容：nonce'};
const draft = () => ({schema_version:'sylph-tr.requirement-clarification/1.0', review_version:review.structuredReviewVersion,
  review_kind:'protocol_requirement_outline', clarification_id:'a'.repeat(24), draft_sha256:'b'.repeat(64), status:'needs_outline_confirmation', ready_to_resolve:true,
  accepted:false, semantic_fidelity_passed:false, input:{natural_language:'Public protocol.',protocol_id:'Demo',task_mode:'model_existing'},
  semantic_plan:{roles:[{role_id:'Alice'},{role_id:'Bob'}], transcripts:[{transcript_id:'Payload'}],states:[{state_id:'Pending', owner:'Alice', fields:['nonce']}]},
  sections:{goals:{rows:[{id:'security_intents/Goal',value:{kind:'injective_agreement',verified_ref:null}}]}},
  editable_fields:[{target,value:'injective_agreement',effective_value:null,proposed_value:'injective_agreement',section:'goals',format:'scalar'},
    {target:relation.target,value:null,section:'goals',format:'scalar',allowed_values:['V']}],
  correction_fields:[target,relation.target].map(target=>({target,operation:'replace'})),
  issues:[question,overlap,relation], review_items:[
    {item_id:'one',target,issue_id:'q1',control:'authentication_strength',question:'认证强度待确认',proposal:'injective_agreement',effective_value:null,diagnostics:[question,overlap],options:['noninjective_agreement','injective_agreement']},
    {item_id:'two',target:relation.target,control:'verification_relation',question:'这个认证目标依赖哪一次验证成功？',diagnostics:[relation],candidates:[candidate]}]});

test('actual category renderer shows two handling items and three raw diagnostics, without effective proposal',()=>{
  const mod=loadSource(fileURLToPath(new URL('../app/components/StructuredRequirementFields.tsx',import.meta.url)));
  const html=renderToStaticMarkup(createElement(mod.StructuredRequirementFields,{draft:draft(),edits:{},buffers:{},disabled:false,onChange(){},onBufferChange(){}}));
  if(process.env.REVIEW_RENDER_EVIDENCE)writeFileSync(process.env.REVIEW_RENDER_EVIDENCE,html);
  assert.match(html,/2 项待处理/);
  assert.match(html,/3 条原始诊断/);
  assert.doesNotMatch(html,/<(?:option|input)[^>]*(?:selected|value="injective_agreement")/);
});

test('explicit choice serializes a single bound patch plus answer, no model authorization',()=>{
  assert.equal(typeof review.requirementChoiceRequest,'function');
  const d=draft();
  const wire=review.requirementChoiceRequest(d,d.review_items[0],'noninjective_agreement','我明确选择参与对应。');
  assert.equal(wire.intent,'patch_structured_review');
  assert.equal(wire.draft_sha256,d.draft_sha256);
  assert.deepEqual(wire.patches,[{target,value:'noninjective_agreement',source_quotes:[],supplement_quotes:['我明确选择参与对应。']}]);
  assert.equal(wire.issue_decisions[0].issue_id,'q1');
  assert.equal(wire.confirm_model_calls,undefined);
  assert.throws(()=>review.requirementChoiceRequest(d,{...d.review_items[0],item_id:'foreign'},'injective_agreement','answer'));
  assert.throws(()=>review.requirementChoiceRequest(d,d.review_items[0],'','answer'));
});

test('actual decision controls show semantic labels and no preselected strength',()=>{
  const mod=loadSource(fileURLToPath(new URL('../app/components/ProtocolRequirementReview.tsx',import.meta.url)));
  assert.equal(typeof mod.RequirementDecisionControls,'function');
  const html=renderToStaticMarkup(createElement(mod.RequirementDecisionControls,{draft:draft(),disabled:false,onSubmit(){}}));
  assert.match(html,/参与对应/); assert.match(html,/一一对应/);
  assert.match(html,/Alice 验证 Bob/);
  assert.match(html,/目标验证方/); assert.match(html,/目标被认证方/);
  assert.match(html,/disabled=""/);
  assert.doesNotMatch(html,/<option[^>]*value="(?:injective_agreement|noninjective_agreement)"[^>]*selected/);
});

test('whole-draft confirmation cannot bypass pending decision controls',()=>{
  assert.throws(()=>review.structuredReviewResponse(draft(),{},true,'Public protocol.'),/事项|确认/);
});

test('verification choice sends separately stated context and rejects a mismatched subject',()=>{
  const d=draft();d.review_items[1].candidates[0]={...candidate,structurally_compatible:true};
  const context={verifier_role:'Alice',producer_role:'Bob',kind:'signature',message_ref:'Payload',state_id:'Pending'};
  const wire=review.requirementChoiceRequest(d,d.review_items[1],'V','我的目标是 Alice 验证 Bob 的签名。',context);
  assert.deepEqual(wire.issue_decisions[0].relation_context,context);
  assert.equal(wire.patches.length,1);assert.equal(wire.patches[0].target,relation.target);
  assert.throws(()=>review.requirementChoiceRequest(d,d.review_items[1],'V','answer',{...context,producer_role:'Alice'}));
});

test('same-value user reconfirmation remains available while generic and model field edits stay locked',()=>{
  const d=draft();
  const context={verifier_role:'Alice',producer_role:'Bob',kind:'signature',message_ref:'Payload',state_id:'Pending'};
  const item=d.review_items[1];
  item.candidates=[{...candidate,structurally_compatible:true}];
  item.diagnostics=[{...relation,code:'review.choice_dependency_changed'}];
  d.editable_fields.find(f=>f.target===relation.target).value='V';
  d.correction_fields=[];
  assert.throws(()=>review.requirementLocalPatchRequest(d,{[relation.target]:'V'},d.input.natural_language,'Demo','','new answer','model_existing'));
  const wire=review.requirementChoiceRequest(d,item,'V','I explicitly reconfirm the current relation.',context);
  assert.equal(wire.draft_sha256,d.draft_sha256);
  assert.equal(wire.issue_decisions[0].decision,'confirm_choice');
  assert.deepEqual(wire.patches,[{target:relation.target,value:'V',source_quotes:[],supplement_quotes:['I explicitly reconfirm the current relation.']}]);
  assert.equal(wire.confirm_model_calls,undefined);
  assert.throws(()=>review.requirementChoiceRequest({...d,status:'resolved_requires_fidelity_review'},item,'V','answer',context));
  item.diagnostics=[relation];
  assert.throws(()=>review.requirementChoiceRequest(d,item,'V','answer',context));
});
