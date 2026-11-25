import test from 'node:test';
import assert from 'node:assert/strict';
import {fileURLToPath} from 'node:url';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {loadSource} from './helpers/render-source.mjs';
import * as review from '../app/lib/requirementClarification.ts';
import {graphFixture} from './helpers/review-graph.mjs';

const source = 'Bob signs Payload.';
const draft = {schema_version:'sylph-tr.requirement-clarification/1.0', review_kind:'protocol_requirement_outline',
  review_version:review.structuredReviewVersion, clarification_id:'a'.repeat(24), draft_sha256:'b'.repeat(64),
  status:'extraction_invalid', ready_to_resolve:false, accepted:false, semantic_fidelity_passed:false,
  input:{natural_language:source,protocol_id:'Demo',task_mode:'synthesize_new'},
  summary:{objects:12,direct_errors:1,unknowns:1,model_questions:2},
  correction_fields:[{target:'authentications/Sig/message_ref',operation:'replace',before_sha256:'c'.repeat(64)}],
  editable_fields:[{target:'authentications/Sig/message_ref',value:'Response',format:'scalar',section:'cryptography',allowed_values:['Payload']}],
  issues:[{target:'authentications/Sig/message_ref',path:'authentications/Sig/message_ref',kind:'extraction_invalid',
    authority:'host_diagnostic',question:'Response 是消息步骤',code:'review.reference_kind',blocking:true}],
  sections:{cryptography:{rows:[{id:'authentications/Sig',value:{message_ref:'Response'},status:'invalid'}]}}};

test('invalid draft can save a bound evidence-backed local patch without model authorization', () => {
  const body = review.requirementLocalPatchRequest(draft, {'authentications/Sig/message_ref':'Payload'},
    source, 'Demo', 'Bob signs Payload.', '');
  assert.equal(body.intent,'patch_structured_review');
  assert.equal(body.draft_sha256,'b'.repeat(64));
  assert.deepEqual(body.patches,[{target:'authentications/Sig/message_ref',value:'Payload',source_quotes:[source],supplement_quotes:[]}]);
  assert.equal(body.confirm_model_calls,undefined);
  assert.throws(()=>review.requirementLocalPatchRequest(draft, {'roles/Bob/role_id':'Mallory'},source,'Demo',source,''));
  assert.throws(()=>review.requirementLocalPatchRequest(draft, {'authentications/Sig/message_ref':'Payload'},source,'Demo','',''));
  assert.throws(()=>review.structuredReviewResponse(draft,{},true,source));
});

test('status shows factual partial counts instead of discarding usable content',()=>{
  const mod=loadSource(fileURLToPath(new URL('../app/components/ProtocolRequirementReview.tsx',import.meta.url)));
  const html=renderToStaticMarkup(createElement(mod.RequirementReviewStatus,{draft}));
  assert.match(html,/12 个对象/);
  assert.match(html,/1 个直接错误/);
});

test('recovery positions stay distinct from semantic identities and confirmation',()=>{
  const mod=loadSource(fileURLToPath(new URL('../app/components/ProtocolRequirementReview.tsx',import.meta.url)));
  const recovered={...draft,semantic_plan_sha256:'d'.repeat(64),
    recovery_projection:{policy_version:review.reviewRecoveryVersion,status:'partial_addressability',
      plan_sha256:'d'.repeat(64),locations:{'messages/Send':'/semantic_plan/messages/0'},
      blocked_fragments:[{path:'/semantic_plan/base_values/2',group:'base_values',reason:'ambiguous_identity',value_sha256:'e'.repeat(64)}],
      authority:'addressing_only_not_semantic_validation',grants_confirmation:false}};
  const html=renderToStaticMarkup(createElement(mod.RequirementRecoveryStatus,{draft:recovered}));
  assert.match(html,/身份重复，不能自动选择或合并/);
  assert.match(html,/仍阻断确认和生成/);
  assert.match(html,/不获得用户确认、独立保真或安全证明资格/);
  assert.equal(review.currentRecoveryProjection({...recovered,semantic_plan_sha256:'f'.repeat(64)}),undefined);
  assert.equal(review.currentRecoveryProjection({...recovered,status:'needs_revalidation'}),undefined);
  assert.throws(()=>review.structuredReviewResponse(recovered,{},true,source));
});

test('local editor shows field diagnosis and before-after diff without unlocking confirmation',()=>{
  const mod=loadSource(fileURLToPath(new URL('../app/components/StructuredRequirementFields.tsx',import.meta.url)));
  const html=renderToStaticMarkup(createElement(mod.StructuredRequirementFields,{draft,edits:{'authentications/Sig/message_ref':'Payload'},disabled:false,onChange(){}}));
  assert.match(html,/Response 是消息步骤/);
  assert.match(html,/修改前/);
  assert.match(html,/修改后/);
  assert.doesNotMatch(html,/确认并固定/);
});

test('request gate blocks duplicate actions and rejects old responses after source or restore changes',async()=>{
  const gate=new review.ReviewRequestGate();
  const first=gate.begin();
  assert.notEqual(first,null);
  assert.equal(gate.begin(),null);
  let deliver;
  const old=new Promise(resolve=>{deliver=resolve;}).then(()=>gate.isCurrent(first));
  gate.invalidate();
  const second=gate.begin();
  deliver();
  assert.equal(await old,false);
  assert.equal(gate.isCurrent(second),true);
  gate.finish(first); // obsolete completion cannot release the new request
  assert.equal(gate.begin(),null);
  gate.finish(second);
  assert.notEqual(gate.begin(),null);
});

test('finite notation shows unresolved mappings and unsupported semantics without proof claims',()=>{
  const graph = graphFixture('s','p');
  const binding = {...graph.relation_analysis.binding, relation_review_input_sha256:'current-evidence',
    diagnostic_policy_version:graph.diagnostic_policy_version};
  const current = {...draft,...graph, semantic_audit:{schema_version:'sylph-tr.requirement-semantic-audit/1.0',
    binding, plan_to_source:[],source_to_plan:[],coverage_complete:false,source_entailment_proved:false,
    grants_confirmation:false,grants_fidelity:false,finite_notation:{
      policy_version:'sylph-tr.repair-obligations/3.0',source_sha256:'s',plan_sha256:'p',
      coverage_complete:false,source_entailment_proved:false,grants_confirmation:false,
      plan_to_source:[{target:'messages/Transfer/fields',source_claim_id:null}],
      source_to_plan:[{claim_id:'c',source_span:{start:0,end:25,quote:'A -> B: senc(note,key)'},
        targets:[],unsupported_primitives:['symmetric_encryption']}]}}};
  const mod=loadSource(fileURLToPath(new URL('../app/components/StructuredRequirementFields.tsx',import.meta.url)));
  const html=renderToStaticMarkup(createElement(mod.RequirementNotationReview,{draft:current}));
  assert.match(html,/未定位也不等于原文未说明/);
  assert.match(html,/senc\(note,key\)/);
  assert.match(html,/不能替换原语/);
  assert.match(html,/不授予用户确认、独立保真或安全证明资格/);
  assert.equal(review.currentFiniteNotation({...current,semantic_plan_sha256:'changed'}),undefined);
  current.semantic_audit.finite_notation.policy_version='sylph-tr.repair-obligations/2.0';
  assert.equal(review.currentFiniteNotation(current),undefined);
});

test('absent required fields can be explicitly filled through the existing local editor',()=>{
  const target='authentications/Sig/message_ref';
  const absent={...draft,editable_fields:[],correction_fields:[{target,value:null,before_present:false,
    operation:'replace',section:'cryptography',format:'json',before_sha256:'missing'}]};
  const mod=loadSource(fileURLToPath(new URL('../app/components/StructuredRequirementFields.tsx',import.meta.url)));
  const html=renderToStaticMarkup(createElement(mod.StructuredRequirementFields,
    {draft:absent,edits:{},disabled:false,onChange(){}}));
  assert.match(html,/原提案未包含此字段/);
  assert.match(html,/不表示已选择 null 或默认值/);
  const body=review.requirementLocalPatchRequest(absent,{[target]:'Payload'},source,'Demo',source,'');
  assert.equal(body.patches[0].value,'Payload');
  assert.equal(body.patches[0].target,target);
  assert.equal(absent.editable_fields.length,0);
});
