import test from 'node:test';
import assert from 'node:assert/strict';
import {fileURLToPath} from 'node:url';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {loadSource} from './helpers/render-source.mjs';
import * as review from '../app/lib/structuredRequirementClarification.ts';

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
  const mod=loadSource(fileURLToPath(new URL('../app/components/SemanticPlanRequirementReview.tsx',import.meta.url)));
  const html=renderToStaticMarkup(createElement(mod.RequirementReviewStatus,{draft}));
  assert.match(html,/12 个对象/);
  assert.match(html,/1 个直接错误/);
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
