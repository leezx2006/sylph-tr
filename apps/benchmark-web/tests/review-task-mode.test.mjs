import test from 'node:test';
import assert from 'node:assert/strict';
import * as r from '../app/lib/structuredRequirementClarification.ts';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {fileURLToPath} from 'node:url';
import {loadSource} from './helpers/render-source.mjs';
const source='Existing signature protocol';
function parent(mode='model_existing') {return {schema_version:'sylph-tr.requirement-clarification/1.0',
 review_kind:'protocol_requirement_outline',review_version:r.structuredReviewVersion,
 clarification_id:'a'.repeat(24),draft_sha256:'b'.repeat(64),status:'extraction_invalid',
 input:{natural_language:source,protocol_id:'Example',task_mode:mode},
 correction_fields:[{target:'states',operation:'append_rows'}]};}

test('selected mode reaches extraction; no selection never invokes a default',()=>{
 const opts={source,protocolId:'Example',provider:'deepseek',model:'fixture',reasoning:'low',authorize:true};
 for (const taskMode of ['model_existing','synthesize_new'])
   assert.equal(r.requirementExtractionRequest({...opts,taskMode}).task_mode,taskMode);
 assert.throws(()=>r.requirementExtractionRequest({...opts,taskMode:''}));
});
test('existing-mode correction stays existing and cross-mode correction is rejected',()=>{
 const opts={source,protocolId:'Example',provider:'deepseek',model:'fixture',reasoning:'low',authorize:true,taskMode:'model_existing'};
 assert.equal(r.requirementCorrectionRequest(parent(),['states'],opts).task_mode,'model_existing');
 assert.throws(()=>r.requirementCorrectionRequest(parent(),['states'],{...opts,taskMode:'synthesize_new'}));
});
test('confirmed existing review overrides design defaults and preserves its document contract',()=>{
 const contract={source:{sha256:'s'},obligations:[{id:'fixed-structure'}]};
 const record={...parent(), status:'resolved_requires_fidelity_review',original_source:source,
  generation_input:{natural_language:source,protocol_id:'Example',task_mode:'model_existing',
   document_contract:contract,requirement_environment:{messages:[{id:'Response',fields:['transcript','signature']}]},
   signature_goal:null,signature_goal_mode:false,executable_operator_mode:false,
   operator_cegis_enabled:false,synthesis_constraints:{},fixed_semantic_action_plan:null}};
 // The console puts confirmed input after UI defaults; exercise that exact
 // transport composition, not a source-code string assertion.
 const payload={executable_operator_mode:true,signature_goal_mode:true,
  ...r.clarifiedWorkflowInput(record,source,'')};
 assert.equal(payload.task_mode,'model_existing');
 assert.equal(payload.executable_operator_mode,false);
 assert.equal(payload.signature_goal_mode,false);
 assert.equal(payload.operator_cegis_enabled,false);
 assert.equal(payload.fixed_semantic_action_plan,null);
 assert.deepEqual(payload.document_contract,contract);
 assert.deepEqual(payload.requirement_environment.messages[0].fields,['transcript','signature']);
 assert.equal(payload.clarification_id,record.clarification_id);
 assert.throws(()=>r.clarifiedWorkflowInput(record,source+' changed',''));
});
test('restoration pointers are separated by mode and restored mode is verified',async()=>{
 const data=new Map(); const store={getItem:k=>data.get(k)??null,setItem:(k,v)=>data.set(k,v)};
 const records=new Map();
 for(const mode of ['model_existing','synthesize_new']) {
  const p=parent(mode); if(mode==='synthesize_new') p.clarification_id='c'.repeat(24);
  records.set(p.clarification_id,p);
  assert.equal(await r.rememberRequirementReview(store,'api',p),true);
 }
 assert.equal(data.size,2);
 const api={baseUrl:'api',getRequirementClarification:async id=>records.get(id)};
 for(const mode of ['model_existing','synthesize_new'])
  assert.equal((await r.restoreRequirementReview(store,api,source,'Example',mode)).input.task_mode,mode);
 assert.throws(()=>r.assertRequirementReviewBinding(parent(),source,'Example','synthesize_new'));
});
test('real page requires a mode choice before extraction and provides both modes',()=>{
 const m=loadSource(fileURLToPath(new URL('../app/components/SemanticPlanRequirementReview.tsx',import.meta.url)));
 const html=renderToStaticMarkup(createElement(m.ProtocolRequirementReview,{api:{baseUrl:'api'},source,
  protocolId:'Example',provider:'deepseek',model:'fixture',reasoning:'low',disabled:false,onApply:()=>{},onInvalidate:()=>{}}));
 assert.match(html,/<select[^>]*aria-label="任务模式"/);
 assert.match(html,/<option value="" selected="">/);
 assert.match(html,/<option value="model_existing">/);
 assert.match(html,/<option value="synthesize_new">/);
 assert.match(html,/<button[^>]*disabled=""[^>]*>1\. 提取六类需求草案/);
});
