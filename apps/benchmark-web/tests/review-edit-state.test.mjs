import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {loadSource} from './helpers/render-source.mjs';
import {graphFixture} from './helpers/review-graph.mjs';
const path=fileURLToPath(new URL('../app/lib/reviewEditState.ts',import.meta.url));
const mod=existsSync(path)?loadSource(path):{};
const saved={status:'needs_outline_confirmation',ready_to_resolve:true};

test('typing JSON immediately blocks confirmation, including invalid or empty text',()=>{
  assert.equal(typeof mod.reduceReviewEdits,'function');
  for(const text of ['["new"]','[','']) {
    const state=mod.reduceReviewEdits({buffers:{},edits:{}},{type:'buffer',target:'a/fields',text});
    assert.equal(mod.reviewEditingStatus(state,saved).phase,'editing');
    assert.equal(mod.reviewEditingStatus(state,saved).bufferCount,1);
    assert.throws(()=>mod.requireSavedReviewEdits(state),/保存|应用/);
  }
});
test('applying a field stages the exact value but does not mark it saved',()=>{
  assert.equal(typeof mod.reduceReviewEdits,'function');
  let state={buffers:{'a/fields':'["new"]'},edits:{}};
  state=mod.reduceReviewEdits(state,{type:'stage',target:'a/fields',value:['new'],original:['old']});
  assert.deepEqual(state,{buffers:{},edits:{'a/fields':['new']}});
  assert.equal(mod.reviewEditingStatus(state,saved).phase,'pending_save');
  assert.throws(()=>mod.requireSavedReviewEdits(state),/保存/);
});
test('staging original value cancels that change without discarding other edits',()=>{
  assert.equal(typeof mod.reduceReviewEdits,'function');
  const state=mod.reduceReviewEdits({buffers:{x:'["old"]',y:'['},edits:{x:['new'],z:2}},
    {type:'stage',target:'x',value:['old'],original:['old']});
  assert.deepEqual(state,{buffers:{y:'['},edits:{z:2}});
});
test('server saved and confirmed are distinct; edits always take precedence',()=>{
  assert.equal(typeof mod.reviewEditingStatus,'function');
  const state={buffers:{},edits:{}};
  assert.equal(mod.reviewEditingStatus(state,saved).phase,'saved');
  assert.doesNotThrow(()=>mod.requireSavedReviewEdits(state));
  assert.equal(mod.reviewEditingStatus(state,{status:'resolved_requires_fidelity_review'}).phase,'confirmed');
  assert.equal(mod.reviewEditingStatus(state,{status:'resolved_requires_fidelity_review',failed_patch:{}}).phase,'saved');
  assert.equal(mod.reviewEditingStatus({buffers:{},edits:{x:1}},{status:'resolved_requires_fidelity_review'}).phase,'pending_save');
});

const fields=loadSource(fileURLToPath(new URL('../app/components/StructuredRequirementFields.tsx',import.meta.url)));
function elements(node) {
  if (!node || typeof node!=='object') return [];
  return [node,...[node.props?.children].flat(Infinity).flatMap(elements)];
}
test('real JSON field forwards raw input immediately and applies its displayed value',()=>{
  let state={buffers:{},edits:{}};
  const field={target:'a/fields',value:['old'],format:'json',allowed_values:null};
  const render=()=>fields.RequirementReviewField({field,value:state.edits['a/fields']??field.value,buffer:state.buffers['a/fields'],disabled:false,
    onBufferChange:text=>{state=mod.reduceReviewEdits(state,{type:'buffer',target:field.target,text});},
    onChange:value=>{state=mod.reduceReviewEdits(state,{type:'stage',target:field.target,value,original:field.value});}});
  elements(render()).find(n=>n.type==='textarea').props.onChange({target:{value:'["new"]'}});
  assert.equal(mod.reviewEditingStatus(state,saved).phase,'editing');
  const apply=elements(render()).find(n=>n.type==='button');
  assert.equal(apply.props.disabled,false);
  apply.props.onClick();
  assert.deepEqual(state.edits,{'a/fields':['new']});
  assert.equal(mod.reviewEditingStatus(state,saved).phase,'pending_save');
});
test('invalid JSON cannot apply even via handler; explicit undo restores staged value',()=>{
  let applied=false,cleared=false;
  const tree=fields.RequirementReviewField({field:{target:'a/fields',format:'json'},value:['staged'],buffer:'[',disabled:false,
    onChange:()=>{applied=true;},onBufferChange:text=>{cleared=text===null;}});
  const buttons=elements(tree).filter(n=>n.type==='button');
  assert.equal(buttons[0].props.disabled,true);
  buttons[0].props.onClick();
  assert.equal(applied,false);
  buttons[1].props.onClick();
  assert.equal(cleared,true);
});

function recoveryFixture() {
  return {clarification_id:'a'.repeat(24),draft_sha256:'b'.repeat(64),source_sha256:'c'.repeat(64),semantic_plan_sha256:'d'.repeat(64),
    review_version:'sylph-tr.structured-requirement-review/1.0',status:'needs_outline_confirmation',
    correction_fields:[{target:'messages/m/fields',operation:'replace'}],issues:[]};
}
test('recovery is bound to backend, record, draft and source and grants no confirmation',()=>{
  const data=new Map(),storage={getItem:k=>data.get(k),setItem:(k,v)=>data.set(k,v),removeItem:k=>data.delete(k)};
  const draft=recoveryFixture();
  const input={editState:{buffers:{'messages/m/fields':'['},edits:{}},sourceQuote:'source',supplement:'',issueReasons:{},confirmed:true,accepted:true};
  assert.equal(mod.storeReviewInput(storage,'api',draft,input),true);
  const restored=mod.restoreReviewInput(storage,'api',draft);
  assert.equal(restored.editState.buffers['messages/m/fields'],'[');assert.equal(restored.confirmed,undefined);assert.equal(restored.accepted,undefined);
  assert.equal(mod.restoreReviewInput(storage,'other-api',draft),null);
  assert.equal(mod.restoreReviewInput(storage,'api',{...draft,draft_sha256:'e'.repeat(64)}),null);
  assert.throws(()=>mod.requireSavedReviewEdits(restored.editState));
  mod.clearReviewInput(storage,'api',draft);assert.equal(mod.restoreReviewInput(storage,'api',draft),null);
});
test('corrupt, out of scope and confirmed-draft recovery data cannot restore editable authority',()=>{
  const draft=recoveryFixture();
  const values=['{',JSON.stringify({editState:{buffers:{},edits:{'forbidden/field':1}},sourceQuote:'',supplement:'',issueReasons:{}})];
  for(const raw of values) assert.equal(mod.restoreReviewInput({getItem:()=>raw},'api',draft),null);
  assert.equal(mod.storeReviewInput({setItem:()=>{throw Error('quota');}},'api',draft,{}),false);
});
test('dependency prompts use only matching source and plan context and stay conservative',()=>{
  const original=recoveryFixture();
  const draft={...original,...graphFixture(original.source_sha256,original.semantic_plan_sha256)};
  const issue={target:'messages/m',relation_context:{binding:draft.relation_analysis.binding,
    focus:['messages/m'],backward_inputs:[],forward_impact:['security_intents/g'],complete:true}};
  const state={buffers:{'messages/m/fields':'['},edits:{}};
  const result=mod.reviewDependencyImpact(state,{...draft,issues:[issue]});
  assert.deepEqual(result.impacts,['security_intents/g']);assert.equal(result.checks.length,4);
  assert.deepEqual(mod.reviewDependencyImpact(state,{...draft,issues:[{...issue,relation_context:{...issue.relation_context,binding:{source_sha256:'stale'}}}]}).impacts,[]);
});
