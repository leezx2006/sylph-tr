import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {loadSource} from './helpers/render-source.mjs';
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
