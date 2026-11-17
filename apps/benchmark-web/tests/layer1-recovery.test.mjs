import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import {loadSource} from './helpers/render-source.mjs';
import {componentHarness,nodes,textOf} from './helpers/component-handlers.mjs';
const {SylphApi}=loadSource(path.resolve('app/lib/api.ts'));
const id='a'.repeat(24);
const source='Alice signs the request.';
const working={schema_version:'sylph-tr.layer1-working-candidate/1.0',clarification_id:id,
  status:'working_candidate',draft_sha256:null,ready_to_resolve:false,
  input:{natural_language:source,protocol_id:'SignedRequest',task_mode:'synthesize_new',outline_format:'structured_v2_3'},
  inspection:{diagnostics:[{code:'reference.missing',path:'/structure/modules/cryptography/facts/0/fields/key'}]},
  revision_editor:{candidate:{structure:{objects:[]}},candidate_sha256:'b'.repeat(64),source_segments:[]}};

test('failed HTTP response retains its saved candidate identity',async()=>{
  const original=globalThis.fetch, win=globalThis.window;
  globalThis.window={setTimeout,clearTimeout};
  globalThis.fetch=async()=>new Response(JSON.stringify({error:'invalid_request',message:'Invalid key',
    clarification_id:id,candidate_url:'/api/requirement-clarifications/'+id}),{status:400});
  try{await assert.rejects(new SylphApi('http://test.invalid').prepareRequirementClarification({}),
    error=>error.clarification_id===id&&error.candidate_url.endsWith(id));}
  finally{globalThis.fetch=original;globalThis.window=win;}
});

async function restore(record){
  let applied=false;
  const h=componentHarness(path.resolve('app/components/ProtocolRequirementReview.tsx'),'ProtocolRequirementReview',{
    api:{getRequirementClarification:async()=>record},source,protocolId:'SignedRequest',provider:'deepseek',
    model:'test',reasoning:'low',disabled:false,onApply(){applied=true;},onInvalidate(){}});
  nodes(h.render()).find(n=>n.props?.['aria-label']==='需求审核记录 ID').props.onChange({target:{value:id}});
  nodes(h.render()).find(n=>n.type==='button'&&textOf(n)==='读取并核对原文').props.onClick();
  await new Promise(resolve=>setImmediate(resolve));
  return {tree:h.render(),applied};
}

test('working candidate is restorable, editable and never confirmable',async()=>{
  const {tree,applied}=await restore(working);
  assert(!nodes(tree).some(n=>n.props?.role==='alert'));
  assert(nodes(tree).some(n=>n.type==='button'&&textOf(n).includes('人工修订候选')));
  assert(textOf(tree).includes('reference.missing'));
  assert(!nodes(tree).some(n=>n.type==='button'&&textOf(n).includes('确认并固定需求')&&!n.props.disabled));
  assert.equal(applied,false);
});

test('working candidate from a different source remains rejected',async()=>{
  const {tree,applied}=await restore({...working,input:{...working.input,natural_language:'A different protocol.'}});
  assert(nodes(tree).some(n=>n.props?.role==='alert'&&textOf(n).includes('不属于当前原文')));
  assert.equal(applied,false);
});

test('async transport binds a client identity before waiting for completion',async()=>{
  const original=globalThis.fetch, win=globalThis.window;
  globalThis.window={setTimeout,clearTimeout};
  let submitted;
  globalThis.fetch=async(url,init)=>{submitted=JSON.parse(init.body);
    return new Response(JSON.stringify({clarification_id:id,status:'queued',ready_to_resolve:false}),{status:202});};
  try{const result=await new SylphApi('http://test.invalid').submitRequirementExtraction({natural_language:source},id);
    assert.equal(submitted.submission_id,id);
    assert.equal(submitted.execution_mode,'async');
    assert.equal(result.status,'queued');}
  finally{globalThis.fetch=original;globalThis.window=win;}
});

test('pending extraction restores as pending and cannot be confirmed',async()=>{
  const {tree,applied}=await restore({...working,schema_version:'sylph-tr.layer1-submission/1.0',
    review_kind:'protocol_requirement_outline',status:'running',revision_editor:undefined,execution:{status:'running'}});
  assert(!nodes(tree).some(n=>n.props?.role==='alert'));
  assert(!nodes(tree).some(n=>n.type==='button'&&textOf(n).includes('确认并固定需求')&&!n.props.disabled));
  assert(textOf(tree).includes('后台'));
  assert.equal(applied,false);
});
