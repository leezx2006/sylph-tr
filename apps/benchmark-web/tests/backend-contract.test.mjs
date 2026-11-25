import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {loadSource} from './helpers/render-source.mjs';

globalThis.window=globalThis;
const source=name=>path.resolve(import.meta.dirname,'../app',name);
const {SylphApi}=loadSource(source('lib/api.ts'));
const {buildWorkspace}=loadSource(source('lib/workflowWorkspace.ts'));
const {parseFidelityEnvelope,retrievalDeliveryLabel,workflowReasonLabel}=loadSource(source('lib/workflowContract.ts'));
const {RepairProgress}=loadSource(source('components/RepairProgress.tsx'));
const {WorkflowWorkspace}=loadSource(source('components/WorkflowWorkspace.tsx'));
const {workflowResultExplanation}=loadSource(source('lib/strictVerdict.ts'));
const {GET:proxyGet}=await import('../app/api/sylph/[...path]/route.ts');

test('public export has a selectable fallback when an embedded browser cannot save downloads',()=>{
  const {PublicSummaryDownload}=loadSource(source('components/CompetitionEvidence.tsx'));
  const text=JSON.stringify({accepted:false,label:'</textarea><script>untrusted</script>'});
  const url='data:application/json;charset=utf-8,'+encodeURIComponent(text);
  const html=renderToStaticMarkup(createElement(PublicSummaryDownload,{url}));
  assert.match(html,/download="public-observation.json"/);
  assert.ok(html.includes(url));
  assert.match(html,/aria-label="公开状态摘要 JSON" readOnly=""/);
  assert.match(html,/复制报告文本/);
  assert.match(html,/&lt;\/textarea&gt;&lt;script&gt;untrusted&lt;\/script&gt;/);
  assert.ok(!html.includes('<script>'));
  assert.equal(renderToStaticMarkup(createElement(PublicSummaryDownload,{url:''})), '');
});

test('offline readiness retains explicit disabled state and renders its limited scope',async t=>{
  const report={schema_version:'2.5',status:'degraded',execution_mode:'offline_inspection',accepted:false,
    checks:{},capabilities:{direct_generation_providers:[]}};
  t.mock.method(globalThis,'fetch',async()=>Response.json(report,{status:503}));
  const value=await new SylphApi('/api/sylph').getHealth();
  assert.deepEqual(value,report);
  const {ConsoleModeNotice}=loadSource(source('components/ConsoleModeNotice.tsx'));
  const html=renderToStaticMarkup(createElement(ConsoleModeNotice,{mode:value.execution_mode}));
  assert.match(html,/离线展示模式/);
  assert.match(html,/文件回放不是现场推理/);
  assert.match(html,/不代表严格接受/);
  assert.equal(renderToStaticMarkup(createElement(ConsoleModeNotice,{})),'');
});

test('health preserves a genuine degraded report without manufacturing readiness',async t=>{
  const report={schema_version:'2.5',status:'degraded',checks:{sylph_tr:{ok:false,ready:false}},capabilities:{},error:'runtime_restart_required'};
  t.mock.method(globalThis,'fetch',async()=>Response.json(report,{status:503}));
  assert.deepEqual(await new SylphApi('/api/sylph').getHealth(),report);
});

test('plain 503 health error remains a typed failure with its original code and message',async t=>{
  let calls=0;
  t.mock.method(globalThis,'fetch',async()=>{calls++;return Response.json({error:'offline_ui_fixture',message:'后台暂不可用'},{status:503});});
  await assert.rejects(new SylphApi('/api/sylph').getHealth(),e=>e.status===503&&e.code==='offline_ui_fixture'&&e.message==='后台暂不可用');
  assert.equal(calls,1);
});

for(const payload of [null,[],{},
  {schema_version:'2.5',status:'future_status',checks:{},capabilities:{}},
  {schema_version:'2.5',status:'ok',checks:null,capabilities:{}},
  {schema_version:'2.5',status:'ok',checks:{},capabilities:[]},
])test(`malformed health report cannot become ready: ${JSON.stringify(payload)}`,async t=>{
  t.mock.method(globalThis,'fetch',async()=>Response.json(payload));
  await assert.rejects(new SylphApi('/api/sylph').getHealth(),e=>e.code==='invalid_health_response'&&e.status===200);
});

test('actual proxy missing server token is surfaced by the health client without retrying upstream',async t=>{
  for(const[key,value]of Object.entries({SYLPH_TR_PROXY_AUTH_MODE:'local',SYLPH_TR_BACKEND_URL:'http://127.0.0.1:8788',SYLPH_TR_CONSOLE_TOKEN:'',SYLPH_TR_CONSOLE_TOKEN_FILE:''})){
    const old=process.env[key];process.env[key]=value;t.after(()=>old===undefined?delete process.env[key]:process.env[key]=old);
  }
  let calls=0;
  t.mock.method(globalThis,'fetch',async url=>{
    calls++;assert.equal(url,'/api/sylph/api/health');
    return proxyGet(new Request('http://127.0.0.1:3000'+url),{params:Promise.resolve({path:['api','health']})});
  });
  await assert.rejects(new SylphApi('/api/sylph').getHealth(),e=>e.status===503&&e.code==='backend_token_unconfigured');
  assert.equal(calls,1,'missing server credential must not trigger an automatic retry or backend call');
});

test('unrecognized and paused execution states do not claim execution has ended',()=>{
  for(const state of ['unknown','future_status','idle','pausing','paused']){
    const value=workflowResultExplanation({accepted:true},state);
    assert.equal(value.verdict.accepted,false);assert.ok(!value.activity.includes('执行已结束'));
  }
});

test('pausing remains active until the actual paused receipt, with GET-only reads', async()=>{
  let reads=0;const updates=[];
  const result=await new SylphApi('/api/sylph').poll(async()=>({state:++reads===1?'pausing':'paused'}),{intervalMs:0,onUpdate:v=>updates.push(v.state)});
  assert.equal(reads,2);assert.deepEqual(updates,['pausing','paused']);assert.equal(result.state,'paused');
});

test('stopping a workflow read aborts its HTTP request without cancelling the backend',async t=>{
  const abort=new AbortController();let request;
  t.mock.method(globalThis,'fetch',async(url,init)=>{request={url,init};return new Promise((_,reject)=>init.signal.addEventListener('abort',()=>reject(new DOMException('aborted','AbortError')),{once:true}));});
  const pending=new SylphApi('/api/sylph').getSemanticActionWorkflow('a'.repeat(24),abort.signal);
  abort.abort();await assert.rejects(pending,e=>e.name==='AbortError');
  assert.equal(request.init.method,undefined);assert.ok(request.init.signal.aborted);
});

test('unknown retrieval delivery never falls through to completed or sent',()=>{
  for(const state of [undefined,null,'future_status','',{},'completed'])assert.match(retrievalDeliveryLabel(state),/未知.*未确认/);
  assert.match(retrievalDeliveryLabel('sent_to_provider'),/不代表模型采用/);
  assert.match(retrievalDeliveryLabel('binding_mismatch'),/不一致/);
});

test('known backend stop codes have precise Chinese labels while detailed blocking text is preserved',()=>{
  assert.equal(workflowReasonLabel('timeout'),'验证超时，尚无完整结论');
  assert.match(workflowReasonLabel('unsupported'),/尚不支持/);
  assert.equal(workflowReasonLabel('missing required proof L1 under fixed attacker assumptions'),'missing required proof L1 under fixed attacker assumptions');
});

test('missing model response stays unrecorded while public replay remains a collapsed audit control',()=>{
  const html=renderToStaticMarkup(createElement(WorkflowWorkspace,{workflow:{state:'completed',model_call_records:[{model_call_id:'wire-only'}]},initialPanel:'model_calls'}));
  assert.match(html,/响应结果未记录/);assert.ok(!html.includes('调用未成功'));
  assert.match(html,/<details class="workspace-observation"><summary>公开观察与回放（审计）/);
});

const packet='c'.repeat(64);
const delivery={delivery_state:'sent_to_provider',phase:'compile',model_calls:[{
  binding_status:'verified',phase:'compile',provider_called:true,status:'sent_to_provider',retrieval_context_bound:true,
  prepared_context_matches_actual:true,retrieval_packet_sha256:packet,delivered_ids:['op'],model_call_id:'wire-receipt',
}]};
const workflow={retrieval:{retrieval_sha256:packet,retrieved_atomic_operators:[{operator_id:'op',source_hash:'source'}]},retrieval_delivery:[delivery]};

test('current verified wire receipts bind the exact retrieval packet, without legacy call flags',()=>{
  assert.deepEqual(buildWorkspace(workflow).knowledge[0].calls,['wire-receipt']);
  for(const patch of [{binding_status:'mismatch'},{provider_called:false},{phase:'other'},{status:'request_attempted'},
    {retrieval_packet_sha256:'old'},{prepared_context_matches_actual:false},{retrieval_context_bound:false}]){
    const value=structuredClone(workflow);Object.assign(value.retrieval_delivery[0].model_calls[0],patch);
    assert.deepEqual(buildWorkspace(value).knowledge[0].calls,[],JSON.stringify(patch));
  }
});

test('negative public delivery overrides legacy success flags for the same IDs',()=>{
  for(const state of ['binding_mismatch','not_sent','request_attempted','future_status']){
    const value={...workflow,retrieval_delivery:[{...delivery,delivery_state:state}],model_call_records:[{call_id:'legacy',success:true,provider_called:true,retrieval_context_bound:true,specific_retrieval_in_prompt:true,selected_retrieval_ids:['op']}]};
    assert.deepEqual(buildWorkspace(value).knowledge[0].calls,[]);
  }
});

test('cross-layer-only repairs expose each level without promoting candidate commit or legacy acceptance',()=>{
  const value={accepted:true,cross_layer_feedback:[{candidate_committed:true,accepted:true,repair_levels:{template_applicable:true,delta_compliant:true,full_elaboration_succeeded:true,revalidation_completed:false,task_accepted:false}}]};
  assert.equal(buildWorkspace(value).repairs[0].key,'cross_layer_feedback');
  const html=renderToStaticMarkup(createElement(RepairProgress,{workflow:value}));
  for(const label of ['候选已推进','修复模板适用','改动符合约束','完整模型构建通过','重新验证完成','该次任务验收通过','未达到','历史或失效证据'])assert.ok(html.includes(label),label);
});

test('missing repair levels stay unknown despite legacy accepted=true',()=>{
  const html=renderToStaticMarkup(createElement(RepairProgress,{workflow:{cross_layer_feedback:[{candidate_committed:false,accepted:true}]}}));
  assert.match(html,/候选未推进/);assert.match(html,/未返回，待确认/);assert.ok(!html.includes('已达到'));
});

test('fidelity review validates the real envelope locally and never manufactures signed evidence',()=>{
  for(const value of ['{','null','[]','{}','{"evidence":{}}','{"review":[],"evidence":{}}'])assert.throws(()=>parseFidelityEnvelope(value));
  const source={review:{exact_binding:'provided-by-independent-reviewer'},evidence:{signature:'opaque'}};
  assert.deepEqual(parseFidelityEnvelope(JSON.stringify(source)),source);
});

test('model download verifies returned bytes against the backend transport checksum',async t=>{
  const bytes=new TextEncoder().encode('theory Signed\nbegin\nend');
  const sha=[...new Uint8Array(await crypto.subtle.digest('SHA-256',bytes))].map(b=>b.toString(16).padStart(2,'0')).join('');
  t.mock.method(globalThis,'fetch',async()=>new Response(bytes,{headers:{'X-Content-SHA256':sha}}));
  const result=await new SylphApi('/api/sylph').downloadWorkflowModel('a'.repeat(24));
  assert.equal(await result.blob.text(),'theory Signed\nbegin\nend');assert.equal(result.sha256,sha);
});

test('download rejects missing or changed checksums and preserves a real 409 error',async t=>{
  const api=new SylphApi('/api/sylph');
  for(const headers of [{},{'X-Content-SHA256':'0'.repeat(64)}]){
    t.mock.method(globalThis,'fetch',async()=>new Response('changed',{headers}));
    await assert.rejects(api.downloadWorkflowModel('a'.repeat(24)),e=>e.code==='download_integrity_error');
    t.mock.restoreAll();
  }
  t.mock.method(globalThis,'fetch',async()=>Response.json({error:'needs_revalidation',message:'Current evidence expired'},{status:409}));
  await assert.rejects(api.downloadWorkflowModel('a'.repeat(24)),e=>e.code==='needs_revalidation'&&e.status===409&&e.message==='Current evidence expired');
});

function downloadTransport(t, response) {
  const config={SYLPH_TR_PROXY_AUTH_MODE:'local',SYLPH_TR_CONSOLE_TOKEN:'offline-backend-token',
    SYLPH_TR_BACKEND_URL:'http://127.0.0.1:8788',SYLPH_TR_PROXY_TIMEOUT_MS:'180000'};
  for(const [key,value] of Object.entries(config)){
    const before=process.env[key];process.env[key]=value;
    t.after(()=>before===undefined?delete process.env[key]:process.env[key]=before);
  }
  const calls=[];let forwarded;
  t.mock.method(globalThis,'fetch',async(url,init)=>{
    calls.push(String(url));
    if(String(url).startsWith('/api/sylph/')){
      forwarded=await proxyGet(new Request('http://127.0.0.1:3000'+url,{signal:init.signal}),
      {params:Promise.resolve({path:['api','generation-workflows','a'.repeat(24),'model']})});
      return forwarded;
    }
    assert.equal(String(url),'http://127.0.0.1:8788/api/generation-workflows/'+ 'a'.repeat(24)+'/model');
    assert.equal(init.headers.get('authorization'),'Bearer offline-backend-token');
    return response;
  });
  return {calls,headers:()=>forwarded.headers};
}

test('actual same-origin proxy and API client preserve binary model bytes, checksum and download headers',async t=>{
  const bytes=new Uint8Array([0,10,255,128,65]);
  const sha=[...new Uint8Array(await crypto.subtle.digest('SHA-256',bytes))].map(b=>b.toString(16).padStart(2,'0')).join('');
  const transport=downloadTransport(t,new Response(bytes,{headers:{'Content-Type':'application/octet-stream',
    'X-Content-SHA256':sha,'Content-Disposition':'attachment; filename="current.spthy"'}}));
  const model=await new SylphApi('/api/sylph').downloadWorkflowModel('a'.repeat(24));
  assert.deepEqual(new Uint8Array(await model.blob.arrayBuffer()),bytes);
  assert.equal(transport.calls.length,2);assert.equal(transport.headers().get('X-Content-SHA256'),sha);
  assert.equal(transport.headers().get('Content-Disposition'),'attachment; filename="current.spthy"');
  assert.equal(transport.headers().get('Cache-Control'),'no-store');
});

test('actual proxy does not swallow the backend model-download revalidation error',async t=>{
  const transport=downloadTransport(t,Response.json({error:'needs_revalidation',message:'Exact proof report no longer authenticates'},{status:409}));
  await assert.rejects(new SylphApi('/api/sylph').downloadWorkflowModel('a'.repeat(24)),e=>e.status===409&&e.code==='needs_revalidation'&&e.message==='Exact proof report no longer authenticates');
  assert.equal(transport.calls.length,2);
});
