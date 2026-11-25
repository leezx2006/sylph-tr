import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {loadSource} from './helpers/render-source.mjs';
import {readFileSync} from 'node:fs';

const {loraCandidateInput}=loadSource(path.resolve('app/lib/loraCandidate.ts'));
const {LoraExecutionReport,LoraCandidateControl}=loadSource(path.resolve('app/components/LoraCandidate.tsx'));
const {SylphApi}=loadSource(path.resolve('app/lib/api.ts'));
const plan=JSON.parse(readFileSync('../../examples/lora-v7/request.json','utf8')).requirement_semantic_plan;
const options={maxNewTokens:2048,timeoutSeconds:900,maxRepairs:1};

test('compiler default preserves the current main chain without a model proposal',()=>{
  assert.deepEqual(loraCandidateInput('compiler',null,options,'signature_goal'),{candidate_generation:{provider:'compiler'}});
});
test('V7 preserves the explicit plan, separates provider selection and freezes redesign',()=>{
  const value=loraCandidateInput('v7_lora',plan,options,'derive');
  assert.equal(value.candidate_requirement_plan,plan);
  assert.equal(value.candidate_generation.provider,'v7_lora');
  assert.equal(value.operator_cegis_enabled,false);
  assert.equal('provider' in value,false);
  assert.equal('accepted' in value,false);
});
test('missing/legacy plans and incompatible input modes cannot start a model',()=>{
  for(const p of [null,{},[],{schema_version:'sylph-tr.requirement-semantic-plan/1.0'},{schema_version:'sylph-tr.requirement-semantic-plan/2.0'}])
    assert.throws(()=>loraCandidateInput('v7_lora',p,options,'derive'));
  for(const mode of ['frozen','signature_goal'])assert.throws(()=>loraCandidateInput('v7_lora',plan,options,mode));
});
test('budget errors are explicit and not silently coerced',()=>{
  for(const patch of [{maxNewTokens:0},{maxNewTokens:8193},{maxNewTokens:true},{maxNewTokens:NaN},
    {timeoutSeconds:901},{timeoutSeconds:'300'},{maxRepairs:2},{maxRepairs:-1}])
    assert.throws(()=>loraCandidateInput('v7_lora',plan,{...options,...patch},'import'));
});
test('rendered controls expose model readiness, bounds and the CPU research boundary',()=>{
  const html=renderToStaticMarkup(createElement(LoraCandidateControl,{api:{},provider:'v7_lora',onProvider(){},
    maxTokens:2048,onMaxTokens(){},maxRepairs:1,onMaxRepairs(){},onPlan(){},onAvailability(){},disabled:false}));
  assert.match(html,/V7 微调模型/);assert.match(html,/本机模型尚未就绪/);
  assert.match(html,/max="8192"/);assert.match(html,/文件清单可用不等于已完成推理或证明/);
  assert.match(html,/不会自动改写需求/);assert.match(html,/任务取消按钮/);
});
test('rendered failure and truncation records grant no strict success label',()=>{
  const html=renderToStaticMarkup(createElement(LoraExecutionReport,{value:{provider:'v7_lora',compiler_fallback_used:false,
    attempts:[{call_id:'1',task:'generation',status:'token_budget_exhausted',
      usage:{input_tokens:100,output_tokens:20,generation_seconds:4,hit_token_limit:true}},
      {call_id:'2',task:'repair',status:'cancelled'}]}}));
  assert.match(html,/生成 Adapter/);assert.match(html,/修复 Adapter/);assert.match(html,/已达到输出上限/);
  assert.match(html,/不授予严格成功资格/);assert.match(html,/尚未完成/);assert.doesNotMatch(html,/已通过|严格成功：是/);
});
test('API status lookup and main workflow transmit through the authenticated HTTP client',async()=>{
  const original=globalThis.fetch;globalThis.window=globalThis;
  const calls=[];
  globalThis.fetch=async(url,init)=>{calls.push({url,init});return new Response(JSON.stringify({runtime:{available_for_attempt:false}}),{status:200});};
  try{
    const api=new SylphApi('http://backend.test');const cancel=new AbortController();
    await api.getLoraStatus(cancel.signal);
    assert.match(calls[0].url,/\/api\/lora\/v7$/);
    const input=loraCandidateInput('v7_lora',plan,options,'derive');
    await api.startSemanticActionWorkflow(input);
    const body=JSON.parse(calls[1].init.body);
    assert.equal(body.workflow_kind,'semantic_action');assert.equal(body.candidate_generation.provider,'v7_lora');
    assert.equal(calls[1].init.headers['X-Sylph-TR-Client'],'benchmark-console');
  }finally{globalThis.fetch=original;}
});
