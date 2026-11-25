import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import {readFileSync} from 'node:fs';
import {loadSource} from './helpers/render-source.mjs';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';

const evidence=loadSource(path.resolve('app/lib/competitionEvidence.ts'));

test('the actual current v3 requirement can select the V7 provider; v2 is blocked',()=>{
  const {loraCandidateInput}=loadSource(path.resolve('app/lib/loraCandidate.ts'));
  const current=JSON.parse(readFileSync('../../examples/lora-v7/request.json','utf8')).requirement_semantic_plan;
  const options={maxNewTokens:2048,timeoutSeconds:120,maxRepairs:0};
  assert.equal(loraCandidateInput('v7_lora',current,options,'derive').candidate_requirement_plan,current);
  assert.throws(()=>loraCandidateInput('v7_lora',{...current,schema_version:'sylph-tr.requirement-semantic-plan/2.0'},options,'derive'));
});

test('public export drops secrets, prompts, request bodies and raw errors',async()=>{
  const summary=evidence.publicObservation({state:'timeout',input:{natural_language:'PRIVATE-INPUT'},
    api_key:'SECRET',error:'PRIVATE-ERROR',model_call_records:[{prompt:'PRIVATE-PROMPT'}],accepted:true});
  const serialized=JSON.stringify(await evidence.observationEnvelope(summary));
  for(const secret of ['PRIVATE-INPUT','SECRET','PRIVATE-ERROR','PRIVATE-PROMPT'])assert.ok(!serialized.includes(secret));
  assert.equal(summary.accepted,false);assert.equal(summary.proof_authority,'none');
  assert.equal(summary.cases[0].execution_state,'timeout');
  assert.equal((await evidence.readObservationEnvelope(serialized)).cases[0].security,'not_recorded');
});

test('tampered, overlarge, malformed and rehashed green replay claims are rejected',async()=>{
  const original=evidence.publicObservation({state:'cancelled'});
  const envelope=await evidence.observationEnvelope(original);
  await assert.rejects(evidence.readObservationEnvelope(JSON.stringify({...envelope,payload:envelope.payload+' '})),/摘要/);
  await assert.rejects(evidence.readObservationEnvelope(' '.repeat(256001)));
  await assert.rejects(evidence.observationEnvelope({...original,accepted:true}));
  await assert.rejects(evidence.observationEnvelope({...original,api_key:'secret'}));
  const payload=JSON.stringify({...original,accepted:true});
  const hash=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(payload)))).map(v=>v.toString(16).padStart(2,'0')).join('');
  await assert.rejects(evidence.readObservationEnvelope(JSON.stringify({...envelope,payload,payload_sha256:hash})));
});

test('execution statuses stay distinct and rendered import is explicitly non-authoritative',()=>{
  const {CompetitionEvidence}=loadSource(path.resolve('app/components/CompetitionEvidence.tsx'));
  for(const state of ['queued','loading','running','cancelled','timeout','tool_error','falsified']) {
    const snapshot=evidence.publicObservation({execution_state:state});
    assert.equal(snapshot.cases[0].execution_state,state);assert.equal(snapshot.accepted,false);
  }
  const html=renderToStaticMarkup(createElement(CompetitionEvidence,{workflow:{execution_state:'timeout'}}));
  assert.match(html,/后端状态快照/);assert.match(html,/超时/);assert.match(html,/不授予证明或验收资格/);
  assert.match(html,/导入公开观察报告/);assert.doesNotMatch(html,/严格验收通过/);
});
