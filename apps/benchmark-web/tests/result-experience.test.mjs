import assert from 'node:assert/strict';
import test from 'node:test';
import {workflowResultExplanation} from '../app/lib/strictVerdict.ts';

const base = {schema_version:'sylph-tr.strict-verdict/1.0',status:'rejected',accepted:false,proof_status:'unknown',
  semantic_fidelity_passed:false,executability_proved:false,security_goal_proved:false,reason:'exact backend reason',scope:'exact backend scope'};
function explain(verdict={},state='failed') {return workflowResultExplanation({unified_verdict:{...base,...verdict}},state);}
test('timeout, unsupported, review and stale evidence have distinct next actions',()=>{
  for(const [patch,state,title,next] of [
    [{proof_status:'timeout'},'timeout',/超时/,/显式重试/],
    [{modeling_status:'unsupported',modeling_accepted:false,analysis_complete:false,attack_found:false},'failed',/不支持/,/保留原需求/],
    [{status:'awaiting_fidelity',proof_status:'verified',executability_proved:true,security_goal_proved:true},'awaiting_fidelity',/独立保真审核/,/独立审核者/],
    [{status:'needs_revalidation',executability_proved:true,security_goal_proved:true,semantic_fidelity_passed:true},'succeeded',/重验/,/历史记录需重新验证/],
  ]) {
    const result=explain(patch,state);assert.match(result.title,title);assert.match(result.nextStep,next);assert.equal(result.verdict.accepted,false);
    assert.equal(result.verdict.reason,'exact backend reason');assert.equal(result.verdict.scope,'exact backend scope');
  }
  assert.deepEqual(explain({status:'needs_revalidation',executability_proved:true}).confirmed,[]);
});
test('a faithful attack keeps modeling and safe protocol acceptance separate',()=>{
  const result=explain({proof_status:'falsified',semantic_fidelity_passed:true,executability_proved:true,
    modeling_status:'accepted_with_attack',modeling_accepted:true,analysis_complete:true,attack_found:true});
  assert.match(result.title,/忠实建模.*攻击/);assert.equal(result.verdict.accepted,false);
  assert.ok(result.missing.some(x=>x.includes('不能作为安全协议验收')));assert.match(result.nextStep,/显式授权的新合同与新候选/);
});
test('malformed or legacy green claims cannot enter a positive explanation',()=>{
  for(const value of [{accepted:true,security_goal_proved:true}, {unified_verdict:{...base,status:'accepted',accepted:true}},null]) {
    const result=workflowResultExplanation(value,'succeeded');assert.equal(result.verdict.accepted,false);assert.equal(result.confirmed.length,0);
  }
});
test('strict acceptance uses only a complete guarded server verdict',()=>{
  const result=explain({status:'accepted',accepted:true,proof_status:'verified',semantic_fidelity_passed:true,executability_proved:true,security_goal_proved:true},'succeeded');
  assert.equal(result.title,'严格验收通过');assert.deepEqual(result.missing,[]);assert.equal(result.confirmed.length,3);
});

test('an unregistered task explains the missing contract without promoting tool observations',()=>{
  const result=explain({status:'needs_revalidation',reason:'legacy_unverified or unregistered task; host contract required'},'awaiting_fidelity');
  assert.match(result.title,/缺少正式任务/);assert.match(result.nextStep,/受信任务/);
  assert.equal(result.verdict.accepted,false);assert.deepEqual(result.confirmed,[]);
});
