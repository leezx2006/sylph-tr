import assert from 'node:assert/strict';
import test from 'node:test';
import { workflowResultDisplay } from '../app/lib/strictVerdict.ts';
import path from 'node:path';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { loadSource } from './helpers/render-source.mjs';

function payload(change = {}) {
  return { unified_verdict: {
    schema_version: 'sylph-tr.strict-verdict/1.0', status: 'rejected', accepted: false,
    proof_status: 'falsified', semantic_fidelity_passed: true, executability_proved: true,
    security_goal_proved: false, reason: 'independent bound review', scope: 'fixed model',
    modeling_accepted: true, modeling_status: 'accepted_with_attack', analysis_complete: true,
    attack_found: true, ...change,
  } };
}

test('faithful vulnerable model is modeling success but never a security certificate', () => {
  const value = workflowResultDisplay(payload());
  assert.equal(value.modeling_accepted, true);
  assert.match(value.modeling_label, /建模.*攻击/);
  assert.equal(value.accepted, false);
});

test('an attack and timeout preserve attack without complete analysis or modeling acceptance', () => {
  const value = workflowResultDisplay(payload({modeling_accepted: false, modeling_status: 'analysis_incomplete', analysis_complete: false, proof_status: 'timeout'}));
  assert.equal(value.attack_found, true);
  assert.equal(value.analysis_complete, false);
  assert.equal(value.modeling_accepted, false);
});

test('missing or contradictory modeling evidence never uses legacy success', () => {
  for (const change of [{modeling_status: undefined}, {analysis_complete: false}, {semantic_fidelity_passed: false}, {executability_proved: false}]) {
    const raw = payload(change); raw.modeling_accepted = true;
    assert.equal(workflowResultDisplay(raw).modeling_accepted, false);
  }
  assert.equal(workflowResultDisplay({modeling_accepted: true}).modeling_accepted, false);
});

test('current result page separates faithful attack from certified download and redesign', () => {
  const { TaskStudio } = loadSource(path.resolve('app/components/TaskStudio.tsx'));
  const html = renderToStaticMarkup(createElement(TaskStudio, {
    lane: 'semantic_action', state: 'completed', setup: null, audit: null,
    workflow: {...payload(), workflow_id: 'reviewed-attack', state: 'completed'},
    onDownload() {},
  }));
  assert.match(html, /建模.*攻击/);
  assert.match(html, /显式授权的新合同与新候选/);
  assert.doesNotMatch(html, /下载已验收模型|停止运行/);
  assert.match(html, /查看验证记录/);
});
