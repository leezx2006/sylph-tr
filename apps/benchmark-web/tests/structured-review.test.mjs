import test from 'node:test';
import assert from 'node:assert/strict';
import {fileURLToPath} from 'node:url';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {loadSource} from './helpers/render-source.mjs';
import * as review from '../app/lib/structuredRequirementClarification.ts';

const draft = () => ({schema_version: 'sylph-tr.requirement-clarification/1.0',
  review_kind: 'protocol_requirement_outline', review_version: 'sylph-tr.structured-requirement-review/1.0',
  clarification_id: 'a'.repeat(24), draft_sha256: 'b'.repeat(64), status: 'needs_outline_confirmation', ready_to_resolve: true,
  input: {natural_language: 'Bob creates a fresh nonce.', protocol_id: 'Demo', task_mode: 'synthesize_new'},
  semantic_plan: {base_values: [{value_id: 'nonce', source: 'fresh', source_role: 'Bob'}]},
  sections: {initial_trust: {rows: [{id: 'base_values/nonce', value: {source: 'fresh'}, source_spans: []}]}},
  editable_fields: [{target: 'base_values/nonce/source_role', value: 'Bob', before_sha256: 'c'.repeat(64), section: 'initial_trust', format: 'scalar', allowed_values: ['Alice', 'Bob']}],
  issues: []});

test('structured confirmation sends bounded field edits, not rewritten category text', () => {
  assert.equal(typeof review.structuredReviewResponse, 'function');
  const result = review.structuredReviewResponse(draft(), {'base_values/nonce/source_role': 'Alice'}, true, 'Bob creates a fresh nonce.');
  assert.deepEqual(result.patches, [{target: 'base_values/nonce/source_role', before_sha256: 'c'.repeat(64), value: 'Alice'}]);
  assert.equal(result.sections, undefined);
  assert.throws(() => review.structuredReviewResponse(draft(), {'roles/Alice/role_id': 'Bob'}, true, 'Bob creates a fresh nonce.'));
  assert.throws(() => review.structuredReviewResponse(draft(), {}, false, 'Bob creates a fresh nonce.'));
});

test('generation retains bound environment and disables a second signature goal extraction', () => {
  const record = {...draft(), status: 'resolved_requires_fidelity_review', original_source: 'Bob creates a fresh nonce.',
    generation_input: {natural_language: 'Bob creates a fresh nonce.', protocol_id: 'Demo', task_mode: 'synthesize_new', document_contract: null,
      requirement_environment: {protocol_id: 'Demo', roles: [{id: 'Bob'}]}, signature_goal_mode: false, signature_goal: null, executable_operator_mode: true}};
  assert.equal(review.clarifiedWorkflowInput(record, record.original_source, '').signature_goal_mode, false);
  assert.throws(() => review.clarifiedWorkflowInput({...record, status: 'needs_clarification'}, record.original_source, ''));
  assert.throws(() => review.clarifiedWorkflowInput({...record, review_version: undefined}, record.original_source, ''), /历史|重新/);
});

test('real editor presents stable fields and unknown choices without six unknown checkboxes', () => {
  const mod = loadSource(fileURLToPath(new URL('../app/components/StructuredRequirementFields.tsx', import.meta.url)));
  const html = renderToStaticMarkup(createElement(mod.StructuredRequirementFields, {draft: draft(), edits: {}, disabled: false, onChange(){}}));
  assert.match(html, /base_values\/nonce\/source_role/);
  assert.match(html, /Bob/);
  assert.match(html, /未知/);
  assert.doesNotMatch(html, /type="checkbox"/);
});

test('failed extraction is explained separately from user clarification and never presents an editable confirmation', () => {
  const mod = loadSource(fileURLToPath(new URL('../app/components/SemanticPlanRequirementReview.tsx', import.meta.url)));
  assert.equal(typeof mod.RequirementReviewStatus, 'function');
  const failed = {...draft(), status: 'extraction_invalid', ready_to_resolve: false,
    issues: [{target: 'roles/Alice', kind: 'extraction_invalid', question: 'missing source provenance', blocking: true}]};
  const html = renderToStaticMarkup(createElement(mod.RequirementReviewStatus, {draft: failed}));
  assert.match(html, /提取结果未通过校验/);
  assert.match(html, /尚未生成协议/);
  assert.match(html, /roles\/Alice/);
  const pending = renderToStaticMarkup(createElement(mod.RequirementReviewStatus, {draft: {...draft(),
    issues: [{target: 'trust', kind: 'needs_clarification', question: '密钥从哪里来？', blocking: true}]}}));
  assert.match(pending, /需要补充/);
  assert.doesNotMatch(pending, /提取结果未通过校验/);
});

test('completed failed review survives remount using only a pointer and a fresh server read', async () => {
  assert.equal(typeof review.rememberRequirementReview, 'function');
  const data = new Map();
  const storage = {getItem: k => data.get(k) ?? null, setItem: (k, v) => data.set(k, v)};
  const failed = {...draft(), status: 'extraction_invalid', ready_to_resolve: false};
  await review.rememberRequirementReview(storage, '/api/sylph', failed);
  assert.equal(data.size, 1);
  assert.deepEqual([...data.values()], ['a'.repeat(24)]);
  assert.ok(![...data.keys()].join('').includes('Bob'));
  let reads = 0;
  const api = {baseUrl: '/api/sylph', getRequirementClarification: async id => {
    assert.equal(id, 'a'.repeat(24)); reads++; return failed;
  }};
  const restored = await review.restoreRequirementReview(storage, api, failed.input.natural_language, 'Demo');
  assert.equal(restored.status, 'extraction_invalid');
  assert.equal(reads, 1);
  assert.equal(await review.restoreRequirementReview(storage, api, 'different source', 'Demo'), null);
  assert.equal(await review.restoreRequirementReview(storage, api, failed.input.natural_language, 'Other'), null);
  assert.equal(await review.restoreRequirementReview(storage, {...api, baseUrl: '/other'}, failed.input.natural_language, 'Demo'), null);
  assert.equal(reads, 1);
  await assert.rejects(() => review.restoreRequirementReview(storage, {...api, getRequirementClarification: async () =>
    ({...failed, input: {...failed.input, protocol_id: 'wrong'}})}, failed.input.natural_language, 'Demo'), /不属于/);
});

test('blocked browser storage and forged record pointer do not authorize anything', async () => {
  assert.equal(typeof review.restoreRequirementReview, 'function');
  const api = {baseUrl: '/api/sylph', getRequirementClarification: async () => {throw Error('must not fetch');}};
  assert.equal(await review.restoreRequirementReview({getItem: () => 'invalid-id'}, api, 'source', 'Demo'), null);
  assert.equal(await review.restoreRequirementReview({getItem: () => {throw Error('storage blocked');}}, api, 'source', 'Demo'), null);
  assert.equal(await review.rememberRequirementReview({setItem: () => {throw Error('storage blocked');}}, '/api/sylph', draft()), false);
});
