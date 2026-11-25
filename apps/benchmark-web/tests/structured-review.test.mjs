import test from 'node:test';
import assert from 'node:assert/strict';
import {fileURLToPath} from 'node:url';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {loadSource} from './helpers/render-source.mjs';
import * as review from '../app/lib/requirementClarification.ts';

const draft = () => ({schema_version: 'sylph-tr.requirement-clarification/1.0',
  review_kind: 'protocol_requirement_outline', review_version: 'sylph-tr.structured-requirement-review/1.0',
  clarification_id: 'a'.repeat(24), draft_sha256: 'b'.repeat(64), status: 'needs_outline_confirmation', ready_to_resolve: true,
  input: {natural_language: 'Bob creates a fresh nonce.', protocol_id: 'Demo', task_mode: 'synthesize_new'},
  semantic_plan: {base_values: [{value_id: 'nonce', source: 'fresh', source_role: 'Bob'}]},
  sections: {initial_trust: {rows: [{id: 'base_values/nonce', value: {source: 'fresh'}, source_spans: []}]}},
  editable_fields: [{target: 'base_values/nonce/source_role', value: 'Bob', before_sha256: 'c'.repeat(64), section: 'initial_trust', format: 'scalar', allowed_values: ['Alice', 'Bob']}],
  issues: []});

test('unsupported semantics offer a support-boundary action without rewriting the source', () => {
  const mod = loadSource(fileURLToPath(new URL('../app/components/ProtocolRequirementReview.tsx', import.meta.url)));
  const current = {...draft(), status:'unsupported_semantics', ready_to_resolve:false,
    issues:[{target:'shared_keys/K1/instance_scope',kind:'unsupported_semantics',blocking:true,
      question:'Session initialization is outside the supported subset.',recovery:'review_support_boundary'}]};
  const html = renderToStaticMarkup(createElement(mod.RequirementReviewStatus,{draft:current}));
  assert.match(html,/保留原声明并核对支持边界/);
  assert.match(html,/请勿改写为其他行为以取得通过/);
  assert.match(html,/shared_keys\/K1\/instance_scope/);
});

test('authentication strength displays the independently declared goal subjects', () => {
  const mod = loadSource(fileURLToPath(new URL('../app/components/ProtocolRequirementReview.tsx', import.meta.url)));
  const current = {...draft(), semantic_plan: {
    roles: [{role_id:'Alice'},{role_id:'Bob'},{role_id:'Charlie'}],
    authentications: [{producer_role:'Charlie', verifier_role:'Bob'}],
    security_intents: [{goal_id:'Goal', claimant_role:'Alice',verifier_role:'Bob', session_ref:'SessionChallenge'}]},
    review_items: [{item_id:'q',target:'security_intents/Goal/kind',question:'认证强度',control:'authentication_strength',
      diagnostics:[],blocking:true,options:['injective_agreement','noninjective_agreement'],proposal:'injective_agreement'}]};
  const html = renderToStaticMarkup(createElement(mod.RequirementDecisionControls,{draft:current,disabled:false,onSubmit(){}}));
  assert.match(html,/Bob 接受，Alice 参与/);
  assert.match(html,/SessionChallenge/);
  assert.doesNotMatch(html,/Bob 接受，Charlie 参与/);
});

test('new key and source acceptance fields are editable with descriptive labels', () => {
  const mod = loadSource(fileURLToPath(new URL('../app/components/StructuredRequirementFields.tsx', import.meta.url)));
  const current = {...draft(), sections:{initial_trust:{rows:[{id:'shared_keys/K1',value:{owners:['Alice','Bob']}}]},
    interaction:{rows:[{id:'behavior_constraints/Accept',value:{verified_refs:['Verified']}}]}},
    editable_fields:[{target:'shared_keys/K1/owners',value:['Alice','Bob'],section:'initial_trust',format:'json'},
      {target:'behavior_constraints/Accept/verified_refs',value:['Verified'],section:'interaction',format:'json'}]};
  const html = renderToStaticMarkup(createElement(mod.StructuredRequirementFields,{draft:current,edits:{},disabled:false,onChange(){}}));
  assert.match(html,/共享密钥持有方/);
  assert.match(html,/接受前必须成功的验证/);
});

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

test('relation evidence exposes lexical insufficiency and keeps old quotes separate from current support', () => {
  const mod = loadSource(fileURLToPath(new URL('../app/components/StructuredRequirementFields.tsx', import.meta.url)));
  const row = {id: 'authentications/Signature', value: {}, origin: 'model_proposal',
    evidence_review: {status: 'insufficient', review_status: 'pending_human_review',
      missing_concepts: ['relation_semantics'], source_entailment_proved: false, independent_fidelity_review_required: true},
    source_spans: [{quote: 'Bob'}], prior_source_spans: [{quote: 'Earlier quotation'}]};
  const html = renderToStaticMarkup(createElement(mod.RequirementRelationEvidence, {row}));
  assert.match(html, /引文覆盖不足/);
  assert.match(html, /不能证明原文蕴含该关系/);
  assert.match(html, /修改前引用/);
  assert.match(html, /不作为当前补充解释的依据/);
  const confirmed = renderToStaticMarkup(createElement(mod.RequirementRelationEvidence, {row: {...row,
    evidence_review: {...row.evidence_review, status: 'lexically_plausible', review_status: 'user_confirmed_interpretation'}}}));
  assert.match(confirmed, /用户已确认此项解释/);
  assert.match(confirmed, /仍需独立保真审核/);
});

test('failed extraction is explained separately from user clarification and never presents an editable confirmation', () => {
  const mod = loadSource(fileURLToPath(new URL('../app/components/ProtocolRequirementReview.tsx', import.meta.url)));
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

test('source instance, receive-pattern and secrecy fields expose choices without defaults', () => {
  const mod = loadSource(fileURLToPath(new URL('../app/components/StructuredRequirementFields.tsx', import.meta.url)));
  for (const [name, label, choices] of [
    ['initialization', '初始化', ['repeatable', 'at_most_once']],
    ['instance_scope', '实例复用范围', ['global', 'transition', 'session']],
    ['occurrence', '消息发生条件', ['required', 'optional', 'conditional']],
    ['observer_role', '保密目标的观察方', ['Alice', 'Bob']],
    ['source', '数据来源', ['public', 'fresh', 'initial', 'received']],
  ]) {
    const target = `behavior_constraints/Source/${name}`;
    const html = renderToStaticMarkup(createElement(mod.RequirementReviewField, {
      field: {target, allowed_values: choices}, value: null, disabled: false,
      onChange() {}, onBufferChange() {},
    }));
    assert.ok(html.includes(label), html);
    assert.match(html, /value="null" selected=""/);
    for (const choice of choices) assert.ok(!html.includes(`value="&quot;${choice}&quot;" selected=""`), html);
  }
  const html = renderToStaticMarkup(createElement(mod.RequirementReviewField, {
    field: {target: 'behavior_constraints/Receive/receive_fields', format: 'json'},
    value: ['claimed_identity'], disabled: false, onChange() {}, onBufferChange() {},
  }));
  assert.match(html, /本地变量／明确匹配值/);
  assert.match(html, /claimed_identity/);
});
