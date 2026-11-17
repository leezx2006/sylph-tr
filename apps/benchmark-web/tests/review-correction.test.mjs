import test from 'node:test';
import assert from 'node:assert/strict';
import {fileURLToPath} from 'node:url';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {loadSource} from './helpers/render-source.mjs';
import * as review from '../app/lib/structuredRequirementClarification.ts';
import {supplementaryReviewRow} from './fixtures/review-row-contract.ts';

const source = 'Bob signs the challenge and returns its signature.';
const parent = () => ({schema_version: 'sylph-tr.requirement-clarification/1.0',
  review_kind: 'protocol_requirement_outline', review_version: review.structuredReviewVersion,
  diagnostic_policy_version: 'sylph-tr.review-diagnostics/3.0',
  clarification_id: 'a'.repeat(24), draft_sha256: 'b'.repeat(64), status: 'extraction_invalid',
  ready_to_resolve: false, accepted: false, semantic_fidelity_passed: false,
  input: {natural_language: source, protocol_id: 'Demo', task_mode: 'synthesize_new'},
  semantic_plan: {transcripts: [], messages: [{message_id: 'Response', fields: ['not_declared']}]},
  sections: {interaction: {status: 'proposed', text: '', question: '', source_spans: [],
    rows: [{id: 'messages/Response', status: 'proposed', value: {fields: ['not_declared']}, source_spans: [{quote: source}]}]}},
  issues: [{target: 'messages/Response/fields', path: 'messages/Response/fields', code: 'review.reference_unknown',
    kind: 'extraction_invalid', question: 'Unknown field reference', blocking: true,
    authority: 'host_diagnostic', failure_category: 'reference', recovery: 'correct_reference'}],
  editable_fields: [{target: 'messages/Response/fields', before_sha256: 'c'.repeat(64), value: ['not_declared'], format: 'json', section: 'interaction'}],
  correction_fields: [{target: 'transcripts', before_sha256: 'd'.repeat(64), value: [], format: 'json', section: 'cryptography',
    operation: 'append_rows', description: '补入原文支持的绑定关系'},
  {target: 'provenance/messages/Response', before_sha256: 'e'.repeat(64), value: [], format: 'json', section: 'interaction',
    operation: 'replace_provenance_quotes', description: '补正来源依据'}],
});
const requestOptions = {source, protocolId: 'Demo', provider: 'deepseek', model: 'deepseek-chat', reasoning: 'low', authorize: true};
const failedChild = () => ({...parent(), clarification_id: 'f'.repeat(24), draft_sha256: '1'.repeat(64),
  parent_clarification_id: 'a'.repeat(24), parent_draft_sha256: 'b'.repeat(64),
  recovery: {can_retry_parent: true, action: 'return_to_parent'}, failed_patch: {error: 'Source quote was not found'}});
const component = () => loadSource(fileURLToPath(new URL('../app/components/SemanticPlanRequirementReview.tsx', import.meta.url)));

test('local correction request binds its exact parent and uses correction fields even without a supplement', () => {
  assert.equal(typeof review.requirementCorrectionRequest, 'function');
  const result = review.requirementCorrectionRequest(parent(), ['transcripts'], requestOptions);
  assert.deepEqual(result, {intent: 'extract_protocol_requirements', outline_format: 'semantic_plan_review', natural_language: source, protocol_id: 'Demo',
    task_mode: 'synthesize_new', provider: 'deepseek', model: 'deepseek-chat', reasoning_effort: 'low', confirm_model_calls: true,
    correction_of: 'a'.repeat(24), correction_draft_sha256: 'b'.repeat(64), correction_targets: ['transcripts']});
  assert.equal(result.semantic_plan, undefined);
  assert.equal(parent().semantic_plan.transcripts.length, 0);
});

test('correction transport rejects unauthorized, stale-source, undeclared, duplicate or failed-child selections', () => {
  assert.equal(typeof review.requirementCorrectionRequest, 'function');
  const send = (record, targets, options = {}) => review.requirementCorrectionRequest(record, targets, {...requestOptions, ...options});
  assert.throws(() => send(parent(), ['messages/Response/fields']), /范围|目标/);
  assert.throws(() => send(parent(), ['transcripts', 'transcripts']), /重复|目标/);
  assert.throws(() => send(parent(), []), /目标/);
  assert.throws(() => send(parent(), ['transcripts'], {authorize: false}), /授权/);
  assert.throws(() => send(parent(), ['transcripts'], {source: 'changed'}), /不属于|原文/);
  assert.throws(() => send({...parent(), draft_sha256: ''}, ['transcripts']), /绑定|摘要/);
  assert.throws(() => send({...parent(), status: 'needs_revalidation'}, ['transcripts']), /重新|复查|修改/);
  assert.throws(() => send({...parent(), resolution_sha256: '2'.repeat(64)}, ['transcripts']), /版本|修改|固定/);
  assert.throws(() => send(failedChild(), ['transcripts']), /父|修改/);
});

test('real correction controls expose host-approved provenance repair, not generic editable fields', () => {
  const mod = component();
  assert.equal(typeof mod.RequirementCorrectionControls, 'function');
  const html = renderToStaticMarkup(createElement(mod.RequirementCorrectionControls, {draft: parent(), targets: ['transcripts'],
    supplement: '', authorized: true, disabled: false, onTargets(){}, onSupplement(){}, onSubmit(){}}));
  assert.match(html, /provenance\/messages\/Response/);
  assert.match(html, /补入原文支持的绑定关系/);
  assert.doesNotMatch(html, /messages\/Response\/fields/);
  assert.match(html, /<button type="button">/);
  const hidden = renderToStaticMarkup(createElement(mod.RequirementCorrectionControls, {draft: failedChild(), targets: [],
    supplement: '', authorized: true, disabled: false, onTargets(){}, onSupplement(){}, onSubmit(){}}));
  assert.doesNotMatch(hidden, /type="checkbox"|<button/);
});

test('invalid partial draft preserves readable grouped content without confirmation or editable inputs', () => {
  const mod = component();
  assert.equal(typeof mod.RequirementPartialContent, 'function');
  const html = renderToStaticMarkup(createElement(mod.RequirementPartialContent, {draft: parent()}));
  assert.match(html, /messages\/Response/);
  assert.match(html, /not_declared/);
  assert.match(html, /待确认|待核对/);
  assert.match(html, /Bob signs/);
  assert.doesNotMatch(html, /<input|<textarea|<button/);
});

test('failure status displays diagnostic location, action and parent recovery without treating it as missing user input', () => {
  const mod = component();
  const html = renderToStaticMarkup(createElement(mod.RequirementReviewStatus, {draft: parent()}));
  assert.match(html, /review.reference_unknown/);
  assert.match(html, /修正.*引用/);
  const provider = renderToStaticMarkup(createElement(mod.RequirementReviewStatus, {draft: {...parent(), status: 'provider_error'}}));
  assert.match(provider, /模型请求未成功/);
  assert.doesNotMatch(provider, /需求已保存.*仍需补充/);
  const legacy = renderToStaticMarkup(createElement(mod.RequirementReviewStatus, {draft: {...parent(), status: 'needs_revalidation'}}));
  assert.match(legacy, /重新检查|复查/);
});

test('failed correction recovers only the freshly read parent with the exact source and draft identity', async () => {
  assert.equal(typeof review.restoreRequirementReviewParent, 'function');
  const api = {getRequirementClarification: async id => {assert.equal(id, 'a'.repeat(24)); return parent();}};
  const result = await review.restoreRequirementReviewParent(api, failedChild(), source, 'Demo');
  assert.equal(result.clarification_id, 'a'.repeat(24));
  assert.equal(result.accepted, false);
  for (const altered of [{...parent(), draft_sha256: '9'.repeat(64)}, {...parent(), clarification_id: '9'.repeat(24)},
    {...parent(), input: {...parent().input, natural_language: 'changed'}}]) {
    await assert.rejects(() => review.restoreRequirementReviewParent({getRequirementClarification: async () => altered},
      failedChild(), source, 'Demo'), /绑定|不属于|摘要|编号/);
  }
  await assert.rejects(() => review.restoreRequirementReviewParent(api, {...failedChild(), recovery: {can_retry_parent: false}}, source, 'Demo'));
});

test('failure recovery never reuses local child contents as confirmation or generation evidence', () => {
  const child = {...failedChild(), status: 'needs_outline_confirmation', ready_to_resolve: true};
  assert.throws(() => review.structuredReviewResponse(child, {}, true, source), /父|失败|审核/);
  assert.throws(() => review.clarifiedWorkflowInput(child, source, ''), /澄清/);
});

test('a failed patch record cannot become generation input by advertising a resolved status', () => {
  const child = {...failedChild(), status: 'resolved_requires_fidelity_review', original_source: source,
    generation_input: {natural_language: source, protocol_id: 'Demo', task_mode: 'synthesize_new', document_contract: null,
      requirement_environment: {roles: ['Bob']}, signature_goal_mode: false, signature_goal: null, executable_operator_mode: true}};
  assert.throws(() => review.clarifiedWorkflowInput(child, source, ''), /澄清|失败|父/);
});

test('recovery controls return to the bound parent rather than correcting the failed child', () => {
  const mod = component();
  const actions = [];
  const tree = mod.RequirementRecoveryControls({draft: failedChild(), disabled: false,
    onParent(){actions.push('parent');}, onRecheck(){actions.push('recheck');}});
  const buttons = [];
  function walk(node) {
    if (Array.isArray(node)) {node.forEach(walk); return;}
    if (!node || typeof node !== 'object') return;
    if (node.type === 'button') buttons.push(node);
    walk(node.props?.children);
  }
  walk(tree);
  assert.equal(buttons.length, 1);
  buttons[0].props.onClick();
  assert.deepEqual(actions, ['parent']);
  assert.equal(buttons[0].props.disabled, false);
  const legacy = renderToStaticMarkup(createElement(mod.RequirementRecoveryControls, {draft: {...parent(), status: 'needs_revalidation'},
    disabled: false, onParent(){}, onRecheck(){}}));
  assert.match(legacy, /当前检查器/);
  assert.match(legacy, /不调用模型/);
  assert.doesNotMatch(legacy, /回到父草案/);
});

test('real API transport sends only bound selected correction scope and preserves the saved parent on return', async t => {
  const {SylphApi} = loadSource(fileURLToPath(new URL('../app/lib/api.ts', import.meta.url)));
  const originalWindow = globalThis.window;
  globalThis.window = {setTimeout, clearTimeout};
  t.after(() => {if (originalWindow === undefined) delete globalThis.window; else globalThis.window = originalWindow;});
  const sent = [];
  t.mock.method(globalThis, 'fetch', async (url, init) => {
    sent.push({url, method: init.method ?? 'GET', body: init.body ? JSON.parse(init.body) : null, headers: init.headers});
    return new Response(JSON.stringify(init.method === 'POST' ? failedChild() : parent()), {status: 200});
  });
  const api = new SylphApi('http://independent-test.invalid');
  const body = review.requirementCorrectionRequest(parent(), ['provenance/messages/Response'], {...requestOptions,
    supplement: 'Use the original sentence as evidence.'});
  const child = await api.prepareRequirementClarification(body);
  const restored = await review.restoreRequirementReviewParent(api, child, source, 'Demo');
  assert.equal(child.clarification_id, 'f'.repeat(24));
  assert.equal(restored.clarification_id, 'a'.repeat(24));
  assert.equal(sent.length, 2);
  assert.equal(sent[0].url, 'http://independent-test.invalid/api/requirement-clarifications');
  assert.equal(sent[0].method, 'POST');
  assert.equal(sent[0].headers['X-Sylph-TR-Client'], 'benchmark-console');
  assert.deepEqual(sent[0].body.correction_targets, ['provenance/messages/Response']);
  assert.equal(sent[0].body.correction_draft_sha256, 'b'.repeat(64));
  assert.equal(sent[0].body.semantic_plan, undefined);
  assert.equal(sent[0].body.provenance, undefined);
  assert.equal(sent[1].url, `http://independent-test.invalid/api/requirement-clarifications/${'a'.repeat(24)}`);
  assert.equal(sent[1].method, 'GET');
  assert.equal(sent[1].body, null);
  console.info('SANITIZED_FRONTEND_CORRECTION_REQUEST', JSON.stringify(sent[0]));
});

test('pending supplemental evidence is visibly separate from original text in editable and invalid drafts', () => {
  const draft = {...parent(), sections: {interaction: {...parent().sections.interaction, rows: [supplementaryReviewRow]}}};
  const fields = loadSource(fileURLToPath(new URL('../app/components/StructuredRequirementFields.tsx', import.meta.url)));
  for (const element of [createElement(component().RequirementPartialContent, {draft}),
    createElement(fields.StructuredRequirementFields, {draft: {...draft, status: 'needs_outline_confirmation'},
      edits: {}, disabled: false, onChange(){}})]) {
    const html = renderToStaticMarkup(element);
    assert.match(html, /用户补充.*待确认/);
    assert.match(html, /The response also carries the signature/);
    assert.match(html, /aria-label="补充说明依据"/);
    assert.doesNotMatch(html, /aria-label="原文依据"/);
  }
});
