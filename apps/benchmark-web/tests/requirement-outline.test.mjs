import test from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { loadSource } from './helpers/render-source.mjs';
import * as review from '../app/lib/requirementClarification.ts';

const keys = ['participants', 'cryptography', 'initial_trust', 'interaction', 'state_and_threat', 'goals'];
const draft = () => ({ schema_version: 'sylph-tr.requirement-clarification/1.0', review_kind: 'protocol_requirement_outline',
  clarification_id: 'a'.repeat(24), draft_sha256: 'b'.repeat(64), status: 'needs_outline_confirmation',
  input: { natural_language: 'Alice signs.', protocol_id: 'Demo', task_mode: 'synthesize_new' },
  sections: Object.fromEntries(keys.map(key => [key, {text: '', status: 'unknown', question: 'Please clarify', source_spans: []}])) });

test('source review blocks confirmation and enhanced extraction explicitly selects both gates', () => {
  const module = loadSource(fileURLToPath(new URL('../app/components/ProtocolRequirementReview.tsx', import.meta.url)));
  const request = module.requirementExtractionBody({source:'Alice signs.',protocolId:'Demo',provider:'deepseek',
    model:'deepseek-chat',reasoning:'low',authorize:true,outlineFormat:'structured_v2_3',boundedReview:true});
  assert.equal(request.source_agreement_gate,true);
  assert.equal(request.object_registry_gate,true);
  const answers = Object.fromEntries(keys.map(key => [key,{text:'',retain_unknown:true}]));
  assert.throws(() => review.outlineResponse({...draft(),source_review:{handoff_ready:false}},answers,true,'Alice signs.'), /来源/);
});

test('source suspicion panel shows uncertainty and reasons without claiming semantic approval', () => {
  const module = loadSource(fileURLToPath(new URL('../app/components/ProtocolRequirementReview.tsx', import.meta.url)));
  const record = {review_sha256:'a'.repeat(64),handoff_ready:false,source_assessment:'not_reviewed',
    findings:[{id:'s1',state:'pending_review',finding:{fact_id:'f1',path:'/fields/key',reason:'Check key owner',
      candidate_interpretation:'Bob owns the key',source_interpretation:'Alice owns the key',source_segment_ids:['source_0001']}}]};
  const html = renderToStaticMarkup(createElement(module.SourceReviewPanel,{review:record,draft:draft(),disabled:false,
    onDecision(){},onReviewed(){},onRepair(){}}));
  assert.match(html,/待复核/); assert.match(html,/Alice owns the key/); assert.match(html,/复核理由/);
  assert.match(html,/不等于语义保真/);
});

test('section findings show document-tagged source text for review', () => {
  const module = loadSource(fileURLToPath(new URL('../app/components/ProtocolRequirementReview.tsx', import.meta.url)));
  const record = {review_sha256:'a'.repeat(64),handoff_ready:false,source_assessment:'not_reviewed',
    source_segments:{original__source_0001:{text:'Alice signs the request.',document_id:'original',source_kind:'original'}},
    findings:[{id:'section_1',state:'pending_review',finding:{entity_kind:'section',path:'/sections/cryptography/text',
      reason:'Summary reverses the action.',candidate_interpretation:'Alice does not sign.',source_interpretation:'Alice signs.',
      source_segment_ids:['original__source_0001']}}]};
  const html = renderToStaticMarkup(createElement(module.SourceReviewPanel,{review:record,draft:draft(),disabled:false,
    onDecision(){},onReviewed(){},onRepair(){}}));
  assert.match(html,/<blockquote>Alice signs the request\.<\/blockquote>/);
  assert.match(html,/original/);
});

test('coverage omissions can be reviewed and the advanced manual revision entry is visible', () => {
  const module = loadSource(fileURLToPath(new URL('../app/components/ProtocolRequirementReview.tsx', import.meta.url)));
  const record = {review_sha256:'a'.repeat(64),handoff_ready:false,source_assessment:'not_reviewed',
    source_segments:{source_0008:'Reject the same successful OTP'},
    findings:[{id:'coverage_1',state:'confirmed_error',finding:{source_segment_id:'source_0008',
      candidate_gap:'Repeat rejection was omitted',source_interpretation:'Reject the same successful OTP',reason:'Missing behavior'}}]};
  const html = renderToStaticMarkup(createElement(module.SourceReviewPanel,{review:record,draft:draft(),disabled:false,
    onDecision(){},onReviewed(){},onRepair(){}}));
  assert.match(html,/source_0008/);
  assert.match(html,/<blockquote>Reject the same successful OTP<\/blockquote>/);
  assert.match(html,/Repeat rejection was omitted/);
  assert.match(html,/人工修订/);
  const editor = renderToStaticMarkup(createElement(module.ManualRevisionPanel,{editor:{candidate:{},candidate_sha256:'b'.repeat(64),
    source_segments:[{id:'source_0008',text:'Reject the same successful OTP'}]},disabled:false,onSubmit(){}}));
  assert.match(editor,/人工修订候选/);
  assert.match(editor,/source_0008/);
});

test('outline requires six explicit decisions, blocks stale source and permits honest unknown', () => {
  assert.equal(typeof review.outlineResponse, 'function');
  const answers = Object.fromEntries(keys.map(key => [key, {text: '', retain_unknown: true}]));
  assert.throws(() => review.outlineResponse(draft(), answers, false, 'Alice signs.'));
  assert.throws(() => review.outlineResponse(draft(), answers, true, 'edited'));
  assert.throws(() => review.outlineResponse(draft(), {...answers, goals: {text: '', retain_unknown: false}}, true, 'Alice signs.'));
  assert.deepEqual(review.outlineResponse(draft(), answers, true, 'Alice signs.').sections, answers);
});

test('confirmed outline submits host-bound supplemented source, never original or self-certified booleans', () => {
  const record = {...draft(), status: 'resolved_requires_fidelity_review', original_source: 'Alice signs.',
    generation_input: {natural_language: 'Alice signs.\nConfirmed supplement', protocol_id: 'Demo', task_mode: 'synthesize_new', document_contract: null}};
  const output = review.clarifiedWorkflowInput(record, 'Alice signs.', '');
  assert.equal(output.natural_language, 'Alice signs.\nConfirmed supplement');
  assert.equal(output.clarification_id, 'a'.repeat(24));
  assert.equal(output.accepted, undefined);
  assert.throws(() => review.clarifiedWorkflowInput(record, 'edited', ''));
});

test('rendered review presents editable six categories, unknown choices, quotation and review boundary', () => {
  const module = loadSource(fileURLToPath(new URL('../app/components/ProtocolRequirementReview.tsx', import.meta.url)));
  const html = renderToStaticMarkup(createElement(module.OutlineFields, {draft: draft(), answers: {}, disabled: false, onChange(){}}));
  for (const label of ['参与方', '密码技术', '初始信任', '消息交互', '状态与威胁', '功能与安全目标']) assert.ok(html.includes(label));
  assert.equal((html.match(/<textarea/g) ?? []).length, 6);
  assert.match(html, /保留未知/);
  assert.match(html, /保真审核/);
  assert.doesNotMatch(html, /checked=""/);
});

test('default natural-language entry cannot skip confirmation; trusted and fixed inputs retain their own gate', () => {
  assert.equal(typeof review.reviewedNaturalLanguageInput, 'function');
  assert.throws(() => review.reviewedNaturalLanguageInput(null, 'Alice signs.', '', 'signature_goal', 'Demo'));
  assert.throws(() => review.reviewedNaturalLanguageInput(null, 'Alice signs.', '', 'derive', 'Demo'));
  assert.deepEqual(review.reviewedNaturalLanguageInput(null, 'Alice signs.', 'host-task', 'signature_goal', 'Demo'), {});
  assert.deepEqual(review.reviewedNaturalLanguageInput(null, '', '', 'frozen', 'Demo'), {});
});

function structuredDraft() {
  return {...draft(), structure: {schema_version: 'sylph-tr.layer1-structure/1.0', objects: [
    {id: 'alice', name: 'Alice', kind: 'role', scope: {status: 'specified', value: 's1'}}],
    modules: {initial_trust: {facts: [{id: 'key_a', kind: 'key', source: {kind: 'original_explicit', spans: [{quote: 'Alice signs.'}]}, fields: {
      trust_basis: {status: 'not_stated', value: null, question: 'How does Bob trust the key?'},
      owners: {status: 'specified', value: ['alice'], question: ''}
    }}]}}}, structure_fields: {key: {trust_basis: 'text', owners: 'roles'}}};
}

test('structured review submits explicit field answers with separate supplement provenance', () => {
  assert.equal(typeof review.structureReviewResponse, 'function');
  const record = structuredDraft();
  const decision = review.structureReviewResponse(record, {'key_a/trust_basis': {decision: 'answer', value: 'Bob pins the public key 🔑'}});
  assert.deepEqual(decision.decisions[0].value, 'Bob pins the public key 🔑');
  assert.equal(decision.decisions[0].source.kind, 'user_supplement');
  const span = decision.decisions[0].source.spans[0];
  assert.equal(span.end, Array.from(span.quote).length);
  assert.equal(decision.supplements.length, 1);
  assert.equal(decision.decisions[1].decision, 'confirm');
});

test('summary changes leave field-level unknowns retained without an explicit answer', () => {
  assert.equal(typeof review.structureReviewResponse, 'function');
  const decision = review.structureReviewResponse(structuredDraft(), {});
  assert.equal(decision.decisions[0].decision, 'retain');
  assert.equal(decision.supplements.length, 0);
  assert.throws(() => review.structureReviewResponse(structuredDraft(), {'key_a/trust_basis': {decision: 'answer', value: ''}}));
});

test('rendered structured fields show unknown, source, referenced role and answer control', () => {
  const module = loadSource(fileURLToPath(new URL('../app/components/ProtocolRequirementReview.tsx', import.meta.url)));
  assert.equal(typeof module.StructuredFactFields, 'function');
  const html = renderToStaticMarkup(createElement(module.StructuredFactFields, {draft: structuredDraft(), moduleKey: 'initial_trust',
    answers: {}, disabled: false, onChange(){}}));
  assert.match(html, /How does Bob trust the key/);
  assert.match(html, /Alice signs/);
  assert.match(html, /Alice/);
  assert.match(html, /保留未知/);
  assert.match(html, /明确回答/);
});

test('source alternatives remain visible as unselected choices in the review', () => {
  const module = loadSource(fileURLToPath(new URL('../app/components/ProtocolRequirementReview.tsx', import.meta.url)));
  const record = structuredDraft();
  record.structure.logic_groups = [{id: 'r2', operator: 'at_least_one', statement_ids: ['s1'],
    alternatives: [{id: 'direct', text: 'share the same secret', object_ids: ['alice']},
      {id: 'derived', text: 'knowledge of a secret transformation', object_ids: ['alice']}],
    source: {kind: 'original_explicit', spans: [{start: 0, end: 12, quote: 'Alice signs.'}]}}];
  const html = renderToStaticMarkup(createElement(module.StructuredLogicGroups, {draft: record}));
  assert.match(html, /至少一种/);
  assert.match(html, /share the same secret/);
  assert.match(html, /knowledge of a secret transformation/);
  assert.match(html, /尚未选择/);
});

test('review can opt into source-aware extraction and binds the chosen format in its request', () => {
  const module = loadSource(fileURLToPath(new URL('../app/components/ProtocolRequirementReview.tsx', import.meta.url)));
  const html = renderToStaticMarkup(createElement(module.ProtocolRequirementReview, {
    api: {}, source: 'Alice signs.', protocolId: 'Demo', provider: 'deepseek', model: 'test',
    reasoning: 'medium', disabled: false, onApply(){}, onInvalidate(){}, frozenModel: null,
  }));
  assert.match(html, /提取格式/);
  assert.match(html, /structured_v2_3/);
  assert.match(html, /来源片段与备选逻辑/);
  const request = module.requirementExtractionBody({source: 'Alice signs.', protocolId: 'Demo',
    provider: 'deepseek', model: 'test', reasoning: 'medium', authorize: true,
    outlineFormat: 'structured_v2_3', frozenModel: null});
  assert.equal(request.outline_format, 'structured_v2_3');
  assert.equal(request.task_mode, 'synthesize_new');
  assert.equal(request.confirm_model_calls, true);
  assert.throws(() => module.requirementExtractionBody({source: 'Alice signs.', protocolId: 'Demo',
    provider: 'deepseek', model: 'test', reasoning: 'medium', authorize: true,
    outlineFormat: 'unsupported', frozenModel: null}));
});

test('confirmed source alternatives do not promise protocol generation', () => {
  const module = loadSource(fileURLToPath(new URL('../app/components/ProtocolRequirementReview.tsx', import.meta.url)));
  const record = {...draft(), status: 'resolved_requires_fidelity_review', structure: {
    schema_version: 'sylph-tr.layer1-structure/1.2', objects: [], modules: {}, relations: [],
    logic_groups: [{id: 'r2', operator: 'at_least_one', statement_ids: ['s1'], alternatives: [
      {id: 'direct', text: 'share a secret', object_ids: []},
      {id: 'derived', text: 'derive a secret', object_ids: []}],
      source: {kind: 'original_explicit', spans: [{quote: 'share or derive'}]}}]}};
  assert.equal(module.confirmationMessage(record, false).includes('暂不能直接生成'), true);
  record.original_source = 'Alice signs.';
  record.generation_input = {natural_language: 'Alice signs.', protocol_id: 'Demo',
    task_mode: 'synthesize_new', document_contract: null, layer1_output: {structure: record.structure}};
  assert.equal(review.unselectedSourceAlternatives(record, 'signature_goal'), true);
  assert.equal(review.unselectedSourceAlternatives(record, 'frozen'), false);
  assert.throws(() => review.reviewedNaturalLanguageInput(record, 'Alice signs.', '',
    'signature_goal', 'Demo'), /备选条件/);
});

test('missing selected context is presented as source follow-up instead of source silence', () => {
  const module = loadSource(fileURLToPath(new URL('../app/components/ProtocolRequirementReview.tsx', import.meta.url)));
  const record = structuredDraft();
  record.structure.modules.initial_trust.facts[0].fields.trust_basis.cause = 'source_context_missing';
  const html = renderToStaticMarkup(createElement(module.StructuredFactFields, {draft: record, moduleKey: 'initial_trust',
    answers: {}, disabled: false, onChange(){}}));
  assert.match(html, /选段缺少上下文/);
  assert.match(html, /补充来源/);
  assert.doesNotMatch(html, /原文未说明/);
});

test('shared object scope is reviewable and a separate supplement is transmitted', () => {
  const record = structuredDraft();
  record.structure.objects[0].scope = {status: 'not_stated', value: null, question: 'Which session contains Alice?'};
  record.structure.objects.push({id: 's1', name: 'session s1', kind: 'session', scope: {status: 'specified', value: 'protocol', question: ''}});
  const response = review.structureReviewResponse(record, {'alice/scope': {decision: 'answer', value: 's1'}});
  const row = response.decisions.find(item => item.fact_id === 'alice' && item.field === 'scope');
  assert.equal(row?.value, 's1');
  assert.equal(row?.source.kind, 'user_supplement');
  assert.equal(response.supplements.length, 1);
  const module = loadSource(fileURLToPath(new URL('../app/components/ProtocolRequirementReview.tsx', import.meta.url)));
  const html = renderToStaticMarkup(createElement(module.OutlineFields, {draft: record, answers: {},
    structureAnswers: {'alice/scope': {decision: 'answer', value: 's1'}}, disabled: false, onChange(){}, onStructureChange(){}}));
  assert.match(html, /Which session contains Alice/);
  assert.match(html, /alice\/scope/);
  assert.match(html, /s1/);
});
