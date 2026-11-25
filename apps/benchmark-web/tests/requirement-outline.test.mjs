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

test('legacy outline transport retains its explicit unknown and source-binding checks', () => {
  assert.equal(typeof review.outlineResponse, 'function');
  const answers = Object.fromEntries(keys.map(key => [key, {text: '', retain_unknown: true}]));
  assert.throws(() => review.outlineResponse(draft(), answers, false, 'Alice signs.'));
  assert.throws(() => review.outlineResponse(draft(), answers, true, 'edited'));
  assert.throws(() => review.outlineResponse(draft(), {...answers, goals: {text: '', retain_unknown: false}}, true, 'Alice signs.'));
  assert.deepEqual(review.outlineResponse(draft(), answers, true, 'Alice signs.').sections, answers);
});

test('historical text outline remains readable but cannot submit a new generation', () => {
  const record = {...draft(), status: 'resolved_requires_fidelity_review', original_source: 'Alice signs.',
    generation_input: {natural_language: 'Alice signs.\nConfirmed supplement', protocol_id: 'Demo', task_mode: 'synthesize_new', document_contract: null}};
  assert.throws(() => review.clarifiedWorkflowInput(record, 'Alice signs.', ''), /历史文本审核/);
  assert.equal(record.generation_input.natural_language, 'Alice signs.\nConfirmed supplement');
  assert.throws(() => review.clarifiedWorkflowInput(record, 'edited', ''));
});

test('rendered known facts retain six editable categories, provenance and review boundary', () => {
  const sourceModule = loadSource(fileURLToPath(new URL('../app/components/ProtocolRequirementReview.tsx', import.meta.url)));
  const html = renderToStaticMarkup(createElement(sourceModule.OutlineFields, {draft: draft(), answers: {}, disabled: false, onChange(){}}));
  for (const label of ['参与方', '密码技术', '初始信任', '消息交互', '状态与威胁', '功能与安全目标']) assert.ok(html.includes(label));
  assert.equal((html.match(/<textarea/g) ?? []).length, 6);
  assert.match(html, /保留未知/);
  assert.match(html, /保真审核/);
  assert.doesNotMatch(html, /checked=""/);
});

test('question editor lists concrete gaps separately, with optional answers and no mandatory checkbox', () => {
  const sourceModule = loadSource(fileURLToPath(new URL('../app/components/ProtocolRequirementReview.tsx', import.meta.url)));
  const value = draft();
  value.sections.participants = {text: 'Alice and Bob', question: '', status: 'proposed', source_spans: []};
  const html = renderToStaticMarkup(createElement(sourceModule.OutlineQuestions, {draft: value, answers: {}, disabled: false, onChange(){}}));
  assert.equal((html.match(/<textarea/g) ?? []).length, 5);
  assert.doesNotMatch(html, /type="checkbox"/);
  assert.match(html, /Please clarify/);
  assert.match(html, /自动保留/);
});

test('default natural-language entry cannot skip confirmation; trusted and fixed inputs retain their own gate', () => {
  assert.equal(typeof review.reviewedNaturalLanguageInput, 'function');
  assert.throws(() => review.reviewedNaturalLanguageInput(null, 'Alice signs.', '', 'signature_goal', 'Demo'));
  assert.throws(() => review.reviewedNaturalLanguageInput(null, 'Alice signs.', '', 'derive', 'Demo'));
  assert.deepEqual(review.reviewedNaturalLanguageInput(null, 'Alice signs.', 'host-task', 'signature_goal', 'Demo'), {});
  assert.deepEqual(review.reviewedNaturalLanguageInput(null, '', '', 'frozen', 'Demo'), {});
});

test('known facts can be confirmed unchanged without six manual unknown checkboxes', () => {
  const value = draft();
  for (const key of keys) value.sections[key].text = 'Alice signs.';
  const answers = Object.fromEntries(keys.map(key => [key, {text: 'Alice signs.', clarification_answer: ''}]));
  const result = review.outlineResponse(value, answers, true, 'Alice signs.');
  assert.equal(Object.keys(result.question_answers).length, 6);
  assert.deepEqual(result.sections.participants, {text: 'Alice signs.', retain_unknown: true});
  assert.equal(result.question_answers.participants, '');
  assert.throws(() => review.outlineResponse(value, answers, false, 'Alice signs.'));
  assert.throws(() => review.outlineResponse(value, answers, true, 'changed source'));
});

test('editing known text does not resolve a question; only a separate answer is transported as an answer', () => {
  const value = draft();
  const answers = Object.fromEntries(keys.map(key => [key, {text: '', clarification_answer: ''}]));
  answers.participants.text = 'Alice and Bob';
  const pending = review.outlineResponse(value, answers, true, 'Alice signs.');
  assert.equal(pending.sections.participants.retain_unknown, true);
  answers.participants.clarification_answer = 'Only Alice and Bob participate.';
  const answered = review.outlineResponse(value, answers, true, 'Alice signs.');
  assert.equal(answered.sections.participants.retain_unknown, false);
  assert.equal(answered.question_answers.participants, 'Only Alice and Bob participate.');
  assert.equal(answered.sections.initial_trust.retain_unknown, true);
});

test('known fact editor no longer labels every category with an unknown checkbox', () => {
  const sourceModule = loadSource(fileURLToPath(new URL('../app/components/ProtocolRequirementReview.tsx', import.meta.url)));
  const html = renderToStaticMarkup(createElement(sourceModule.OutlineFields, {draft: draft(), answers: {}, disabled: false, onChange(){}}));
  assert.doesNotMatch(html, /type="checkbox"/);
  assert.match(html, /已知/);
});
