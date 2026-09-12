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
