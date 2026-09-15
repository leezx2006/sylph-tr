import test from 'node:test';
import assert from 'node:assert/strict';
import {fileURLToPath} from 'node:url';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {loadSource} from './helpers/render-source.mjs';

const binding = {source_sha256: 's', semantic_plan_sha256: 'p'};
const issue = {target: 'transcripts/T/components', code: 'review.reference_unknown',
  diagnostic_id: 'one-cross-category-issue', kind: 'extraction_invalid', blocking: true,
  question: 'Missing field', recovery: 'correct_reference',
  relation_context: {binding, focus: ['transcripts/T'], backward_inputs: ['base_values/n'],
    forward_impact: ['authentications/A', 'security_intents/G'], complete: false,
    source_spans: [{quote: 'Sign the nonce.'}]}};
const draft = () => ({clarification_id: 'test', source_sha256: 's', semantic_plan_sha256: 'p',
  issues: [issue], sections: {
    cryptography: {rows: [{id: 'transcripts/T', value: {}}, {id: 'authentications/A', value: {}}]},
    goals: {rows: [{id: 'security_intents/G', value: {}}]}}});

test('cross-category diagnostics share identity without adding edit authority or a security verdict', () => {
  const mod = loadSource(fileURLToPath(new URL('../app/components/StructuredRequirementFields.tsx', import.meta.url)));
  const html = renderToStaticMarkup(createElement(mod.StructuredRequirementFields,
    {draft: draft(), edits: {}, buffers: {}, disabled: false, onChange(){}, onBufferChange(){}}));
  assert.match(html, /关联诊断/);
  assert.match(html, /向后追溯输入/);
  assert.match(html, /向前追踪影响/);
  assert.match(html, /Sign the nonce/);
  assert.equal((html.match(/data-diagnostic-id="one-cross-category-issue"/g) ?? []).length, 3);
  assert.match(html, /保守相关范围/);
  assert.doesNotMatch(html, /安全认证通过/);
  assert.equal(draft().issues.length, 1);
});

test('stale relation binding is not shown as current guidance', () => {
  const mod = loadSource(fileURLToPath(new URL('../app/components/StructuredRequirementFields.tsx', import.meta.url)));
  const changed = {...draft(), semantic_plan_sha256: 'new-version'};
  const html = renderToStaticMarkup(createElement(mod.StructuredRequirementFields,
    {draft: changed, edits: {}, buffers: {}, disabled: false, onChange(){}, onBufferChange(){}}));
  assert.doesNotMatch(html, /data-diagnostic-id="one-cross-category-issue"/);
  assert.doesNotMatch(html, /Sign the nonce/);
  assert.match(html, /Missing field/);
});
