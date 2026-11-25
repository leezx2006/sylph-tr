import test from 'node:test';
import assert from 'node:assert/strict';
import {fileURLToPath} from 'node:url';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {loadSource} from './helpers/render-source.mjs';
import {graphFixture} from './helpers/review-graph.mjs';

const binding = graphFixture().relation_analysis.binding;

test('current field audit separates structure from source judgement and hides old policies', () => {
  const helper = loadSource(fileURLToPath(new URL('../app/lib/requirementClarification.ts', import.meta.url)));
  const ui = loadSource(fileURLToPath(new URL('../app/components/StructuredRequirementFields.tsx', import.meta.url)));
  const d = {status:'needs_outline_confirmation',...graphFixture(),semantic_audit:{
    schema_version:'sylph-tr.requirement-semantic-audit/1.0', audit_sha256:'a'.repeat(64),
    binding:{source_sha256:'s',semantic_plan_sha256:'p',evidence_policy_version:'sylph-tr.relation-evidence/3.0',relation_review_input_sha256:'current-evidence',
      diagnostic_policy_version:'sylph-tr.review-diagnostics/17.0'},
    coverage_complete:false, source_entailment_proved:false, grants_confirmation:false, grants_fidelity:false,
    source_to_plan:[{span:{quote:'Bob generates a token.'},targets:['base_values/X']}],
    plan_to_source:[{target:'base_values/X/kind',structure:{status:'supported'},
      source:{status:'insufficient',authority:'pending_independent_review'},
      clarification:[{target:'base_values/X/kind',question:'请明确类型；已知来源保持不变。'}]}]}};
  assert.ok(helper.currentSemanticAudit(d));
  const html = renderToStaticMarkup(createElement(ui.RequirementSemanticReview,{draft:d,target:'base_values/X'}));
  assert.match(html,/有限结构检查支持/);
  assert.match(html,/来源解释待独立审核/);
  assert.match(html,/base_values\/X\/kind/);
  assert.match(html,/不证明语义覆盖完整/);
  for(const field of ['grants_fidelity','grants_confirmation','coverage_complete','source_entailment_proved']) {
    const bad=structuredClone(d); bad.semantic_audit[field]=true;
    assert.equal(helper.currentSemanticAudit(bad),undefined);
  }
  const old=structuredClone(d);old.semantic_audit.binding.evidence_policy_version='sylph-tr.relation-evidence/1.0';
  assert.equal(helper.currentSemanticAudit(old),undefined);
  const changed=structuredClone(d);changed.relation_analysis.binding.review_input_sha256='different-source-evidence';
  assert.equal(helper.currentSemanticAudit(changed),undefined);
  assert.equal(renderToStaticMarkup(createElement(ui.RequirementSemanticReview,{draft:old,target:'base_values/X'})),'');
});
const issue = {target: 'transcripts/T/components', code: 'review.reference_unknown',
  diagnostic_id: 'one-cross-category-issue', kind: 'extraction_invalid', blocking: true,
  question: 'Missing field', recovery: 'correct_reference',
  relation_context: {binding, focus: ['transcripts/T'], backward_inputs: ['base_values/n'],
    forward_impact: ['authentications/A', 'security_intents/G'], complete: false,
    source_spans: [{quote: 'Sign the nonce.'}]}};
const draft = () => ({clarification_id: 'test', ...graphFixture(),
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

test('same plan with changed evidence or graph rules cannot display stale diagnostic guidance',()=>{
  const mod=loadSource(fileURLToPath(new URL('../app/components/StructuredRequirementFields.tsx',import.meta.url)));
  for(const delta of [{review_input_sha256:'old-evidence'},{analysis_rule_version:'old-rules'},
                      {dependency_rule_version:'old-dependencies'},{evidence_policy_version:'old-evidence-policy'}]) {
    const changedIssue={...issue,relation_context:{...issue.relation_context,binding:{...binding,...delta}}};
    const html=renderToStaticMarkup(createElement(mod.StructuredRequirementFields,
      {draft:{...draft(),issues:[changedIssue]},edits:{},buffers:{},disabled:false,onChange(){},onBufferChange(){}}));
    assert.doesNotMatch(html,/data-diagnostic-id="one-cross-category-issue"/);
  }
});

test('historical confirmation cannot be described as current when its evidence is insufficient',()=>{
  const mod=loadSource(fileURLToPath(new URL('../app/components/StructuredRequirementFields.tsx',import.meta.url)));
  const html=renderToStaticMarkup(createElement(mod.RequirementRelationEvidence,{row:{
    id:'authentications/A',value:{},review_status:'user_confirmed_unchanged',
    evidence_review:{status:'insufficient',missing_concepts:['signature']}}}));
  assert.doesNotMatch(html,/本项及已分析的依赖未改变/);
  assert.match(html,/历史核对/);
  assert.match(html,/引文覆盖不足/);
});

test('clean drafts still provide bounded impact guidance from the actual graph',()=>{
  const mod=loadSource(fileURLToPath(new URL('../app/lib/reviewEditState.ts',import.meta.url)));
  const d={...graphFixture(),issues:[]};
  d.relation_analysis.nodes=[{id:'base_values/n'},{id:'authentications/A'},{id:'security_intents/G'}];
  d.relation_analysis.edges=[{source:'base_values/n',target:'authentications/A'},
                            {source:'authentications/A',target:'security_intents/G'}];
  const state={buffers:{},edits:{'base_values/n/kind':'nonce'}};
  assert.deepEqual(mod.reviewDependencyImpact(state,d).impacts,['authentications/A','security_intents/G']);
  const old={...d,relation_analysis:{...d.relation_analysis,binding:{...d.relation_analysis.binding,dependency_rule_version:'old'}}};
  assert.deepEqual(mod.reviewDependencyImpact(state,old).impacts,[]);
});
