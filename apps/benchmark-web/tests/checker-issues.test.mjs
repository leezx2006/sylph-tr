import test from 'node:test';
import assert from 'node:assert/strict';
import {fileURLToPath} from 'node:url';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {loadSource} from './helpers/render-source.mjs';
import {structuredReviewResponse} from '../app/lib/structuredRequirementClarification.ts';

const draft = {review_version:'sylph-tr.structured-requirement-review/1.0',
  status:'needs_outline_confirmation', ready_to_resolve:true, draft_sha256:'d'.repeat(64),
  input:{natural_language:'Alice signs.'}, editable_fields:[],
  issues:[{target:'authentications/A',kind:'needs_clarification',reported_kind:'unsupported_semantics',
    authority:'model_proposal',issue_id:'a'.repeat(64),question:'Unsupported?',blocking:true}]};

test('actual review status distinguishes model suspicion from host verdict', () => {
  const mod=loadSource(fileURLToPath(new URL('../app/components/SemanticPlanRequirementReview.tsx',import.meta.url)));
  const html=renderToStaticMarkup(createElement(mod.RequirementReviewStatus,{draft}));
  assert.match(html,/模型提出.*待人工核查/);
  assert.doesNotMatch(html,/主机已确认/);
});

test('explicit model issue dismissal sends bound identity and reason', () => {
  const result=structuredReviewResponse(draft,{},true,'Alice signs.',{['a'.repeat(64)]:'The operation is supported.'});
  assert.deepEqual(result.issue_decisions,[{issue_id:'a'.repeat(64),decision:'dismiss_as_model_error',reason:'The operation is supported.'}]);
  assert.throws(()=>structuredReviewResponse(draft,{},true,'Alice signs.',{['b'.repeat(64)]:'Ignore'}));
  assert.throws(()=>structuredReviewResponse({...draft,issues:[{...draft.issues[0],authority:'host_diagnostic'}]}, {},true,'Alice signs.',{['a'.repeat(64)]:'Ignore'}));
});
