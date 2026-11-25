import test from 'node:test';
import assert from 'node:assert/strict';
import * as imports from '../app/lib/requirementClarification.ts';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {fileURLToPath} from 'node:url';
import {loadSource} from './helpers/render-source.mjs';

const source = 'Client signs the challenge.';
const parent = {schema_version:'sylph-tr.requirement-clarification/1.0', review_kind:'protocol_requirement_outline',
  review_version:'sylph-tr.structured-requirement-review/1.0', clarification_id:'a'.repeat(24),
  draft_sha256:'b'.repeat(64), source_sha256:'c'.repeat(64), status:'extraction_invalid',
  input:{natural_language:source,protocol_id:'Example',task_mode:'model_existing'}};
const wire = {review_version:parent.review_version, semantic_plan:{protocol_id:'Example'},issues:[],assumption_quotes:{}};

test('import binds the current parent and never changes existing-model mode or adds confirmation', () => {
  const request = imports.reviewImportRequest(parent, JSON.stringify(wire), source, 'Example');
  assert.deepEqual(request, {intent:'import_structured_review',clarification_id:'a'.repeat(24),
    draft_sha256:'b'.repeat(64),source_sha256:'c'.repeat(64),wire_proposal:wire});
});

test('anchored imports retain source IDs and refuse mixed citation contracts', () => {
  const anchored = {...wire, assumption_citation_ids:{threat_assumptions:[],modeling_abstractions:[]}};
  delete anchored.assumption_quotes;
  assert.deepEqual(imports.reviewImportRequest(parent, JSON.stringify(anchored), source, 'Example').wire_proposal, anchored);
  assert.throws(() => imports.reviewImportRequest(parent,
    JSON.stringify({...anchored,assumption_quotes:{}}),source,'Example'));
});

test('import rejects receipts, mismatched input, huge files and confirmed parents before sending', () => {
  for (const text of ['{', JSON.stringify({...wire,accepted:true}), JSON.stringify(parent), ' '.repeat(256001)]) {
    assert.throws(() => imports.reviewImportRequest(parent,text,source,'Example'));
  }
  assert.throws(() => imports.reviewImportRequest(parent,JSON.stringify(wire),'different','Example'));
  assert.throws(() => imports.reviewImportRequest(parent,JSON.stringify(wire),source,'Other'));
  assert.throws(() => imports.reviewImportRequest({...parent,resolution_sha256:'x'},JSON.stringify(wire),source,'Example'));
});

test('response for a different parent cannot replace the review panel', () => {
  const child = {...parent,clarification_id:'d'.repeat(24),parent_clarification_id:parent.clarification_id,
    parent_draft_sha256:parent.draft_sha256,accepted:false,semantic_fidelity_passed:false,
    import_audit:{authority:'untrusted_import_not_confirmation'}};
  assert.doesNotThrow(() => imports.assertImportedReview(child,parent));
  for (const changed of [{parent_draft_sha256:'old'}, {accepted:true}, {generation_input:{}},
      {input:{...parent.input,task_mode:'synthesize_new'}}, {import_audit:undefined}]) {
    assert.throws(() => imports.assertImportedReview({...child,...changed},parent));
  }
});

test('real import panel offers file and paste inputs without a generation or confirmation action', async () => {
  const sourceModule = await loadSource(fileURLToPath(new URL('../app/components/RequirementDraftImport.tsx', import.meta.url)));
  const html = renderToStaticMarkup(createElement(sourceModule.RequirementDraftImport, {
    api:{},source,protocolId:'Example',disabled:false,parentId:parent.clarification_id,
    requestGate:new imports.ReviewRequestGate(),onImported:() => {},
  }));
  assert.match(html,/type="file"/);
  assert.match(html,/<textarea/);
  assert.match(html,/导入并重新检查/);
  assert.match(html,/不确认需求、不生成协议/);
  assert.match(html,/<button[^>]*disabled/); // No proposal selected yet.
});
