// Actual source helpers, TSX rendering and callback; API is a capture double.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import ts from 'typescript';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {loadSource} from './helpers/render-source.mjs';
import {graphFixture} from './helpers/review-graph.mjs';

const helper=loadSource(fileURLToPath(new URL('../app/lib/requirementClarification.ts',import.meta.url)));
const panel=loadSource(fileURLToPath(new URL('../app/components/RequirementSourceGaps.tsx',import.meta.url)));
function fixture() {
  const d={...graphFixture('c'.repeat(64),'d'.repeat(64)),clarification_id:'a'.repeat(24),draft_sha256:'b'.repeat(64),
    schema_version:'sylph-tr.requirement-clarification/1.0',review_version:helper.structuredReviewVersion,
    review_kind:'protocol_requirement_outline',accepted:false,semantic_fidelity_passed:false,
    status:'needs_outline_confirmation',input:{natural_language:'Alice signs a nonce.',protocol_id:'Example',task_mode:'model_existing'}};
  d.semantic_audit={schema_version:'sylph-tr.requirement-semantic-audit/1.0',binding:{...d.relation_analysis.binding,
    diagnostic_policy_version:d.diagnostic_policy_version,relation_review_input_sha256:d.relation_analysis.binding.review_input_sha256,
    source_gap_projection_sha256:'gap-projection'},coverage_complete:false,source_entailment_proved:false,grants_confirmation:false,grants_fidelity:false};
  const items=['evidence_not_located','extraction_omission','source_unspecified','unsupported'].map((classification,i)=>({
    item_id:String(i),target:'authentications/A'+i+'/key_initialization',classification,authority:i===0?'pending_source_review':'authenticated_user_review',
    binding:{dependency_sha256:'dep-'+i},evidence_target:'authentications/A'+i,
    source_spans:[{start:0,end:20,quote:'Alice signs a nonce.'}],known_facts:{value:{producer_role:'Alice'},matched_concepts:[]},
    missing_information:[{target:'authentications/A'+i+'/key_initialization',question:'Which registration policy?',code:'review.needs_clarification'}],
    blocking:true,affected_stages:['requirement_elaboration'],recovery:'locate_evidence_or_review_source'}));
  d.source_gaps={policy_version:'sylph-tr.source-gap-review/1.0',projection_sha256:'gap-projection',items,stale_reviews:[],
    statistics:{counts:{evidence_not_located:1,extraction_omission:1,source_unspecified:1,unsupported:1},raw_diagnostic_count:8,
      execution_failure_diagnostics:0},coverage_complete:false,grants_confirmation:false,grants_fidelity:false};
  return d;
}

test('source gap panel retains distinct labels, facts, locations and proof boundary',()=>{
  const html=renderToStaticMarkup(createElement(panel.RequirementSourceGaps,{draft:fixture(),disabled:false,onReview(){}}));
  for(const word of ['待核对：依据尚未定位','提取遗漏：已有依据','待补充需求：用户确认原文未说明','当前不支持',
    'Alice','key_initialization','原文 [0, 20)','未计算模型准确率','不授予保真或安全证明'])assert.ok(html.includes(word),word);
  assert.equal((html.match(/<form/g)||[]).length,3); // unsupported is read-only
});

test('source review request binds the current item and never carries a semantic answer',()=>{
  const d=fixture();const r=helper.requirementGapReviewRequest(d,d.source_gaps.items[0],'source_unspecified','I reviewed this source.','');
  assert.equal(r.intent,'review_requirement_gap');assert.equal(r.draft_sha256,d.draft_sha256);
  assert.deepEqual(r.item_binding,{dependency_sha256:'dep-0'});assert.deepEqual(r.source_quotes,[]);
  for(const key of ['patches','confirmed','accepted','authority','confirm_model_calls'])assert.equal(key in r,false);
  assert.throws(()=>helper.requirementGapReviewRequest(d,d.source_gaps.items[0],'extraction_omission','Reason',''),/已有依据/);
  assert.throws(()=>helper.requirementGapReviewRequest(d,d.source_gaps.items[3],'source_unspecified','Reason',''),/未确认草案/);
});

for(const fault of ['old_policy','stale_projection','old_gap_policy','confirmed']) {
  test('stale or confirmed source review cannot submit '+fault,()=>{
    const d=fixture();
    if(fault==='old_policy')d.diagnostic_policy_version='sylph-tr.review-diagnostics/15.0';
    if(fault==='stale_projection')d.source_gaps.projection_sha256='changed';
    if(fault==='old_gap_policy')d.source_gaps.policy_version='sylph-tr.source-gap-review/0.0';
    if(fault==='confirmed')d.resolution_sha256='resolved';
    assert.throws(()=>helper.requirementGapReviewRequest(d,d.source_gaps.items[0],'source_unspecified','Reason',''),/未确认草案/);
  });
}

test('actual parent callback submits once, verifies parent and displays the bound child',async()=>{
  const file=fileURLToPath(new URL('../app/components/ProtocolRequirementReview.tsx',import.meta.url));
  const source=readFileSync(file,'utf8'),ast=ts.createSourceFile(file,source,ts.ScriptTarget.ES2022,true,ts.ScriptKind.TSX);
  let body;function visit(n){if(ts.isFunctionDeclaration(n)&&n.name?.text==='reviewSourceGap')body=n.getText(ast);ts.forEachChild(n,visit);}visit(ast);
  const draft=fixture(),calls=[],displayed=[];let release;
  const pending=new Promise(resolve=>{release=resolve;});
  const child={...draft,clarification_id:'c'.repeat(24),parent_clarification_id:draft.clarification_id,parent_draft_sha256:draft.draft_sha256};
  const env={...helper,draft,ensureSaved:()=>true,requestSerial:{current:new helper.ReviewRequestGate()},
    setBusy(){},setError(){},setConfirmed(){},onInvalidate(){},alive:{current:true},
    source:draft.input.natural_language,protocolId:draft.input.protocol_id,taskMode:draft.input.task_mode,
    api:{prepareRequirementClarification:async r=>{calls.push(r);await pending;return child;}},remember:async()=>{},display:d=>displayed.push(d)};
  const js=ts.transpileModule(body+'\nreturn reviewSourceGap;',{compilerOptions:{target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.None}}).outputText;
  const invoke=new Function(...Object.keys(env),js)(...Object.values(env)),args=[draft.source_gaps.items[0],'source_unspecified','Reviewed.','','original'];
  const first=invoke(...args);await invoke(...args);assert.equal(calls.length,1);release();await first;
  assert.equal(displayed.length,1);assert.equal(displayed[0].parent_draft_sha256,draft.draft_sha256);
});

test('explicit field answer is a separate bound user patch, not a source classification',()=>{
  const d=fixture(),item=d.source_gaps.items[2];item.review={reason:'Unspecified',evidence_source:'original'};
  d.editable_fields=[{target:item.target,value:'repeatable'}];
  const request=helper.requirementGapAnswerRequest(d,item,'I choose repeatable registration.');
  assert.equal(request.intent,'patch_structured_review');assert.equal(request.draft_sha256,d.draft_sha256);
  assert.deepEqual(request.patches,[{target:item.target,value:'repeatable',source_quotes:[],
    supplement_quotes:['I choose repeatable registration.']}]);
  for(const key of ['confirmed','accepted','authority','confirm_model_calls'])assert.equal(key in request,false);
  const html=renderToStaticMarkup(createElement(panel.RequirementSourceGaps,{draft:d,disabled:false,onReview(){}}));
  assert.ok(html.includes('单独提交当前字段答案'));
});

test('old, already answered or unknown proposals cannot submit a same-value answer',()=>{
  const d=fixture(),item=d.source_gaps.items[2];item.review={reason:'Unspecified',evidence_source:'original'};
  d.editable_fields=[{target:item.target,value:null}];
  assert.throws(()=>helper.requirementGapAnswerRequest(d,item,'Answer.'),/当前来源判断/);
  d.editable_fields[0].value='repeatable';item.answer_proposal={bound:true};
  assert.throws(()=>helper.requirementGapAnswerRequest(d,item,'Answer.'),/当前来源判断/);
  delete item.answer_proposal;d.resolution_sha256='resolved';
  assert.throws(()=>helper.requirementGapAnswerRequest(d,item,'Answer.'),/当前来源判断/);
});
