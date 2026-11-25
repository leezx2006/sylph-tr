// Actual component callbacks and rendering; API capture is a test double.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import ts from 'typescript';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {loadSource} from './helpers/render-source.mjs';

const component=fileURLToPath(new URL('../app/components/ProtocolRequirementReview.tsx',import.meta.url));
const source=readFileSync(component,'utf8');
const ast=ts.createSourceFile('review.tsx',source,ts.ScriptTarget.ES2022,true,ts.ScriptKind.TSX);
const extracted={};
function visit(n){if(ts.isFunctionDeclaration(n)&&['ensureSaved','extract'].includes(n.name?.text))extracted[n.name.text]=n.getText(ast);ts.forEachChild(n,visit);}
visit(ast);
const helpers=loadSource(fileURLToPath(new URL('../app/lib/requirementClarification.ts',import.meta.url)));
const editor=loadSource(fileURLToPath(new URL('../app/lib/reviewEditState.ts',import.meta.url)));
function callback({supplement='Clarify these fields.',sourceQuote='',editState=editor.emptyReviewEdits(),issueReasons={}}={}){
  const state={error:'',calls:[]};let release;
  const pending=new Promise(resolve=>{release=resolve;});
  const draft={schema_version:'sylph-tr.requirement-clarification/1.0',review_kind:'protocol_requirement_outline',
    review_version:helpers.structuredReviewVersion,status:'needs_outline_confirmation',ready_to_resolve:true,
    clarification_id:'a'.repeat(24),draft_sha256:'b'.repeat(64),source_sha256:'c'.repeat(64),
    input:{natural_language:'Alice signs a challenge.',protocol_id:'EnglishProtocol',task_mode:'model_existing'},
    correction_fields:[{target:'messages/M/fields',operation:'replace',value:['challenge']}]};
  const environment={...helpers,...editor,draft,supplement,sourceQuote,editState,issueReasons,
    requestSerial:{current:new helpers.ReviewRequestGate()},source:draft.input.natural_language,
    protocolId:draft.input.protocol_id,taskMode:draft.input.task_mode,correctionTargets:['messages/M/fields'],
    provider:'codex_app_cli',model:'offline-capture',reasoning:'low',authorize:true,alive:{current:true},
    onInvalidate(){},setError:v=>{state.error=v;},setBusy(){},setConfirmed(){},setActiveExtraction(){},
    api:{startRequirementExtraction:async body=>{state.calls.push(body);await pending;throw new Error('CAPTURED_API_STOP');}},
    remember:async()=>{},followExtraction:async()=>{},display(){}};
  const js=ts.transpileModule(`${extracted.ensureSaved}\n${extracted.extract}\nreturn extract;`,
    {compilerOptions:{target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.None}}).outputText;
  return {state,release,extract:new Function(...Object.keys(environment),js)(...Object.values(environment))};
}
test('correction sends this transaction supplement exactly once with parent bindings',async()=>{
  const c=callback();const first=c.extract(true);await c.extract(true);
  assert.equal(c.state.calls.length,1);
  const request=c.state.calls[0];assert.equal(request.supplement,'Clarify these fields.');
  assert.equal(request.correction_of,'a'.repeat(24));assert.equal(request.correction_draft_sha256,'b'.repeat(64));
  assert.equal(request.natural_language,'Alice signs a challenge.');assert.equal(request.confirm_model_calls,true);
  c.release();await first;
});
for(const options of [{sourceQuote:'another transaction'},{editState:{buffers:{'messages/M/fields':'['},edits:{}}},
  {editState:{buffers:{},edits:{'messages/M/fields':['other']}}},{issueReasons:{pending:'unsubmitted decision'}}]){
  test('other unsaved input still blocks correction '+JSON.stringify(options),async()=>{
    const c=callback(options);await c.extract(true);assert.equal(c.state.calls.length,0);assert.ok(c.state.error);
  });
}
test('ordinary extraction cannot consume a correction supplement',async()=>{
  const c=callback();await c.extract(false);assert.equal(c.state.calls.length,0);assert.match(c.state.error,/未提交/);
});
test('status renders concurrent categories and separates review from acceptance',()=>{
  const ui=loadSource(component);
  const html=renderToStaticMarkup(createElement(ui.RequirementReviewStatus,{draft:{status:'extraction_invalid',
    diagnostic_summary:{draft_available:true,can_review:false,can_generate:false,strictly_accepted:false,
      categories:{structure_error:{count:2,blocking:2},unsupported_semantics:{count:1,blocking:1},review_hint:{count:3,blocking:0}}},
    issues:[],diagnostic_groups:[{group_id:'shared-ref',cause:{reference:'MissingValue'},uses:[{target:'messages/M/fields'},{target:'states/S/fields'}]}]}}));
  for(const text of ['结构错误','不支持语义','依据需要核对','严格接受：否','用户确认解释不等于','messages/M/fields','states/S/fields'])assert.ok(html.includes(text),text);
});

test('single decision request stays at 64 while host history can span batches',()=>{
  const d={review_version:helpers.structuredReviewVersion,status:'needs_outline_confirmation',ready_to_resolve:true,
    draft_sha256:'a'.repeat(64),input:{natural_language:'Public source'},
    issues:Array.from({length:65},(_,i)=>({issue_id:'question-'+i,authority:'model_proposal'}))};
  const reasons=Object.fromEntries(d.issues.map(i=>[i.issue_id,'Already specified in the public source.']));
  assert.throws(()=>helpers.structuredReviewResponse(d,{},true,'Public source',reasons),/64.*分批/);
  delete reasons['question-64'];
  assert.equal(helpers.structuredReviewResponse(d,{},true,'Public source',reasons).issue_decisions.length,64);
});
