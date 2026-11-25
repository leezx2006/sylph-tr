import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import React from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {loadSource} from './helpers/render-source.mjs';

const root=path.dirname(fileURLToPath(new URL('../package.json',import.meta.url)));
const {SourceInterpretation}=loadSource(path.join(root,'app/components/SourceInterpretation.tsx'));

test('source evidence renders Chinese review cues and field locations without granting proof',()=>{
  const draft={source_sha256:'s',semantic_plan_sha256:'p',source_interpretation:{
    schema_version:'sylph-tr.native-source-interpretation/1.0',status:'needs_review',
    binding:{source_sha256:'s',semantic_plan_sha256:'p'},
    summary:{documents:1,source_segments:1,relations:0,review_cues:1,field_locations:1},
    documents:[{document_id:'original',source_kind:'original',evidence:{mode:'unicode_source_with_chinese_review_cues',
      relations:[],unresolved_cues:[{cue_type:'condition_scope',start:0,end:2,text:'仅当'}]}}],
    mappings:[{target:'messages/M1',citation_ids:['original__source_0001'],source_span:{start:0,end:2,quote:'仅当'}}],
    semantic_fidelity_passed:false,grants_confirmation:false}};
  const html=renderToStaticMarkup(React.createElement(SourceInterpretation,{draft}));
  for(const text of ['原文解释与来源追踪','条件范围','messages/M1','original__source_0001','仍需对照原文审核']) assert.ok(html.includes(text),text);
  assert.ok(!html.includes('已证明安全'));
  draft.source_sha256='changed';
  assert.ok(renderToStaticMarkup(React.createElement(SourceInterpretation,{draft})).includes('历史来源记录'));
});
