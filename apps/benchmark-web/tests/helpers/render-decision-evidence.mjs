// Render actual components against isolated backend HTTP evidence, no browser/service.
import {readFileSync, writeFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {createElement, Fragment} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {loadSource} from './render-source.mjs';
const exchanges=JSON.parse(readFileSync(process.argv[2],'utf8'));
const directory=process.argv[3];
if(!directory || !directory.replaceAll('\\','/').includes('/artifacts/review-decision-flow-20260915'))throw Error('Independent output area required');
const mod=loadSource(fileURLToPath(new URL('../../app/components/ProtocolRequirementReview.tsx',import.meta.url)));
const fields=loadSource(fileURLToPath(new URL('../../app/components/StructuredRequirementFields.tsx',import.meta.url)));
const records=exchanges.filter(x=>x.method==='POST' && x.status===200 && x.response.semantic_plan && !x.response.correction_failed);
for(const [index,exchange] of records.entries()) {
  const draft=exchange.response;
  const html=renderToStaticMarkup(createElement(Fragment,null,
    createElement(mod.RequirementReviewStatus,{draft}),
    createElement(mod.RequirementDecisionControls,{draft,disabled:false,onSubmit(){throw Error('render only');}}),
    createElement(fields.StructuredRequirementFields,{draft,edits:{},buffers:{},disabled:false,onChange(){},onBufferChange(){}})));
  writeFileSync(`${directory}/stage-${index}.html`,'<!doctype html><html lang="zh"><meta charset="utf-8"><title>独立审核组件渲染</title><body>'+html+'</body></html>');
}
console.log(`Rendered ${records.length} real-component stages from offline HTTP evidence.`);
