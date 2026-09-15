import test from 'node:test';
import assert from 'node:assert/strict';
import {fileURLToPath} from 'node:url';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {loadSource} from './helpers/render-source.mjs';

const mod = loadSource(fileURLToPath(new URL('../app/components/StructuredRequirementFields.tsx', import.meta.url)));
export const fixture = {
  clarification_id:'layout-public-fixture', status:'extraction_invalid',
  sections:{participants:{rows:[{id:'roles/Alice',value:{role_id:'Alice'}}]},
    cryptography:{rows:[{id:'authentications/Sig',value:{message_ref:'Wrong'},origin:'model_proposal',source_spans:[{quote:'Bob signs the challenge.'}]}]}},
  editable_fields:[{target:'authentications/Sig/message_ref',section:'cryptography',value:'Wrong',format:'scalar',allowed_values:['Challenge']},
    {target:'authentications/Sig2/fields',section:'cryptography',value:['nonce'],format:'json',allowed_values:null}],
  issues:[{target:'authentications/Sig/message_ref',question:'请选择已声明的签名内容。',authority:'host_diagnostic',blocking:true}]
};

test('category editor groups each field once and keeps unrepresented objects editable',()=>{
  const groups=mod.reviewObjectGroups(fixture,'cryptography');
  assert.deepEqual(groups.map(g=>g.id),['authentications/Sig','authentications/Sig2']);
  assert.deepEqual(groups.map(g=>g.fields.map(f=>f.target)),[['authentications/Sig/message_ref'],['authentications/Sig2/fields']]);
});

test('first problem category opens, other categories collapse without removing editors',()=>{
  const html=renderToStaticMarkup(createElement(mod.StructuredRequirementFields,{draft:fixture,edits:{},disabled:false,onChange(){}}));
  assert.match(html,/<details[^>]*class="review-category"[^>]*open=""/);
  assert.equal((html.match(/class="review-category" open=""/g)||[]).length,1);
  assert.match(html,/按类别核对与修改/);
  assert.match(html,/依据与原始数据/);
  assert.match(html,/请选择已声明的签名内容/);
  assert.equal((html.match(/aria-label="authentications\/Sig\/message_ref"/g)||[]).length,1);
  assert.match(html,/aria-label="authentications\/Sig2\/fields"/);
});

test('busy editor disables fields and preserves staged differences',()=>{
  const html=renderToStaticMarkup(createElement(mod.StructuredRequirementFields,{draft:fixture,
    edits:{'authentications/Sig/message_ref':'Challenge'},disabled:true,onChange(){}}));
  assert.match(html,/<select[^>]*disabled=""/);
  assert.match(html,/修改前/); assert.match(html,/修改后/);
  assert.doesNotMatch(html,/确认并固定/);
});
