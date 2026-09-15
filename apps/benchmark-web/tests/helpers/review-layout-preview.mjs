// Isolated public fixture: no backend, user records, model requests or persistence.
import {createServer} from 'node:http';
import {readFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {createElement} from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {loadSource} from './render-source.mjs';
const base=new URL('../../',import.meta.url);
const editor=loadSource(fileURLToPath(new URL('app/components/StructuredRequirementFields.tsx',base)));
const review=loadSource(fileURLToPath(new URL('app/components/ProtocolRequirementReview.tsx',base)));
const draft={clarification_id:'isolated-public-preview',status:'extraction_invalid',summary:{objects:3,direct_errors:1,unknowns:1,model_questions:0},
  sections:{participants:{rows:[{id:'roles/Alice',value:{role_id:'Alice'}},{id:'roles/Bob',value:{role_id:'Bob'}}]},
    cryptography:{rows:[{id:'authentications/BobSignature',origin:'model_proposal',source_spans:[{quote:'Bob 签名 nonce、双方身份与会话上下文。'}],value:{message_ref:'BobToAlice',verification_trust_source:null}}]}},
  editable_fields:[{target:'authentications/BobSignature/message_ref',section:'cryptography',value:'BobToAlice',format:'scalar',allowed_values:['SignedPayload']},
    {target:'authentications/BobSignature/verification_trust_source',section:'cryptography',value:null,format:'scalar',allowed_values:['registered','certificate']},
    {target:'authentications/BobSignature/agreement_fields',section:'cryptography',value:['nonce','Alice','Bob','context'],format:'json'}],
  issues:[{target:'authentications/BobSignature/message_ref',authority:'host_diagnostic',blocking:true,question:'这里应引用被签名的数据，而不是消息步骤。',code:'review.reference_kind'},
    {target:'authentications/BobSignature/verification_trust_source',authority:'host_diagnostic',blocking:true,question:'请明确 Alice 可信获取 Bob 公钥的方式，不能自动补造。'}]};
const html=renderToStaticMarkup(createElement('main',{className:'protocol-review',style:{maxWidth:'880px',margin:'32px auto',padding:'20px'}},
  createElement('p',null,'独立布局样例 · 不连接后端、不保存修改'),
  createElement(review.RequirementReviewStatus,{draft}),
  createElement(editor.StructuredRequirementFields,{draft,edits:{},disabled:false,onChange(){}})));
const css=readFileSync(new URL('app/studio.css',base),'utf8');
const server=createServer((req,res)=>{res.writeHead(200,{'Content-Type':'text/html; charset=utf-8'});res.end(`<!doctype html><html lang="zh-CN"><meta name="viewport" content="width=device-width,initial-scale=1"><title>需求编辑布局 · 独立样例</title><style>body{font-family:system-ui,sans-serif;background:#f6f7f3;--line:#dce2dc;--muted:#718077}${css}</style>${html}</html>`);});
server.listen(8799,'127.0.0.1',()=>console.log('Public layout preview at http://127.0.0.1:8799'));
