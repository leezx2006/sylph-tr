// Public, independent UI fixture. All API methods below are fixed test responses.
import React, {useState} from 'react';
import {createRoot} from 'react-dom/client';
import {ProtocolRequirementReview} from '../../app/components/SemanticPlanRequirementReview';
import {rememberRequirementReview, structuredReviewVersion, type ClarificationRecord} from '../../app/lib/structuredRequirementClarification';
import type {SylphApi} from '../../app/lib/api';
import '../../app/studio.css';

const source='Bob signs the challenge and both identities.';
let record: ClarificationRecord={schema_version:'sylph-tr.requirement-clarification/1.0',review_kind:'protocol_requirement_outline',
  review_version:structuredReviewVersion,clarification_id:'a'.repeat(24),draft_sha256:'b'.repeat(64),
  status:'needs_outline_confirmation',ready_to_resolve:true,accepted:false,semantic_fidelity_passed:false,
  input:{natural_language:source,protocol_id:'PublicUIFixture',task_mode:'synthesize_new'},
  sections:{cryptography:{text:'',status:'proposed',question:'',source_spans:[],rows:[{id:'authentications/Sig',value:{agreement_fields:['challenge']}}]}},
  editable_fields:[{target:'authentications/Sig/agreement_fields',section:'cryptography',value:['challenge'],before_sha256:'c'.repeat(64),format:'json',allowed_values:null}],
  correction_fields:[{target:'authentications/Sig/agreement_fields',section:'cryptography',operation:'replace',value:['challenge'],before_sha256:'c'.repeat(64),format:'json',description:'修正签名绑定字段'}],issues:[]};
await rememberRequirementReview(localStorage,'/independent-ui-fixture',record);
function Harness() {
  const [calls,setCalls]=useState<unknown[]>([]);
  const [fail,setFail]=useState(false);
  const api={baseUrl:'/independent-ui-fixture',getRequirementClarification:async()=>record,
    prepareRequirementClarification:async(body: {intent:string;patches:Array<{value:unknown}>})=>{
      setCalls(old=>[...old,body]);
      if(fail) throw new Error('独立测试：模拟保存失败');
      if(body.intent!=='patch_structured_review') throw new Error('Test forbids model calls');
      record={...record,clarification_id:'d'.repeat(24),draft_sha256:'e'.repeat(64),
        editable_fields:record.editable_fields!.map(field=>({...field,value:body.patches[0].value})),
        sections:{...record.sections,cryptography:{...record.sections!.cryptography,rows:[{id:'authentications/Sig',value:{agreement_fields:body.patches[0].value}}]}}};
      return record;
    },resolveRequirementClarification:async(id:string,body:unknown)=>{
      setCalls(old=>[...old,{id,body}]);
      record={...record,status:'resolved_requires_fidelity_review',resolution_sha256:'f'.repeat(64)};return record;
    }} as unknown as SylphApi<ClarificationRecord>;
  return <main style={{maxWidth:850,margin:'32px auto',padding:20}}>
    <p>独立交互测试 · 固定响应 · 无真实模型和后端</p>
    <label><input type="checkbox" checked={fail} onChange={e=>setFail(e.target.checked)}/>模拟保存失败</label>
    <ProtocolRequirementReview api={api} source={source} protocolId="PublicUIFixture" provider="test" model="fixed" reasoning="low"
      disabled={false} onApply={()=>{}} onInvalidate={()=>{}}/>
    <h3>测试请求记录</h3><pre aria-label="测试请求记录">{JSON.stringify(calls,null,2)}</pre>
  </main>;
}
createRoot(document.getElementById('root')!).render(<Harness/>);
