import {createRoot} from 'react-dom/client';
import {useState} from 'react';
import {ProtocolRequirementReview} from '@/app/components/ProtocolRequirementReview';
import {TaskStudio} from '@/app/components/TaskStudio';
import {WorkflowPipelineView} from '@/app/components/WorkflowPipeline';
import {JsonViewer} from '@/app/components/Primitives';
import {BenchmarkConsole} from '@/app/BenchmarkConsole';
import type {SylphApi} from '@/app/lib/api';
import type {ClarificationRecord} from '@/app/lib/requirementClarification';
import '@/app/globals.css';
import '@/app/appearance.css';
import '@/app/studio.css';
import '@/app/workbench.css';
import '@/app/workbench-flow.css';

const fixtures = await fetch('/fixture').then(r=>r.json());
const fixture = fixtures.parent as ClarificationRecord;
const calls: string[] = [];
const api = {
  baseUrl: '/offline-fixture',
  async getRequirementClarification(id: string) {calls.push('read'); return {...fixture, clarification_id:id};},
  async prepareRequirementClarification() {
    calls.push('save');
    const mode = new URLSearchParams(location.search).get('save');
    if (mode === 'network') throw new Error('测试连接中断：输入应保留');
    if (mode === 'slow') await new Promise(resolve=>setTimeout(resolve,300));
    return fixtures.failed;
  },
  async resolveRequirementClarification() {calls.push('confirm'); throw new Error('fixture 不签发确认或证书');},
  async startRequirementExtraction() {calls.push('model'); throw new Error('禁止模型调用');},
} as unknown as SylphApi;
Object.assign(window, {fixtureCalls:calls});

function App() {
  const [source,setSource] = useState(fixture.input!.natural_language);
  const [view,setView] = useState('review');
  const [applied,setApplied] = useState(0);
  const workflow = fixtures.workflows?.[view] ?? {workflow_id:'fixture-unverified',state:'timeout',accepted:true};
  return <main className="view" style={{maxWidth:1100,margin:'auto'}}>
    <p role="note">离线 UI 核验 · 真实组件与公开开发 fixture · 无真实模型或协议证明结果</p>
    <label>核验视图<select value={view} onChange={e=>setView(e.target.value)}><option value="review">需求编辑</option>
      {Object.keys(fixtures.workflows ?? {}).map(key=><option key={key} value={key}>{key}</option>)}</select></label>
    {view === 'review' ? <><label>当前原文<textarea aria-label="当前原文" value={source} onChange={e=>setSource(e.target.value)}/></label>
      <ProtocolRequirementReview api={api} source={source} protocolId={fixture.input!.protocol_id} provider="fixture" model="fixture" reasoning="low" disabled={false}
        onApply={()=>setApplied(n=>n+1)} onInvalidate={()=>{}}/><output>应用次数：{applied}</output></> :
      <TaskStudio workflow={workflow} lane="semantic_action" state={workflow.state} setup={<p>公开开发 fixture</p>}
        audit={<WorkflowPipelineView pipeline={fixtures.pipeline} result={workflow}/>}/>}
    <JsonViewer value={{fixture:'long-content',text:'长内容'.repeat(500),sha256:'a'.repeat(64)}} label="复制下载核验"/>
  </main>;
}
createRoot(document.getElementById('root')!).render(new URLSearchParams(location.search).has('workspace') ?
  <><p role="note">真实工作台组件 · 本次仅核验离线界面，API 由本机测试替身返回不可用</p><BenchmarkConsole/></> : <App/>);
