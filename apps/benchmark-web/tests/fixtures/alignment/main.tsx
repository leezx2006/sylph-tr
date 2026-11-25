import {createRoot} from 'react-dom/client';
import {BenchmarkConsole} from '@/app/BenchmarkConsole';
import {WorkflowWorkspace} from '@/app/components/WorkflowWorkspace';
import '@/app/globals.css';import '@/app/appearance.css';import '@/app/studio.css';
import '@/app/workbench.css';
import '@/app/workbench-flow.css';
const fixture=await fetch('/fixture').then(r=>r.json());
const panel=new URLSearchParams(location.search).get('panel');
createRoot(document.getElementById('root')!).render(<>
  <p role="note" className="fixture-banner">离线契约核验 · 真实组件与当前后端投影 · 提供方和证明工具均未调用</p>
  {panel ? <main className="view"><WorkflowWorkspace workflow={fixture.states.completed} initialPanel={panel}/></main> : <BenchmarkConsole/>}
</>);
