"use client";
import {useState} from 'react';
import {observationEnvelope, observationLabels, publicObservation, readObservationEnvelope, type PublicObservation} from '../lib/competitionEvidence';

export function PublicSummaryDownload({url}: {url: string}) {
  if (!url) return null;
  return <>
    <a download="public-observation.json" href={url}>下载公开状态摘要</a>
    <details><summary>无法下载？复制报告文本</summary>
      <p>复制下面的完整文本，保存为 public-observation.json。它与下载链接的内容相同，不授予证明或验收资格。</p>
      <textarea aria-label="公开状态摘要 JSON" readOnly rows={10}
        value={decodeURIComponent(url.slice(url.indexOf(',') + 1))} />
    </details>
  </>;
}

export function CompetitionEvidence({workflow}: {workflow?: unknown}) {
  const [replay,setReplay]=useState<PublicObservation|null>(null);
  const [error,setError]=useState('');
  const [download,setDownload]=useState('');
  const observed=replay ?? (workflow ? publicObservation(workflow) : null);
  async function load(file?: File) {
    if (!file) return;
    setReplay(null);setDownload('');setError('');
    try {
      if (file.size>256000) throw new Error('公开观察报告超过 256 KB。');
      setReplay(await readObservationEnvelope(await file.text()));
    } catch {setError('无法核验报告，请检查格式、大小和内容摘要。');}
  }
  async function exportSummary() {
    if (!observed) return;
    try {
      const envelope=await observationEnvelope(observed);
      setDownload('data:application/json;charset=utf-8,'+encodeURIComponent(JSON.stringify(envelope,null,2)));
      setError('');
    } catch {setError('当前报告无法导出。');}
  }
  return <section className="panel" aria-label="公开观察与回放">
    <h3>公开观察与回放</h3>
    <p role="status">{replay ? '文件回放 · 非实时执行' : workflow ? '后端状态快照 · 本次任务' : '等待导入公开报告'}</p>
    <p>只导出阶段状态、调用数量和源码摘要，不含需求正文、模型提示词、密钥或原始日志。报告不授予证明或验收资格。</p>
    <label>导入公开观察报告<input type="file" accept="application/json,.json" onChange={event=>void load(event.target.files?.[0])} /></label>
    {replay && <><p>内容摘要已核对；文件来源未经认证，尚未与当前源码核对。重新计算摘要不能取得证明资格。</p>
      <button type="button" onClick={()=>{setReplay(null);setDownload('');}}>退出文件回放</button></>}
    {observed && <>
      <p>记录类型：{observed.observation_kind === 'offline_public_preparation' ? '离线编译准备' : '后端状态快照'} · 源码：<code>{observed.source_snapshot ?? '未记录'}</code></p>
      <table><caption>各阶段独立结果</caption><thead><tr><th>案例</th><th>需求</th><th>编译</th><th>独立核对</th><th>安全目标</th><th>执行</th></tr></thead>
        <tbody>{observed.cases.map((row,index)=><tr key={`${row.case_id}-${index}`}><th>{row.case_id}</th>
          {[row.requirement,row.compilation,row.source_target,row.security,row.execution_state].map((v,i)=><td key={i}>{observationLabels[v]}</td>)}</tr>)}</tbody></table>
      <p>模型调用：{observed.counts.model_calls ?? '未记录'} · Tamarin 调用：{observed.counts.tamarin_calls ?? '未记录'}。数量不等于成功率。</p>
      <button type="button" onClick={()=>void exportSummary()}>准备公开状态摘要</button>
      <PublicSummaryDownload url={download} />
    </>}
    {error && <p role="alert">{error}</p>}
  </section>;
}
