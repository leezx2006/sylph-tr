"use client";

import {useEffect, useRef, useState} from 'react';
import {assertImportedReview, reviewImportRequest, ReviewRequestGate} from '../lib/requirementClarification';
import type {ClarificationRecord} from '../lib/requirementClarification';

type Props = {
  api: {getRequirementClarification(id: string): Promise<ClarificationRecord>;
    prepareRequirementClarification(payload: Record<string, unknown>): Promise<ClarificationRecord>};
  source: string; protocolId: string; disabled: boolean; parentId?: string; taskMode?: string;
  requestGate: ReviewRequestGate;
  onImported: (record: ClarificationRecord) => void;
};

export function RequirementDraftImport(props: Props) {
  const [identity, setIdentity] = useState('');
  const [text, setText] = useState('');
  // Preserve the user's import text while replacing the request session when
  // its binding changes. Unmounting invalidates late responses immediately.
  return <RequirementDraftImportSession key={JSON.stringify([props.source, props.protocolId, props.taskMode, props.disabled])}
    {...props} identity={identity} text={text} setIdentity={setIdentity} setText={setText} />;
}

function RequirementDraftImportSession({api, source, protocolId, disabled, parentId, taskMode, requestGate, onImported,
  identity, text, setIdentity, setText}: Props & {
    identity: string; text: string; setIdentity: (value: string) => void; setText: (value: string) => void;
  }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<ClarificationRecord | null>(null);
  const gate = useRef(new ReviewRequestGate());
  useEffect(() => {
    const session = gate.current;
    return () => session.invalidate();
  }, []);

  async function submit() {
    if (disabled || busy) return;
    const outer = requestGate.begin();
    if (outer === null) {setError('已有需求请求正在处理，请稍后再导入。'); return;}
    const serial = gate.current.begin();
    if (serial === null) {requestGate.finish(outer); return;}
    const current = () => gate.current.isCurrent(serial) && requestGate.isCurrent(outer);
    setBusy(true); setError('');
    try {
      const parent = await api.getRequirementClarification(identity.trim() || parentId || '');
      if (!current()) return;
      const request = reviewImportRequest(parent, text, source, protocolId, taskMode);
      const child = await api.prepareRequirementClarification(request);
      assertImportedReview(child, parent);
      if (!current()) return;
      setResult(child); setIdentity(child.clarification_id);
      onImported(child);
    } catch (cause) {
      if (current()) setError(cause instanceof Error ? cause.message : '导入失败，原记录未被覆盖');
    } finally {if (gate.current.isCurrent(serial)) setBusy(false); gate.current.finish(serial); requestGate.finish(outer);}
  }

  return <details className="review-save-panel"><summary>导入修正版草案（不调用模型）</summary>
    <p>先填写与父记录完全相同的原文和协议 ID，再选择带逐项原文引用的 wire-proposal JSON。导入只创建待审核新版本，不确认需求、不生成协议。</p>
    <label>父草案记录 ID<input value={identity} placeholder={parentId ?? '24 位记录 ID'} disabled={disabled || busy}
      onChange={event => setIdentity(event.target.value)} /></label>
    <label>修正版 JSON 文件<input type="file" accept=".json,application/json" disabled={disabled || busy}
      onChange={async event => {
        const file = event.target.files?.[0];
        if (!file) return;
        if (file.size > 256000) {setError('导入文件不能超过 256000 字节。'); return;}
        try {setText(await file.text()); setError('');}
        catch {setError('无法读取文件。');}
      }} /></label>
    <label>或粘贴修正版 JSON<textarea rows={6} value={text} disabled={disabled || busy} maxLength={256000}
      onChange={event => setText(event.target.value)} /></label>
    <button type="button" disabled={disabled || busy || !text.trim() || !/^[0-9a-f]{24}$/.test(identity.trim() || parentId || '')}
      onClick={() => void submit()}>{busy ? '正在导入并检查…' : '导入并重新检查'}</button>
    {error && <p role="alert">{error}</p>}
    {result && <div role="status"><p>已保存未确认草案：<code>{result.clarification_id}</code></p>
      <p>主机直接错误：{result.summary?.direct_errors ?? '未知'}；未知项：{result.summary?.unknowns ?? '未知'}。导入不等于通过安全验证。</p>
      {result.input?.task_mode === 'model_existing' && <p>这是既有协议草案，仅导入和检查；后续仍需文档合同与固定模型路径，不会转换为新协议设计。</p>}
      <details><summary>查看导入结果和待处理问题</summary><pre>{JSON.stringify({semantic_plan: result.semantic_plan, issues: result.issues}, null, 2)}</pre></details>
    </div>}
  </details>;
}
