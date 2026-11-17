"use client";

import { useEffect, useRef, useState } from "react";
import type { SylphApi } from "../lib/api";
import { outlineLabels, outlineResponse, type ClarificationRecord, type OutlineAnswers, type StructureAnswers, type SourceReview } from "../lib/requirementClarification";
import { StructuredFactFields, StructuredObjectScopes } from "./StructuredFactFields";
import { frozenDocumentModelRequest, type FrozenDocumentModel } from "../lib/frozenDocumentModel";
export { StructuredFactFields } from "./StructuredFactFields";

type OutlineFormat = "structured_v1" | "structured_v2_3";

export function requirementExtractionBody({source, protocolId, provider, model, reasoning, authorize,
  outlineFormat, frozenModel, boundedReview=false}: {source: string; protocolId: string; provider: string; model: string;
  reasoning: string; authorize: boolean; outlineFormat: string; frozenModel?: FrozenDocumentModel | null; boundedReview?: boolean}) {
  if (outlineFormat !== "structured_v1" && outlineFormat !== "structured_v2_3")
    throw new Error("不支持的需求提取格式。");
  return {intent: "extract_protocol_requirements", natural_language: source,
    ...(frozenModel ?? {}), protocol_id: protocolId,
    task_mode: frozenModel ? "model_existing" : "synthesize_new",
    provider, model, reasoning_effort: reasoning, confirm_model_calls: authorize,
    outline_format: outlineFormat,
    ...(outlineFormat==='structured_v2_3' && boundedReview ? {source_agreement_gate:true,object_registry_gate:true} : {})};
}

export function SourceReviewPanel({review, draft, disabled, onDecision, onReviewed, onRepair}: {
  review: SourceReview; draft: ClarificationRecord; disabled: boolean;
  onDecision: (id:string,state:string,reason:string) => void; onReviewed: () => void; onRepair: () => void;
}) {
  const [choices,setChoices] = useState<Record<string,string>>({});
  const [reasons,setReasons] = useState<Record<string,string>>({});
  const [checked,setChecked] = useState(false);
  const labels = {pending_review:'待复核',confirmed_error:'确认错误',dismissed:'排除误报',inconclusive:'仍不确定'};
  const facts = Object.values(draft.structure?.modules ?? {}).flatMap(b => Object.values(b).flat());
  return <fieldset disabled={disabled} aria-label="来源疑点复核">
    <legend>来源疑点复核</legend>
    <p>模型提出的是疑点。草稿已保存；复核完成不等于语义保真或安全验证通过。</p>
    {review.findings.length===0 && <p>模型未发现疑点，仍需检查原文后确认。</p>}
    {review.findings.map(row => <div key={row.id}>
      <strong>{labels[row.state]}：{row.finding.reason}</strong>
      <p>{row.finding.candidate_gap ? `候选缺口：${row.finding.candidate_gap}` : `候选含义：${row.finding.candidate_interpretation}`}</p>
      <p>模型对原文的解释：{row.finding.source_interpretation}</p>
      {(row.finding.source_segment_ids ?? (row.finding.source_segment_id ? [row.finding.source_segment_id] : [])).map(id => {
        const segment = review.source_segments?.[id];
        return <div key={id}>原文片段：{id}
          {segment && <><small>{typeof segment === 'string' ? '' : ` ${segment.document_id} · ${segment.source_kind}`}</small>
            <blockquote>{typeof segment === 'string' ? segment : segment.text}</blockquote></>}
        </div>;
      })}
      {row.finding.fact_id && <details><summary>核对原文</summary>{facts.find(f=>f.id===row.finding.fact_id)?.source.spans.map((span,i)=><blockquote key={i}>{span.quote}</blockquote>)}</details>}
      <label>复核结论<select value={choices[row.id] ?? ''} onChange={e=>setChoices(v=>({...v,[row.id]:e.target.value}))}>
        <option value="">请选择</option><option value="confirmed_error">确认错误</option>
        <option value="dismissed">排除误报</option><option value="inconclusive">仍不确定</option>
      </select></label>
      <label>复核理由<textarea value={reasons[row.id] ?? ''} onChange={e=>setReasons(v=>({...v,[row.id]:e.target.value}))}/></label>
      <button type="button" disabled={!choices[row.id] || !reasons[row.id]?.trim()}
        onClick={()=>onDecision(row.id,choices[row.id],reasons[row.id])}>保存此项复核</button>
    </div>)}
    <label><input type="checkbox" checked={checked} onChange={e=>setChecked(e.target.checked)}/>我已核对当前候选的原文依据</label>
    <button type="button" disabled={!checked || review.findings.some(r=>r.state!=='dismissed')}
      onClick={onReviewed}>完成当前版本来源复核</button>
    <button type="button" disabled={!review.findings.some(r=>r.state==='confirmed_error' && r.finding.path)}
      onClick={onRepair}>修正确认的错误（调用模型，最多两次请求）</button>
    <p>若原文内容被漏提，或被标成未知，可在下方提交人工修订候选；新版本仍须重新审核。</p>
  </fieldset>;
}

export function ManualRevisionPanel({editor, disabled, onSubmit}: {
  editor: NonNullable<ClarificationRecord['revision_editor']>; disabled: boolean;
  onSubmit: (candidateText: string, evidenceText: string) => void;
}) {
  const [candidateText,setCandidateText] = useState(JSON.stringify(editor.candidate,null,2));
  const [evidenceText,setEvidenceText] = useState('[]');
  return <fieldset disabled={disabled} aria-label="人工修订候选">
    <legend>人工修订候选</legend>
    <p>修改完整候选 JSON，并为每个改动的事实、对象、陈述、关系或栏目填写一条依据。提交后主机会完整检查，新版本从待审核开始。</p>
    <label>候选 JSON<textarea rows={16} value={candidateText} onChange={e=>setCandidateText(e.target.value)}/></label>
    <label>改动依据 JSON<textarea rows={7} value={evidenceText} onChange={e=>setEvidenceText(e.target.value)}/></label>
    <p>依据格式：{`[{"kind":"fact","id":"事实ID","source_segment_ids":["source_0001"],"reason":"原文明示的内容"}]`}</p>
    <details><summary>查看原文片段 ID</summary><ul>{editor.source_segments.map(segment =>
      <li key={segment.id}>{segment.id}：{segment.text}</li>)}</ul></details>
    <button type="button" onClick={()=>onSubmit(candidateText,evidenceText)}>提交新候选并重新筛查来源（调用模型）</button>
  </fieldset>;
}

export function StructuredLogicGroups({draft}: {draft: ClarificationRecord}) {
  const groups = draft.structure?.logic_groups ?? [];
  if (!groups.length) return null;
  return <section aria-label="原文备选条件">
    <p>原文备选条件尚未选择；确认摘要不会替模型选定其中一个方案。</p>
    <ul>{groups.map(group => <li key={group.id}>
      <strong>{group.operator === "exactly_one" ? "恰好一种" : "至少一种"}</strong>（{group.id}）
      <ul>{group.alternatives.map(alternative => <li key={alternative.id}>
        {alternative.text}（关联对象：{alternative.object_ids.join("、")}）
      </li>)}</ul>
      <small>对应陈述：{group.statement_ids.join("、")}</small>
      <details><summary>原文位置</summary>{group.source.spans.map((span, index) =>
        <blockquote key={index}>{span.quote}</blockquote>)}</details>
    </li>)}</ul>
  </section>;
}

export function confirmationMessage(draft: ClarificationRecord, frozenModel: boolean) {
  if (frozenModel) return "需求已确认并绑定。尚未证明安全，尚未通过保真审核。可使用下方按钮验证固定模型。";
  if (draft.structure?.logic_groups?.length)
    return "需求已确认并绑定。原文备选条件尚未选择，当前暂不能直接生成；须先完成来源审核与受支持的建模选择。";
  return "需求已确认并绑定。尚未证明安全，尚未通过保真审核。可使用下方按钮开始生成。";
}

export function OutlineFields({draft, answers, disabled, onChange, structureAnswers = {}, onStructureChange = () => {}}: {
  draft: ClarificationRecord; answers: OutlineAnswers; disabled: boolean;
  onChange: (key: string, value: {text: string; retain_unknown: boolean}) => void;
  structureAnswers?: StructureAnswers; onStructureChange?: (key: string, value: StructureAnswers[string]) => void;
}) {
  return <div>
    <p>这是可编辑的需求解释，不是证明结论。引文只核对原文位置；确认后仍需独立保真审核。</p>
    {draft.structure && <StructuredObjectScopes draft={draft} answers={structureAnswers} disabled={disabled} onChange={onStructureChange} />}
    {Object.entries(outlineLabels).map(([key, label]) => {
      const section = draft.sections?.[key];
      const answer = answers[key] ?? {text: section?.text ?? "", retain_unknown: false};
      return <fieldset key={key} disabled={disabled}>
        <legend>{label} · {section?.status === "unknown" ? "原文未明确" : "待检查的提取结果"}</legend>
        <label>需求内容<textarea rows={3} maxLength={3000} value={answer.text}
          onChange={event => onChange(key, {...answer, text: event.target.value})} /></label>
        {section?.question && <p>待澄清：{section.question}</p>}
        {section?.source_spans?.length ? <details><summary>对应原文</summary>
          {section.source_spans.map((span, index) => <blockquote key={index}>{span.quote}</blockquote>)}
        </details> : <small>没有原文依据。填写内容将记录为用户补充，不冒充原文提取。</small>}
        <label><input type="checkbox" checked={answer.retain_unknown}
          onChange={event => onChange(key, {...answer, retain_unknown: event.target.checked})} />此项尚不完整，明确保留未知（不授权模型自行补造）</label>
        {draft.structure && <StructuredFactFields draft={draft} moduleKey={key} answers={structureAnswers} disabled={disabled} onChange={onStructureChange} />}
      </fieldset>;
    })}
  </div>;
}

export function ProtocolRequirementReview({api, source, protocolId, provider, model, reasoning, disabled, onApply, onInvalidate, frozenModel}: {
  api: SylphApi; source: string; protocolId: string; provider: string; model: string; reasoning: string;
  disabled: boolean; onApply: (record: ClarificationRecord) => void; onInvalidate: () => void;
  frozenModel?: FrozenDocumentModel | null;
}) {
  const [draft, setDraft] = useState<ClarificationRecord | null>(null);
  const [answers, setAnswers] = useState<OutlineAnswers>({});
  const [structureAnswers, setStructureAnswers] = useState<StructureAnswers>({});
  const [confirmed, setConfirmed] = useState(false);
  const [authorize, setAuthorize] = useState(false);
  const [outlineFormat, setOutlineFormat] = useState<OutlineFormat>("structured_v1");
  const [boundedReview,setBoundedReview] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [restoreId, setRestoreId] = useState(() => {
    try { return typeof window === 'undefined' ? '' : window.sessionStorage.getItem(`sylph-layer1:${api.baseUrl}`) ?? ''; }
    catch { return ''; }
  });
  const [revisionEditor,setRevisionEditor] = useState<ClarificationRecord['revision_editor'] | null>(null);
  const alive = useRef(true);
  const submitting = useRef(false);
  const pending = draft?.status === 'queued' || draft?.status === 'running';
  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);
  useEffect(() => {
    if (!pending || !draft) return;
    let stopped = false;
    let timer: ReturnType<typeof setTimeout>;
    const identity = draft.clarification_id;
    async function poll() {
      try {
        const result = await api.getRequirementClarification(identity);
        if (stopped || !alive.current) return;
        if (result.status === 'queued' || result.status === 'running') {
          timer = setTimeout(poll, 2000);
        } else { acceptRestored(result); }
      } catch (cause) {
        if (!stopped && alive.current) setError(`状态查询中断，记录 ${identity} 已保留，可用恢复入口继续查询。${cause instanceof Error ? cause.message : ''}`);
      }
    }
    timer = setTimeout(poll, 1000);
    return () => { stopped = true; clearTimeout(timer); };
  }, [api, pending, draft?.clarification_id, source, protocolId, frozenModel]);

  async function extract() {
    if (submitting.current || pending) return;
    submitting.current = true;
    onInvalidate(); setDraft(null); setAnswers({}); setStructureAnswers({}); setRevisionEditor(null);
    setBusy(true); setError(""); setConfirmed(false);
    try {
      const identity = Array.from(crypto.getRandomValues(new Uint8Array(12)), n=>n.toString(16).padStart(2,'0')).join('');
      setRestoreId(identity);
      try { window.sessionStorage.setItem(`sylph-layer1:${api.baseUrl}`, identity); } catch { /* ID stays visible. */ }
      const result = await api.submitRequirementExtraction(requirementExtractionBody({
        source, protocolId, provider, model, reasoning, authorize, outlineFormat, frozenModel, boundedReview}), identity);
      if (!alive.current) return;
      setDraft(result);
      setAnswers(Object.fromEntries(Object.keys(outlineLabels).map(key => [key, {text: result.sections?.[key]?.text ?? "", retain_unknown: false}])));
    } catch (cause) {
      if (!alive.current) return;
      setError(cause instanceof Error ? cause.message : "提取失败");
      const identity = (cause as {clarification_id?: string})?.clarification_id;
      if (identity && /^[0-9a-f]{24}$/.test(identity)) {
        setRestoreId(identity);
        try { acceptRestored(await api.getRequirementClarification(identity)); }
        catch { /* The saved ID remains available if the follow-up read fails. */ }
      }
    }
    finally { submitting.current = false; if (alive.current) setBusy(false); }
  }

  async function confirm() {
    if (!draft) return;
    setBusy(true); setError("");
    try {
      const result = await api.resolveRequirementClarification(draft.clarification_id, outlineResponse(draft, answers, confirmed, source, structureAnswers));
      if (frozenModel) frozenDocumentModelRequest(frozenModel, 180, result);
      if (!alive.current) return;
      setDraft(result); onApply(result);
    } catch (cause) { if (alive.current) setError(cause instanceof Error ? cause.message : "确认失败"); }
    finally { if (alive.current) setBusy(false); }
  }

  function acceptRestored(result: ClarificationRecord) {
      const boundSource = result.status === "resolved_requires_fidelity_review" ? result.original_source : result.input?.natural_language;
      const boundProtocol = result.generation_input?.protocol_id ?? result.input?.protocol_id;
      const boundMode = result.generation_input?.task_mode ?? result.input?.task_mode;
      const working = result.schema_version === 'sylph-tr.layer1-working-candidate/1.0'
        && result.status === 'working_candidate' && result.ready_to_resolve === false;
      if ((!working && result.review_kind !== "protocol_requirement_outline") || boundSource !== source || boundProtocol !== protocolId || boundMode !== (frozenModel ? "model_existing" : "synthesize_new"))
        throw new Error("记录不属于当前原文和协议 ID，不能应用。");
      if (frozenModel && result.status === "resolved_requires_fidelity_review") frozenDocumentModelRequest(frozenModel, 180, result);
      if (!alive.current) return;
      onInvalidate();
      setDraft(result); setConfirmed(false);
      setRevisionEditor(null);
      setOutlineFormat(result.input?.outline_format === "structured_v2_3" ? "structured_v2_3" : "structured_v1");
      setStructureAnswers({});
      setAnswers(Object.fromEntries(Object.keys(outlineLabels).map(key => [key, {text: result.sections?.[key]?.text ?? "", retain_unknown: false}])));
      if (result.status === "resolved_requires_fidelity_review") onApply(result);
  }

  async function restore() {
    setBusy(true); setError("");
    try {
      acceptRestored(await api.getRequirementClarification(restoreId));
    } catch (cause) { if (alive.current) setError(cause instanceof Error ? cause.message : "恢复失败"); }
    finally { if (alive.current) setBusy(false); }
  }

  async function reviewSource(id?:string, state?:string, reason?:string, repair=false) {
    if (!draft) return;
    const review = draft.source_review_current ?? draft.source_review;
    if (!review) return;
    setBusy(true); setError(''); setConfirmed(false); onInvalidate();
    try {
      if (repair) {
        const result = await api.resolveRequirementClarification(draft.clarification_id,
          {action:'repair_source',review_sha256:review.review_sha256,confirm_model_calls:true});
        if (!alive.current) return;
        setDraft(result); setRevisionEditor(null); setStructureAnswers({});
        setAnswers(Object.fromEntries(Object.keys(outlineLabels).map(k=>[k,{text:result.sections?.[k]?.text ?? '',retain_unknown:false}])));
      } else {
        const finding = review.findings.find(r=>r.id===id);
        const result = await api.reviewRequirementSource(draft.clarification_id,
          {review_sha256:review.review_sha256,source_assessment:id ? 'not_reviewed' : 'reviewed',
           decisions:finding ? [{id,state,reason,source_segment_ids:finding.finding.source_segment_ids ?? [finding.finding.source_segment_id]}] : []});
        if (alive.current) setDraft({...draft,source_review_current:result});
      }
    } catch(cause) { if (alive.current) setError(cause instanceof Error ? cause.message : '来源复核失败'); }
    finally { if (alive.current) setBusy(false); }
  }

  async function openManualRevision() {
    if (!draft) return;
    setBusy(true); setError('');
    try {
      const current = await api.getRequirementClarification(draft.clarification_id);
      if (!current.revision_editor) throw new Error('当前记录没有可编辑的六模块候选。');
      if (alive.current) {setDraft(current); setRevisionEditor(current.revision_editor);}
    } catch(cause) {if (alive.current) setError(cause instanceof Error ? cause.message : '读取候选失败');}
    finally {if (alive.current) setBusy(false);}
  }

  async function submitManualRevision(candidateText:string,evidenceText:string) {
    if (!draft || !revisionEditor) return;
    setBusy(true); setError(''); setConfirmed(false); onInvalidate();
    try {
      const candidate = JSON.parse(candidateText);
      const change_evidence = JSON.parse(evidenceText);
      const review = draft.source_review_current ?? draft.source_review;
      const child = await api.resolveRequirementClarification(draft.clarification_id,{
        action:'submit_revision', parent_draft_sha256:draft.draft_sha256,
        parent_candidate_sha256:revisionEditor.candidate_sha256,
        parent_review_sha256:review?.review_sha256 ?? null,
        candidate,change_evidence,confirm_model_calls:true});
      if (!alive.current) return;
      setDraft(child); setRevisionEditor(null); setStructureAnswers({});
      setAnswers(Object.fromEntries(Object.keys(outlineLabels).map(k=>[k,{text:child.sections?.[k]?.text ?? '',retain_unknown:false}])));
    } catch(cause) {if (alive.current) setError(cause instanceof Error ? cause.message : '人工修订提交失败');}
    finally {if (alive.current) setBusy(false);}
  }

  async function openManualChild() {
    if (!draft?.manual_revision_child_id) return;
    setBusy(true); setError('');
    try {
      const child = await api.getRequirementClarification(draft.manual_revision_child_id);
      if (child.input?.natural_language !== source || child.input?.protocol_id !== protocolId)
        throw new Error('修订后的记录与当前原文不匹配。');
      if (!alive.current) return;
      onInvalidate(); setDraft(child); setRevisionEditor(null); setConfirmed(false); setStructureAnswers({});
      setAnswers(Object.fromEntries(Object.keys(outlineLabels).map(k=>[k,{text:child.sections?.[k]?.text ?? '',retain_unknown:false}])));
    } catch(cause) {if (alive.current) setError(cause instanceof Error ? cause.message : '读取修订版本失败');}
    finally {if (alive.current) setBusy(false);}
  }

  return <section className="requirement-clarification" aria-label="六类需求审核">
    <h3>{frozenModel ? "核对既有协议的需求解释" : "先整理需求，再生成协议"}</h3>
    <p>{frozenModel ? "可选：从原文提取六类草案，经你审核后，与导入的固定模型一起检查。" : "原文 → 自动提取六类草案 → 你确认或补充 → 固定需求版本 → 生成与验证。"}</p>
    <p>{frozenModel ? "提取草案需要调用模型；后续验证仍使用导入的固定模型，不启用搜索或自动修复。" : "核对角色、消息和安全目标后固定需求版本，再开始生成。"}</p>
    {disabled ? <p>已注册任务、导入环境或固定模型沿用原有需求绑定；运行中不能更改需求。</p> : <>
      <details className="studio-settings"><summary>高级提取与来源复核设置</summary>
      <label>提取格式<select value={outlineFormat} disabled={busy || pending} onChange={event => {
        setOutlineFormat(event.target.value as OutlineFormat);
        onInvalidate(); setDraft(null); setAnswers({}); setStructureAnswers({}); setRevisionEditor(null); setConfirmed(false);
      }}>
        <option value="structured_v1">兼容模式：结构化六栏目</option>
        <option value="structured_v2_3">来源片段与备选逻辑（实验）</option>
      </select></label>
      {outlineFormat === "structured_v2_3" && <p>会逐句标注来源并保留“或”等未选择的条件；确认草案仍不等于来源保真审核或允许生成。</p>}
      {outlineFormat === 'structured_v2_3' && <label><input type="checkbox" checked={boundedReview} disabled={busy || pending}
        onChange={e=>{setBoundedReview(e.target.checked);setDraft(null);setConfirmed(false);onInvalidate();}}/>
        启用共享对象表和来源疑点复核（提取最多 7 次模型请求，修正最多两轮）</label>}
      </details>
      <label><input type="checkbox" checked={authorize} disabled={busy}
        onChange={event => setAuthorize(event.target.checked)} />允许调用当前模型提取一次草案（{provider === "deepseek" ? "DeepSeek API 会计费" : "使用已配置的 App 模型"}）；此操作不生成协议、不运行证明。</label>
      <button type="button" disabled={busy || pending || !authorize || !source.trim()} onClick={() => void extract()}>
        {busy ? "正在处理…" : "1. 提取六类需求草案"}</button>
      <details><summary>恢复已有需求审核记录</summary>
        <input aria-label="需求审核记录 ID" value={restoreId} onChange={event => setRestoreId(event.target.value)} />
        <button type="button" disabled={busy || !/^[0-9a-f]{24}$/.test(restoreId)} onClick={() => void restore()}>读取并核对原文</button>
      </details>
    </>}
    {error && <p role="alert">{error}</p>}
    {restoreId && !draft && <p>提取记录：{restoreId}。网络中断后可用此 ID 查询结果。</p>}
    {draft && <><p>需求记录：{draft.clarification_id}</p>
      {pending && <p role="status">后台正在处理，页面会查询结果。关闭或刷新页面不会重新发起模型调用；可凭上面的记录 ID 恢复查询。</p>}
      {draft.execution?.error && <p role="alert">{draft.execution.error}</p>}
      {draft.status === 'working_candidate' && <p role="status">提取结果已保存，尚未形成结构有效草稿。可查看诊断并提交修订，当前不能确认交接。</p>}
      {!!draft.inspection?.diagnostics.length && <details open><summary>当前候选诊断</summary>
        <ul>{draft.inspection.diagnostics.map((row,index)=><li key={index}>{row.code}：{row.path} {row.reason}</li>)}</ul>
      </details>}
      {draft.structure && <details><summary>共享对象和跨栏目关系</summary>
        <ul>{draft.structure.objects.map(object => <li key={object.id}>{object.name}（{object.id}），范围：{String(object.scope.value ?? "未知")}</li>)}</ul>
        <ul>{draft.structure.relations.map(relation => <li key={relation.id}>{relation.from_id} → {relation.to_id}（{relation.kind}）</li>)}</ul>
        <StructuredLogicGroups draft={draft} />
      </details>}
      {!!draft.consistency?.diagnostics.length && <p role="status">发现 {draft.consistency.diagnostics.length} 项结构检查或待审核事项；确认记录不会自动消除它们。</p>}
      {draft.status === "resolved_requires_fidelity_review" ? <>
        <p role="status">{confirmationMessage(draft, !!frozenModel)}</p>
        <details><summary>查看固定的六类需求及实际生成输入</summary>
          <pre>{JSON.stringify(draft.generation_input?.layer1_output ?? draft.reviewed_sections, null, 2)}</pre><pre>{draft.generation_input?.natural_language}</pre>
        </details>
      </> : <>
        {(draft.source_review_current ?? draft.source_review) && <SourceReviewPanel
          key={(draft.source_review_current ?? draft.source_review)!.review_sha256}
          review={(draft.source_review_current ?? draft.source_review)!} draft={draft} disabled={disabled || busy}
          onDecision={(id,state,reason)=>void reviewSource(id,state,reason)} onReviewed={()=>void reviewSource()}
          onRepair={()=>void reviewSource(undefined,undefined,undefined,true)}/>} 
        {(draft.structure || draft.revision_editor) && <button type="button" disabled={disabled || busy || Boolean(draft.manual_revision_child_id)} onClick={()=>void openManualRevision()}>
          原文有漏提或误标未知？人工修订候选</button>}
        {draft.manual_revision_child_id && <button type="button" disabled={disabled || busy}
          onClick={()=>void openManualChild()}>继续人工修订后的新版本</button>}
        {revisionEditor && <ManualRevisionPanel key={draft.clarification_id} editor={revisionEditor}
          disabled={disabled || busy} onSubmit={(candidate,evidence)=>void submitManualRevision(candidate,evidence)}/>}
        {draft.status !== 'working_candidate' && draft.draft_sha256 && !pending && <><OutlineFields draft={draft} answers={answers} disabled={disabled || busy}
          structureAnswers={structureAnswers} onStructureChange={(key, value) => {setStructureAnswers(previous => ({...previous, [key]: value})); setConfirmed(false);}}
          onChange={(key, value) => {setAnswers(previous => ({...previous, [key]: value})); setConfirmed(false);}} />
        <label><input type="checkbox" checked={confirmed} disabled={disabled || busy}
          onChange={event => setConfirmed(event.target.checked)} />我已检查这六类解释及未知项，确认作为本次需求版本；这不代表协议正确或安全。</label>
        <button type="button" disabled={disabled || busy || !confirmed || Boolean((draft.source_review_current ?? draft.source_review) && !(draft.source_review_current ?? draft.source_review)!.handoff_ready)} onClick={() => void confirm()}>2. 确认并固定需求（不立即生成）</button></>}
      </>}
    </>}
  </section>;
}
