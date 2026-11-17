"use client";
import {outlineLabels, type ClarificationRecord, type ReviewField, type ReviewRelation, type ReviewIssue} from '../lib/structuredRequirementClarification';

function currentRelations(draft: ClarificationRecord, issue: ReviewIssue) {
  const context = issue.relation_context;
  return context && draft.source_sha256 && draft.semantic_plan_sha256 &&
    context.binding.source_sha256 === draft.source_sha256 &&
    context.binding.semantic_plan_sha256 === draft.semantic_plan_sha256 ? context : undefined;
}

function affects(draft: ClarificationRecord, issue: ReviewIssue, address: string) {
  return issue.target === address || issue.target.startsWith(`${address}/`) ||
    currentRelations(draft, issue)?.forward_impact.includes(address);
}

function RelatedDiagnostic({draft, issue}: {draft: ClarificationRecord; issue: ReviewIssue}) {
  const context = currentRelations(draft, issue);
  if (!context || !issue.diagnostic_id) return null;
  return <details data-diagnostic-id={issue.diagnostic_id} className="review-object-evidence">
    <summary>关联诊断 · {issue.code} · 同一问题可出现在多个栏目</summary>
    <p>{issue.question}</p><p>原始位置：<code>{issue.path ?? issue.target}</code></p>
    <p>向后追溯输入：{context.backward_inputs.join('、') || '当前分析未提供'}</p>
    <p>向前追踪影响：{context.forward_impact.join('、') || '当前分析未提供'}</p>
    {context.source_spans?.map((span, i) => <blockquote key={i}>{span.quote}</blockquote>)}
    <p>处理方式：{issue.recovery ?? '核对原始位置，使用主机提供的编辑或澄清操作'}。请在原始位置处理，不因此扩大编辑权限。</p>
    <small>仅为保守相关范围；其他依赖可能未知，不是攻击根因、安全证明或原文保真认证。</small>
  </details>;
}

const labels: Record<string, string> = {source: '数据来源', source_role: '持有或生成方', kind: '类别',
  components: '必须绑定的字段', fields: '消息或状态字段', sender: '发送方', receiver: '接收方',
  producer_role: '签名/构造方', verifier_role: '验证方', verification_trust_source: '验签密钥的可信来源',
  message_ref: '被验证的数据', evidence_ref: '签名/验证材料标识', verified_ref: '验证结果标识',
  agreement_fields: '认证一致性字段', owner: '状态所属方', lifecycle: '状态生命周期', initial: '初始存在',
  threat_assumptions: '威胁模型假设', modeling_abstractions: '明确采用的建模抽象'};
const choiceLabels: Record<string, string> = {public: '公开可得', fresh: '新鲜生成', initial: '初始持有/预配',
  registered: '可信注册绑定', certificate: '证书验证', linear: '使用后消费', persistent: '持续有效', true: '是', false: '否'};

export function RequirementRelationEvidence({row}: {row: ReviewRelation}) {
  const origins: Record<string, string> = {model_proposal: '模型提取 · 仍需核对',
    user_supplement_proposal: '用户补充中的提议 · 待确认，不冒充原文',
    user_supplement: '用户补充 · 不是原文提取或独立保真认证', host_derived_symbol: '主机派生的内部标识 · 不是语义决策'};
  return <>
    {row.display_only && <p>仅供展示的临时定位，不是合法语义 ID；需修正身份后才能进入编译检查。</p>}
    {row.review_status === 'user_confirmed_unchanged' && <p>此前用户已确认 · 本项及已分析的依赖未改变；新版本仍需整体检查，不是保真认证。</p>}
    {row.review_status === 'needs_reconfirmation' && <p>本项或依赖已修改 · 需要重新核查确认。</p>}
    <p>{origins[row.origin ?? ''] ?? '来源状态待核对'}</p>
    {row.source_spans?.map((span, i) => <blockquote key={`source-${i}`} aria-label="原文依据">{span.quote}</blockquote>)}
    {row.supplement_spans?.map((span, i) => <blockquote key={`supplement-${i}`} aria-label="补充说明依据">
      <small>补充说明，不是原文依据：</small>{span.quote}
    </blockquote>)}
  </>;
}

export function RequirementReviewField({field, value, buffer, disabled, onChange, onBufferChange}: {
  field: ReviewField; value: unknown; buffer?: string; disabled: boolean;
  onChange: (value: unknown) => void; onBufferChange: (text: string | null) => void;
}) {
  let parsed: unknown;
  let validBuffer = false;
  if (buffer !== undefined) {
    try {parsed = JSON.parse(buffer); validBuffer = true;} catch { /* Keep invalid input visible and block applying it. */ }
  }
  return <label>{labels[field.target.split('/').at(-1) ?? ''] ?? field.target.split('/').at(-1)}
    <small> {field.target}</small>
    {field.allowed_values ? <select aria-label={field.target} disabled={disabled} value={JSON.stringify(value ?? null)}
      onChange={event => onChange(JSON.parse(event.target.value))}>
      <option value="null">未知／尚未填写</option>
      {value != null && !field.allowed_values.some(option => JSON.stringify(option) === JSON.stringify(value)) &&
        <option value={JSON.stringify(value)}>当前值（需检查）：{String(value)}</option>}
      {field.allowed_values.map(option => <option key={JSON.stringify(option)} value={JSON.stringify(option)}>{choiceLabels[String(option)] ?? String(option)}</option>)}
    </select> : field.format === 'json' ? <>
      <textarea aria-label={field.target} rows={2} disabled={disabled} value={buffer ?? JSON.stringify(value)} maxLength={16000}
        onChange={event => onBufferChange(event.target.value)} />
      <button type="button" disabled={disabled || !validBuffer} onClick={() => {
        if (validBuffer && !disabled) onChange(parsed);
      }}>应用此字段修改</button>
      {buffer !== undefined && <><small role="status">{validBuffer ? '正在编辑 · 尚未应用或保存' : '格式不完整 · 请修正 JSON，或撤销本次输入'}</small>
        <button type="button" disabled={disabled} onClick={() => onBufferChange(null)}>撤销此字段输入</button></>}
    </> : <input aria-label={field.target} disabled={disabled} value={value == null ? '' : String(value)}
      placeholder="未知" maxLength={3000} onChange={event => onChange(event.target.value || null)} />}
  </label>;
}

// Group for presentation only. Canonical targets and the host's editable set stay unchanged.
export function reviewObjectGroups(draft: ClarificationRecord, section: string) {
  const groups: {id: string; row?: ReviewRelation; fields: ReviewField[]}[] =
    (draft.sections?.[section]?.rows ?? []).map(row => ({id: row.id, row, fields: []}));
  for (const field of (draft.editable_fields ?? []).filter(field => field.section === section)) {
    let group = groups.filter(group => field.target === group.id || field.target.startsWith(`${group.id}/`))
      .sort((a, b) => b.id.length - a.id.length)[0];
    if (!group) {
      const id = field.target.includes('/') ? field.target.slice(0, field.target.lastIndexOf('/')) : field.target;
      group = groups.find(group => group.id === id) ?? {id, fields: []};
      if (!groups.includes(group)) groups.push(group);
    }
    group.fields.push(field);
  }
  return groups;
}

export function StructuredRequirementFields({draft, edits, buffers = {}, disabled, onChange, onBufferChange}: {
  draft: ClarificationRecord; edits: Record<string, unknown>; disabled: boolean;
  buffers: Record<string, string>; onBufferChange: (target: string, text: string | null) => void;
  onChange: (target: string, value: unknown) => void;
}) {
  const sections = Object.entries(outlineLabels).map(([id, label]) => {
    const groups = reviewObjectGroups(draft, id);
    const seen = new Set<string>();
    const issues = (draft.issues ?? []).filter((issue, index) => {
      const key = issue.diagnostic_id ?? `legacy-${index}`;
      if (seen.has(key) || !(groups.some(group => affects(draft, issue, group.id)) || issue.target === id)) return false;
      seen.add(key); return true;
    });
    const items = draft.review_items?.filter(item => groups.some(group =>
      item.target === group.id || item.target.startsWith(`${group.id}/`)) || item.target === id);
    return {id, label, groups, issues, items};
  });
  const first = sections.find(section => section.issues.length)?.id ?? sections.find(section => section.groups.length)?.id;
  return <div className="structured-review-fields">
    <div className="review-editor-heading"><div><h4>按类别核对与修改</h4>
      <p>先处理标有问题的内容，再保存修改。收起分类不会丢失正在编辑的内容。</p></div>
      <span className="review-count">{Object.keys(buffers).length} 项正在编辑 · {Object.keys(edits).length} 项待保存</span></div>
    {sections.map(({id: section, label, groups, issues, items}, index) => <details
      className="review-category" key={`${draft.clarification_id}:${section}`} open={section === first}>
      <summary><span className="review-category-number">{String(index + 1).padStart(2, '0')}</span>
        <span className="review-category-title">{label}<small>{groups.length ? `${groups.length} 个对象` : '尚无提取内容'}</small></span>
        {issues.length > 0 && <span className="review-issue-count">{items ? `${items.length} 项待处理 · ${issues.length} 条原始诊断` : `${issues.length} 项待核查`}</span>}</summary>
      <div className="review-category-body">
      {!groups.length && <p className="review-empty">这一类尚无提取内容；不代表无需补充。</p>}
      {groups.map((group, index) => <article className="review-object" key={`${group.id}:${index}`}>
        <header><h5>{group.id.split('/').at(-1)}</h5><code>{group.id}</code></header>
        {issues.filter(issue => affects(draft, issue, group.id)).map((issue, i) =>
          <RelatedDiagnostic key={issue.diagnostic_id ?? i} draft={draft} issue={issue} />)}
        <div className="review-field-grid">{group.fields.map(field => <div className="review-field" key={`${draft.clarification_id}:${field.target}`}>
          {items?.some(item => item.target === field.target && item.control) ? <p role="status">
            {items.find(item => item.target === field.target)?.question} · 请使用上方的明确选择操作。
            {field.proposed_value !== undefined && <small>模型建议：{String(field.proposed_value)}；尚未成为有效需求。</small>}
          </p> : <RequirementReviewField field={field} value={Object.hasOwn(edits, field.target) ? edits[field.target] : Object.hasOwn(field, 'effective_value') ? field.effective_value : field.value}
            buffer={buffers[field.target]} onBufferChange={text => onBufferChange(field.target, text)}
            disabled={disabled} onChange={value => onChange(field.target, value)} />}
          {items ? items.filter(item => item.target === field.target).map(item => <details key={item.item_id}>
            <summary>处理事项的原始诊断（{item.diagnostics.length}）</summary>
            {item.diagnostics.map((issue,i)=><p key={i}><small>{issue.authority} · {issue.code}</small>{issue.question}</p>)}
          </details>) : (draft.issues ?? []).filter(issue => issue.target === field.target).map((issue, i) =>
            <p className="review-field-issue" key={i} role="status"><small>{issue.authority === 'model_proposal' ? '模型追问 · 待核查' : '主机检查'}</small>{issue.question}</p>)}
        </div>)}</div>
        {issues.filter(issue => (issue.target === group.id || issue.target.startsWith(`${group.id}/`)) &&
          !group.fields.some(field => field.target === issue.target)).map((issue, i) =>
          <p className="review-field-issue" key={i}>{issue.authority === 'model_proposal' ? '模型追问 · 待核查' : '主机检查'}：{issue.question}</p>)}
        {!group.fields.length && <p className="review-empty">本项仅供核对，没有主机允许的直接编辑字段。</p>}
        {group.row && <details className="review-object-evidence"><summary>依据与原始数据</summary>
          <RequirementRelationEvidence row={group.row} /><pre>{JSON.stringify(group.row.value, null, 2)}</pre>
        </details>}
      </article>)}
      {issues.filter(issue => issue.target === section).map((issue, i) => <p className="review-field-issue" key={i}>{issue.question}</p>)}
      </div>
    </details>)}
    {Object.keys(edits).length > 0 && <details className="review-pending-diff" open><summary>待确认的局部修改（用户补充，不冒充原文提取）</summary>
      {Object.entries(edits).map(([target, value]) => <div key={target}><p>{target}</p>
        <p>修改前</p><pre>{JSON.stringify(draft.editable_fields?.find(f => f.target === target)?.value)}</pre>
        <p>修改后</p><pre>{JSON.stringify(value)}</pre></div>)}
      <p>保存后将重新检查全部引用与关系；相关依赖仍需复核。</p></details>}
  </div>;
}
