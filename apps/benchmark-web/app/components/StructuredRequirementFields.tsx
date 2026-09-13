"use client";
import {useState} from 'react';
import {outlineLabels, type ClarificationRecord, type ReviewField, type ReviewRelation} from '../lib/requirementClarification';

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
    <p>{origins[row.origin ?? ''] ?? '来源状态待核对'}</p>
    {row.source_spans?.map((span, i) => <blockquote key={`source-${i}`} aria-label="原文依据">{span.quote}</blockquote>)}
    {row.supplement_spans?.map((span, i) => <blockquote key={`supplement-${i}`} aria-label="补充说明依据">
      <small>补充说明，不是原文依据：</small>{span.quote}
    </blockquote>)}
  </>;
}

function Field({field, value, disabled, onChange}: {field: ReviewField; value: unknown; disabled: boolean; onChange: (value: unknown) => void}) {
  const [buffer, setBuffer] = useState<string | null>(null);
  const [error, setError] = useState('');
  return <label>{labels[field.target.split('/').at(-1) ?? ''] ?? field.target.split('/').at(-1)}
    <small> {field.target}</small>
    {field.allowed_values ? <select aria-label={field.target} disabled={disabled} value={JSON.stringify(value ?? null)}
      onChange={event => onChange(JSON.parse(event.target.value))}>
      <option value="null">未知／尚未填写</option>
      {field.allowed_values.map(option => <option key={JSON.stringify(option)} value={JSON.stringify(option)}>{choiceLabels[String(option)] ?? String(option)}</option>)}
    </select> : field.format === 'json' ? <>
      <textarea aria-label={field.target} rows={2} disabled={disabled} value={buffer ?? JSON.stringify(value)} maxLength={16000}
        onChange={event => {setBuffer(event.target.value); setError('修改尚未应用');}} />
      <button type="button" disabled={disabled || buffer === null} onClick={() => {
        try {onChange(JSON.parse(buffer ?? 'null')); setError(''); setBuffer(null);} catch {setError('请填写合法的数据列表，不能直接粘贴协议全文。');}
      }}>预览此字段修改</button>{error && <small role="status">{error}</small>}
    </> : <input aria-label={field.target} disabled={disabled} value={value == null ? '' : String(value)}
      placeholder="未知" maxLength={3000} onChange={event => onChange(event.target.value || null)} />}
  </label>;
}

export function StructuredRequirementFields({draft, edits, disabled, onChange}: {
  draft: ClarificationRecord; edits: Record<string, unknown>; disabled: boolean;
  onChange: (target: string, value: unknown) => void;
}) {
  return <div className="structured-review-fields">
    <p>下面六栏展示同一份结构化需求。修改会先列出差异；确认后直接转换，不再让模型重新解释。引用仅说明来源，不是保真认证。</p>
    {Object.entries(outlineLabels).map(([section, label]) => <fieldset key={section} disabled={disabled}>
      <legend>{label}</legend>
      {(draft.sections?.[section]?.rows ?? []).map(row => <details key={row.id}><summary>{row.id}</summary>
        <pre>{JSON.stringify(row.value, null, 2)}</pre>
        <RequirementRelationEvidence row={row} />
      </details>)}
      {(draft.editable_fields ?? []).filter(row => row.section === section).map(field => <Field key={`${draft.clarification_id}:${field.target}`}
        field={field} value={Object.hasOwn(edits, field.target) ? edits[field.target] : field.value} disabled={disabled}
        onChange={value => onChange(field.target, value)} />)}
    </fieldset>)}
    {Object.keys(edits).length > 0 && <details open><summary>待确认的局部修改（用户补充，不冒充原文提取）</summary><pre>{JSON.stringify(edits, null, 2)}</pre></details>}
  </div>;
}
