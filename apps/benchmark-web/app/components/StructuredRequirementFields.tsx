"use client";
import {useState} from 'react';
import {useProtocolWorkbench, WorkbenchGo} from './ProtocolWorkbench';
import {outlineLabels, currentRelationContext, currentSemanticAudit, currentFiniteNotation, availableRequirementCorrections, type ClarificationRecord, type ReviewField, type ReviewRelation, type ReviewIssue} from '../lib/requirementClarification';
import {reviewDependencyImpact} from '../lib/reviewEditState';

function currentRelations(draft: ClarificationRecord, issue: ReviewIssue) {
  return currentRelationContext(draft, issue);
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
  shared_key_id: '生成 MAC 使用的密钥', verification_key_id: '验证 MAC 使用的密钥', owners: '共享密钥持有方',
  claimant_role: '目标要求的参与方', session_ref: '目标对应的会话数据', acceptance_id: '目标的接受条件',
  verified_refs: '接受前必须成功的验证', state_id: '当前会话状态', state_access: '会话状态的使用方式', role: '执行方', condition: '接受条件',
  left_ref: '比较的左值', right_ref: '比较的右值',
  message_id: '原文消息发生位置', direction: '消息动作方向', occurrence: '消息发生条件',
  guard_id: '条件消息依赖的比较', input_message_id: '比较输入来自哪次接收',
  initialization: '原文规定的初始化／重置次数', instance_scope: '共享密钥实例复用范围',
  access_roles: '明确允许操作状态的角色（所属方不会自动获得权限）',
  atomic_groups: '原文规定的原子执行分组', group_id: '原子分组标识', operations: '同一次原子执行中的操作',
  ref: '操作对应的来源对象或比较标识', policy: '预配值的注册次数', holders: '明确持有同一预配实例的角色',
  initialization_scope: '初始状态的初始化范围',
  observer_role: '保密目标的观察方', scope: '目标范围', trigger_kind: '保密观察的触发行为',
  trigger_ref: '触发行为的对象', data_refs: '目标对应的数据', compromise_exceptions: '保密目标的泄露例外',
  receive_fields: '接收位置的本地变量／明确匹配值（按字段顺序）',
  first_kind: '在前的操作', first_ref: '在前操作的对象', then_kind: '在后的操作', then_ref: '在后操作的对象',
  threat_assumptions: '威胁模型假设', threat_model: '可执行攻击能力与泄露条件', modeling_abstractions: '明确采用的建模抽象'};
const choiceLabels: Record<string, string> = {public: '公开可得', fresh: '新鲜生成', initial: '初始持有/预配', received: '接收时绑定的不可信变量',
  registered: '可信注册绑定', certificate: '证书验证', linear: '使用后消费', persistent: '持续有效',
  consume_state: '消费线性会话状态', read_persistent_state: '读取持久会话状态（可重复使用）',
  all_verified: '所列验证全部成功', required: '必需的协议发生位置', optional: '可选行为（仍保留在模型中）',
  conditional: '满足明确比较条件时发生', send_message: '发送', receive_message: '接收',
  global: '全局范围（固定角色）', transition: '每个转换选择已注册实例', session: '会话范围',
  repeatable: '允许重复初始化', at_most_once: '至多初始化一次', true: '是', false: '否'};

export function RequirementRelationEvidence({row}: {row: ReviewRelation}) {
  const origins: Record<string, string> = {model_proposal: '模型提取 · 仍需核对',
    user_supplement_proposal: '用户补充中的提议 · 待确认，不冒充原文',
    user_supplement: '用户补充 · 不是原文提取或独立保真认证', host_derived_symbol: '主机派生的内部标识 · 不是语义决策'};
  return <>
    {row.display_only && <p>仅供展示的临时定位，不是合法语义 ID；需修正身份后才能进入编译检查。</p>}
    {row.review_status === 'user_confirmed_unchanged' && row.evidence_review?.status !== 'insufficient'
      && !row.diagnostics?.some(i=>i.blocking) && <p>此前用户已确认 · 本项及已分析的依赖未改变；新版本仍需整体检查，不是保真认证。</p>}
    {row.review_status === 'user_confirmed_unchanged' && (row.evidence_review?.status === 'insufficient'
      || row.diagnostics?.some(i=>i.blocking)) && <p>此前确认仅供历史核对 · 当前依据或约束需要重新审核。</p>}
    {row.review_status === 'needs_reconfirmation' && <p>本项或依赖已修改 · 需要重新核查确认。</p>}
    <p>{origins[row.origin ?? ''] ?? '来源状态待核对'}</p>
    {row.evidence_review && <p aria-label="关系引文审核状态">
      {row.evidence_review.review_status === 'user_confirmed_interpretation' ? '用户已确认此项解释 · 词法缺口仍保留，仍需独立保真审核。' :
        row.evidence_review.status === 'insufficient' ? '引文覆盖不足（词法提示）· 依据需要人工核对；不单凭词表判为模型非法。' :
        row.evidence_review.status === 'contradicted' ? '有限明确形式与提案矛盾 · 必须处理冲突。' :
        row.evidence_review.status === 'scope_requires_review' ? '条件或否定作用范围需要明确澄清。' :
        '此关系的依据待人工复核 · 词法匹配只提供核对线索。'}
      <small>引文位置与词法匹配均不能证明原文蕴含该关系。</small>
    </p>}
    {row.evidence_review?.clarifications?.map(item => <p key={`${item.target}/${item.concept}`}>
      <code>{item.target}</code>：{item.question}
    </p>)}
    {row.source_spans?.map((span, i) => <blockquote key={`source-${i}`} aria-label="原文依据">{span.quote}</blockquote>)}
    {row.prior_source_spans?.map((span, i) => <blockquote key={`prior-${i}`} aria-label="修改前引用">
      <small>修改前的原文引用，不作为当前补充解释的依据：</small>{span.quote}
    </blockquote>)}
    {row.supplement_spans?.map((span, i) => <blockquote key={`supplement-${i}`} aria-label="补充说明依据">
      <small>补充说明，不是原文依据：</small>{span.quote}
    </blockquote>)}
  </>;
}

export function RequirementSemanticReview({draft, target}: {draft: ClarificationRecord; target: string}) {
  const audit = currentSemanticAudit(draft);
  if (!audit) return null;
  const items = audit.plan_to_source.filter(item => item.target === target || item.target.startsWith(`${target}/`));
  const statuses: Record<string, string> = {supported:'有限结构检查支持', contradicted:'与声明约束矛盾',
    insufficient:'信息或检查不足', unsupported:'当前语言不支持'};
  return <details className="review-object-evidence" data-semantic-audit={target}>
    <summary>已保存草案的逐字段核对 · 编辑后需保存重算，原文蕴含与遗漏仍需独立审核</summary>
    {items.map(item => <div key={item.target}><code>{item.target}</code>
      <p>结构：{statuses[item.structure.status] ?? '待核对'}。解释：{item.source.authority === 'user_confirmation'
        ? '用户已明确确认解释，仍非独立保真结论。' : item.source.authority === 'deterministic_finite_source_form'
          ? '来源有限形式冲突，非通用蕴含判断。' : '来源解释待独立审核。'}</p>
      {item.clarification.map((q,i) => <p key={i}>{q.target}：{q.question}</p>)}
    </div>)}
    <small>已映射 {audit.source_to_plan.length} 组原文位置；整段引用也不证明语义覆盖完整。本记录不授予确认或保真权限。</small>
  </details>;
}

export function RequirementNotationReview({draft}: {draft: ClarificationRecord}) {
  const ledger = currentFiniteNotation(draft);
  if (!ledger || ledger.source_to_plan.length === 0) return null;
  return <details className="review-object-evidence" data-finite-notation-review>
    <summary>有限协议记法的双向核对 · {ledger.source_to_plan.length} 条来源记录</summary>
    <p>只覆盖可完整解析的记法。已定位不等于含义正确，未定位也不等于原文未说明。</p>
    {ledger.source_to_plan.map(item => <div key={item.claim_id}>
      <blockquote>{item.source_span.quote}</blockquote>
      <small>原文位置 {item.source_span.start}–{item.source_span.end}</small>
      <p>{item.targets.length ? `待审核映射：${item.targets.join('、')}` : '依据尚未定位到提案 · 请核对是否遗漏、存在歧义或不属于当前范围。'}</p>
      {item.unsupported_primitives.length > 0 && <p>当前需求链不支持：{item.unsupported_primitives.join('、')}。保留原文，不能替换原语来通过检查。</p>}
    </div>)}
    {ledger.plan_to_source.filter(item => !item.source_claim_id).map(item =>
      <p key={item.target}><code>{item.target}</code>：请定位具体来源；内部名称不能提供语义依据。</p>)}
    <small>本记录不授予用户确认、独立保真或安全证明资格。</small>
  </details>;
}

export function RequirementReviewField({field, value, buffer, disabled, onChange, onBufferChange}: {
  field: ReviewField; value: unknown; buffer?: string; disabled: boolean;
  onChange: (value: unknown) => void; onBufferChange: (text: string | null) => void;
}) {
  let parsed: unknown;
  const feedbackId = `review-input-${encodeURIComponent(field.target)}`;
  let validBuffer = false;
  if (buffer !== undefined) {
    try {parsed = JSON.parse(buffer); validBuffer = true;} catch { /* Keep invalid input visible and block applying it. */ }
  }
  return <label>{labels[field.target.split('/').at(-1) ?? ''] ?? field.target.split('/').at(-1)}
    <small> {field.target}</small>
    {field.before_present === false && <small>原提案未包含此字段；需依据原文明确填写。空白不表示已选择 null 或默认值。</small>}
    {field.allowed_values ? <select aria-label={field.target} disabled={disabled} value={JSON.stringify(value ?? null)}
      onChange={event => onChange(JSON.parse(event.target.value))}>
      <option value="null">未知／尚未填写</option>
      {value != null && !field.allowed_values.some(option => JSON.stringify(option) === JSON.stringify(value)) &&
        <option value={JSON.stringify(value)}>当前值（需检查）：{String(value)}</option>}
      {field.allowed_values.map(option => <option key={JSON.stringify(option)} value={JSON.stringify(option)}>
        {choiceLabels[String(option)] ?? String(option)}
        {option === 'session' && ['instance_scope', 'initialization_scope'].includes(field.target.split('/').at(-1) ?? '') ? '（当前不支持）' : ''}
      </option>)}
    </select> : field.format === 'json' ? <>
      <textarea aria-label={field.target} aria-invalid={buffer !== undefined && !validBuffer} aria-describedby={buffer !== undefined ? feedbackId : undefined} rows={2} disabled={disabled} value={buffer ?? (field.before_present === false && value === null ? '' : JSON.stringify(value))} maxLength={16000}
        onChange={event => onBufferChange(event.target.value)} />
      <button type="button" disabled={disabled || !validBuffer} onClick={() => {
        if (validBuffer && !disabled) onChange(parsed);
      }}>应用此字段修改</button>
      {buffer !== undefined && <><small id={feedbackId} role="status">{validBuffer ? '正在编辑 · 尚未应用或保存' : '格式不完整 · 请修正 JSON，或撤销本次输入'}</small>
        <button type="button" disabled={disabled} onClick={() => onBufferChange(null)}>撤销此字段输入</button></>}
    </> : <input aria-label={field.target} disabled={disabled} value={value == null ? '' : String(value)}
      placeholder="未知" maxLength={3000} onChange={event => onChange(event.target.value || null)} />}
  </label>;
}

// Group for presentation only. Canonical targets and the host's editable set stay unchanged.
export function reviewObjectGroups(draft: ClarificationRecord, section: string) {
  const groups: {id: string; row?: ReviewRelation; fields: ReviewField[]}[] =
    (draft.sections?.[section]?.rows ?? []).map(row => ({id: row.id, row, fields: []}));
  const ordinary = draft.editable_fields ?? [];
  const missing: ReviewField[] = availableRequirementCorrections(draft)
    .filter(field => field.before_present === false && field.operation === 'replace'
      && !ordinary.some(existing => existing.target === field.target))
    .map(field => ({...field,format:'json',allowed_values:null}));
  for (const field of [...ordinary,...missing].filter(field => field.section === section)) {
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
  const impact = reviewDependencyImpact({edits, buffers}, draft);
  const workbench = useProtocolWorkbench();
  const [objectSelection, setObjectSelection] = useState<{recordId: string; sections: Record<string, string>}>({recordId: '', sections: {}});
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
  const currentSection = sections.find(section => section.id === workbench?.category);
  const currentObject = currentSection?.groups.find(group => group.id === (objectSelection.recordId === draft.clarification_id ? objectSelection.sections[currentSection.id] : ''))
    ?? currentSection?.groups.find(group => currentSection.issues.some(issue => affects(draft, issue, group.id))) ?? currentSection?.groups[0];
  const objectIssues = currentSection?.issues.filter(issue => currentObject && affects(draft, issue, currentObject.id)) ?? [];
  const nextSection = sections[sections.findIndex(section => section.id === currentSection?.id) + 1];
  function openSection(section: string) {
    const target = document.getElementById(`review-category-${draft.clarification_id}-${section}`) as HTMLDetailsElement | null;
    if (!target) return;
    target.open = true;
    target.querySelector('summary')?.focus({preventScroll: true});
    target.scrollIntoView({block: 'start', behavior: 'instant'});
  }
  return <div className={`structured-review-fields ${workbench ? 'focused-review' : ''}`} hidden={Boolean(workbench && !currentSection)}>
    {!workbench && <>
    <div className="review-editor-heading"><div><h4>按类别核对与修改</h4>
      <p>先处理标有问题的内容，再保存修改。收起分类不会丢失正在编辑的内容。</p></div>
      <span className="review-count">{Object.keys(buffers).length} 项正在编辑 · {Object.keys(edits).length} 项待保存</span></div>
    <nav className="review-section-index" aria-label="需求分类定位">
      {sections.map(({id, label, groups, issues}) => <button type="button" key={id}
        aria-controls={`review-category-${draft.clarification_id}-${id}`} onClick={() => openSection(id)}>
        <strong>{label}</strong><span>{groups.length} 个对象</span>
        <small className={issues.length ? 'has-issues' : ''}>{issues.length ? `${issues.length} 条待核查诊断` : '查看字段'}</small>
      </button>)}
    </nav>
    </>}
    {workbench && currentSection && <div className="review-object-toolbar">
      <label>审核对象<select aria-label="审核对象" value={currentObject?.id ?? ''} disabled={!currentSection.groups.length} onChange={event => setObjectSelection(previous => ({recordId: draft.clarification_id,
        sections: {...(previous.recordId === draft.clarification_id ? previous.sections : {}), [currentSection.id]: event.target.value}}))}>
        {!currentSection.groups.length && <option value="">暂无对象</option>}
        {currentSection.groups.map(group => <option key={group.id} value={group.id}>{group.id.split('/').at(-1)}</option>)}
      </select></label>
      <span>{currentSection.groups.length} 个对象 · {currentSection.issues.length} 条待核查诊断</span>
      <WorkbenchGo stage="confirm">保存修改{Object.keys(edits).length ? `（${Object.keys(edits).length}）` : ''}</WorkbenchGo>
    </div>}
    <div className={workbench ? 'focused-review-layout' : undefined}><div className="review-fields-content">
    {impact.targets.length > 0 && <aside className="review-dependency-impact" aria-label="修改后需要重核的依赖" role="status">
      <strong>修改后需要重新核对</strong><ul>{impact.checks.map(item=><li key={item}>{item}</li>)}</ul>
      <p>这是保守的复核提示，尚未完成依赖检查；保存后由后端重新检查，确认前不能沿用旧证据。</p>
      <details><summary>查看修改位置与后端已有的关联线索</summary><p>修改：{impact.targets.join('、')}</p>
        <p>关联影响：{impact.impacts.join('、') || '当前记录未提供可绑定的关联范围，仍需完整检查。'}</p></details>
    </aside>}
    {sections.map(({id: section, label, groups, issues, items}, index) => <details id={`review-category-${draft.clarification_id}-${section}`}
      hidden={Boolean(workbench && section !== currentSection?.id)} className="review-category" key={`${draft.clarification_id}:${section}`} open={workbench ? true : section === first}>
      <summary hidden={Boolean(workbench)}><span className="review-category-number">{String(index + 1).padStart(2, '0')}</span>
        <span className="review-category-title">{label}<small>{groups.length ? `${groups.length} 个对象` : '尚无提取内容'}</small></span>
        {issues.length > 0 && <span className="review-issue-count">{items ? `${items.length} 项待处理 · ${issues.length} 条原始诊断` : `${issues.length} 项待核查`}</span>}</summary>
      <div className="review-category-body">
      {!groups.length && <p className="review-empty">这一类尚无提取内容；不代表无需补充。</p>}
      {groups.map((group, index) => <article className="review-object" key={`${group.id}:${index}`} hidden={Boolean(workbench && group.id !== currentObject?.id)}>
        <header><h5>{group.id.split('/').at(-1)}</h5><code>{group.id}</code></header>
        {!workbench && issues.filter(issue => affects(draft, issue, group.id)).map((issue, i) =>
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
        {!workbench && group.row && <details className="review-object-evidence"><summary>依据与原始数据</summary>
          <RequirementRelationEvidence row={group.row} /><RequirementSemanticReview draft={draft} target={group.row.id} />
          <pre>{JSON.stringify(group.row.value, null, 2)}</pre>
        </details>}
      </article>)}
      {issues.filter(issue => issue.target === section).map((issue, i) => <p className="review-field-issue" key={i}>{issue.question}</p>)}
      </div>
    </details>)}
    {workbench && <div className="workbench-next-action"><WorkbenchGo stage="review">返回概览</WorkbenchGo>{nextSection ? <WorkbenchGo stage="review" category={nextSection.id} primary>下一类：{nextSection.label}</WorkbenchGo> : <WorkbenchGo stage="confirm" primary>前往保存与确认</WorkbenchGo>}</div>}
    </div>
    {workbench && currentObject && <aside className="review-context" aria-label="当前对象的依据与诊断">
      <section><h2>来源依据</h2><p className="context-binding">对应已保存的 {currentObject.id.split('/').at(-1)}；修改后需保存重查。</p>
        {currentObject.row?.source_spans?.length ? <RequirementRelationEvidence row={currentObject.row} /> : <p className="review-empty">当前对象没有可展示的精确引文，请核对协议原文。</p>}
        <details><summary>查看完整协议原文</summary><blockquote>{draft.input?.natural_language || '记录中未提供原文。'}</blockquote></details>
      </section>
      <section><h2>相关诊断 <span>{objectIssues.length}</span></h2>
        {objectIssues.length ? objectIssues.map((issue, index) => <div className="context-diagnostic" key={issue.diagnostic_id ?? index}><p>{issue.question}</p><small>{issue.authority === 'model_proposal' ? '模型追问' : '主机检查'} · {issue.code}</small><RelatedDiagnostic draft={draft} issue={issue}/></div>) : <p className="review-empty">当前记录没有关联诊断，仍需人工核对语义。</p>}
      </section>
      {currentObject.row && <section><details><summary>结构检查与原始数据</summary><RequirementSemanticReview draft={draft} target={currentObject.row.id}/><pre>{JSON.stringify(currentObject.row.value, null, 2)}</pre></details></section>}
    </aside>}
    </div>
    {!workbench && Object.keys(edits).length > 0 && <details className="review-pending-diff" open><summary>待确认的局部修改（用户补充，不冒充原文提取）</summary>
      {Object.entries(edits).map(([target, value]) => <div key={target}><p>{target}</p>
        <p>修改前</p><pre>{JSON.stringify(draft.editable_fields?.find(f => f.target === target)?.value)}</pre>
        <p>修改后</p><pre>{JSON.stringify(value)}</pre></div>)}
      <p>保存后将重新检查全部引用与关系；相关依赖仍需复核。</p></details>}
  </div>;
}
