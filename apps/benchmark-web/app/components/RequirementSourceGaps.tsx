"use client";
import {currentSourceGaps, type ClarificationRecord, type SourceGapItem} from '../lib/requirementClarification';

const labels = {evidence_not_located:'待核对：依据尚未定位', extraction_omission:'提取遗漏：已有依据',
  source_unspecified:'待补充需求：用户确认原文未说明', unsupported:'当前不支持'};

export function RequirementSourceGaps({draft, disabled, onReview}: {draft: ClarificationRecord; disabled: boolean;
  onReview: (item: SourceGapItem, classification: string, reason: string, quote: string, evidenceSource: string) => void}) {
  const gaps = currentSourceGaps(draft);
  if (!gaps) return null;
  return <section aria-label="待核对与待补充需求">
    <h3>待核对／待补充需求</h3>
    <p>未找到依据不等于原文未说明。分类保留在同一份需求计划中，不解除结构、冲突或支持范围阻断，也不授予保真或安全证明。</p>
    <p>按字段或关系计数：待核对 {gaps.statistics.counts.evidence_not_located ?? 0}；提取遗漏 {gaps.statistics.counts.extraction_omission ?? 0}；
      待用户补充 {gaps.statistics.counts.source_unspecified ?? 0}；不支持 {gaps.statistics.counts.unsupported ?? 0}。
      原始诊断 {gaps.statistics.raw_diagnostic_count} 条；执行故障 {gaps.statistics.execution_failure_diagnostics} 条。未计算模型准确率。</p>
    {!gaps.items.length && <p>当前未列出缺项；这不证明原文行为已被穷尽提取。</p>}
    {gaps.items.map(item => <details key={item.item_id}><summary>{labels[item.classification]} · {item.target}</summary>
      <p>{item.blocking ? '相关阶段仍阻断' : '审核提示，不新增生成阻断'}；影响阶段：{item.affected_stages.join('、') || '用户指定的审核事项'}。</p>
      <p>结论来源：{item.authority}</p>
      <p>{item.classification === 'extraction_omission' ? '应依据已有内容修正提取，无须重新选择协议含义。'
        : item.classification === 'source_unspecified' ? '请明确补充所需语义，或保留未知；系统不会自动选择。' : item.action_question}</p>
      {item.source_spans.map((span,i)=><blockquote key={i}>{span.quote}<small>原文 [{span.start}, {span.end})</small></blockquote>)}
      {item.supplement_spans?.map((span,i)=><blockquote key={'supplement-'+i}>{span.quote}<small>用户补充 [{span.start}, {span.end})</small></blockquote>)}
      <details><summary>保留的提案字段与来源线索（含未确认内容）</summary><pre>{JSON.stringify(item.known_facts, null, 2)}</pre></details>
      <ul>{item.missing_information.map((row,i)=><li key={i}>{row.target}：{row.question}
        {row.source_path && <small>原始位置：{row.source_path}</small>}</li>)}</ul>
      {item.review && <p>用户审核理由：{item.review.reason}</p>}
      {item.answer_proposal && <p>已有单独提交的用户字段答案，仍需整稿确认和后续独立审核。</p>}
      {item.review && !item.answer_proposal && ['source_unspecified','extraction_omission'].includes(item.classification)
        && !item.target.endsWith('/verified_ref') && draft.editable_fields?.some(field=>field.target===item.target
          && field.value!==null && typeof field.value!=='object')
        && !draft.resolution_sha256 && !draft.recovery?.can_retry_parent && <form onSubmit={event=>{
          event.preventDefault();const data=new FormData(event.currentTarget);
          onReview(item,'answer_current_value',String(data.get('supplement')),'','original');}}>
          <p>当前提议值：{JSON.stringify(draft.editable_fields.find(field=>field.target===item.target)?.value)}。
            整稿确认不会替本项补充答案。使用下表明确选定当前值；其他修改请使用字段修订。</p>
          <label>明确补充此字段的依据或决定<textarea name="supplement" required maxLength={4000} disabled={disabled}/></label>
          <button type="submit" disabled={disabled}>单独提交当前字段答案</button>
        </form>}
      {item.classification !== 'unsupported' && !draft.resolution_sha256 && !draft.recovery?.can_retry_parent && <form
        onSubmit={event=>{event.preventDefault(); const data=new FormData(event.currentTarget);
          onReview(item,String(data.get('classification')),String(data.get('reason')),String(data.get('quote')),String(data.get('evidenceSource')));}}>
        <label>本项来源判断<select name="classification" defaultValue={item.classification} disabled={disabled}>
          <option value="evidence_not_located">仍待核对，不断言原文缺失</option>
          <option value="extraction_omission">已有明确依据，提案遗漏或引用错误</option>
          <option value="source_unspecified">我核对后确认：原文未确定，需要补充</option>
        </select></label>
        <label>判断理由<textarea name="reason" required maxLength={2000} disabled={disabled}/></label>
        <label>依据来源<select name="evidenceSource" disabled={disabled} defaultValue="original">
          <option value="original">原文</option><option value="confirmed_supplement">此前已确认的用户补充</option></select></label>
        <label>精确引文（声明提取遗漏时必填）<textarea name="quote" maxLength={16000} disabled={disabled}/></label>
        <p>提交后保存为新审核版本。此操作不填写答案、不修改协议；未提交的本表输入尚未保存。</p>
        <button type="submit" disabled={disabled}>保存本项来源判断</button>
      </form>}
    </details>)}
    {gaps.stale_reviews.some(row=>row.status==='needs_recheck') && <p>有 {gaps.stale_reviews.filter(row=>row.status==='needs_recheck').length} 项历史判断因来源、候选、依据或政策变化待重新核对，未自动续期。</p>}
  </section>;
}
