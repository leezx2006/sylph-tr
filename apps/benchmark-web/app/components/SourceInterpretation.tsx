"use client";

import {JsonViewer} from './Primitives';
import type {ClarificationRecord} from '../lib/requirementClarification';

export type SourceInterpretationRecord = {
  schema_version: string; status: string; interpretation_sha256?: string;
  binding?: {source_sha256: string; semantic_plan_sha256: string};
  summary?: {documents: number; source_segments: number; relations: number; review_cues: number; field_locations: number};
  documents?: Array<{document_id: string; source_kind: string; evidence: {
    mode: string; relations: Array<{relation_id: string; type: string; connective_span?: {text: string}}>;
    unresolved_cues: Array<{cue_type: string; start: number; end: number; text: string}>;
  }}>;
  mappings?: Array<{target: string; citation_ids: string[]; source_span: {start: number; end: number; quote: string}}>;
  semantic_fidelity_passed: false; grants_confirmation: false;
};

const cueLabels: Record<string,string> = {
  condition_scope:'条件范围', negation_scope:'否定范围', temporal_scope:'先后关系',
  temporal_or_causal_scope:'时间或因果', modality_scope:'义务强度', exception_scope:'例外范围',
  quantifier_scope:'量词范围', reference_scope:'指代对象', cross_sentence_reference:'跨句指代',
};

export function SourceInterpretation({draft}: {draft: ClarificationRecord}) {
  const evidence = draft.source_interpretation;
  if (!evidence?.summary) return null;
  const current = evidence.binding?.source_sha256 === draft.source_sha256
    && evidence.binding?.semantic_plan_sha256 === draft.semantic_plan_sha256;
  const stats = evidence.summary;
  return <details className="review-object" aria-label="原文解释与来源追踪">
    <summary>原文解释与来源追踪 · {stats.source_segments} 个片段 · {stats.review_cues} 条待审线索</summary>
    <p>{current ? '对应当前保存的原文与需求计划。' : '历史来源记录，请重新检查当前需求。'}
      {stats.documents} 份来源、{stats.relations} 条候选关系、{stats.field_locations} 处字段定位。</p>
    <p>定位说明内容来自哪里；条件、否定和顺序线索仍需对照原文审核。</p>
    {evidence.documents?.map(doc=><div key={doc.document_id}>
      <h4>{doc.source_kind === 'original' ? '原始协议描述' : '补充需求（独立来源）'}</h4>
      <p>{doc.evidence.mode === 'upstream_english_lexical_relations'
        ? '英文条件与逻辑关系候选' : '中文及其他文本：保留原文，提示待审线索'}</p>
      <ul>{doc.evidence.unresolved_cues.slice(0,12).map((cue,index)=><li key={`${cue.start}:${index}`}>
        {cueLabels[cue.cue_type] ?? cue.cue_type}：<q>{cue.text}</q>（字符 {cue.start}–{cue.end}）
      </li>)}</ul>
      {doc.evidence.unresolved_cues.length > 12 && <p>其余线索可在完整记录中查看。</p>}
    </div>)}
    <details><summary>字段与原文片段</summary>
      {evidence.mappings?.slice(0,24).map((row,index)=><div key={`${row.target}:${index}`}>
        <strong>{row.target}</strong><blockquote>{row.source_span.quote}</blockquote>
        <small>{row.citation_ids.join(' · ')}</small>
      </div>)}
    </details>
    <JsonViewer value={evidence} label="完整来源与语言关系记录"/>
  </details>;
}
