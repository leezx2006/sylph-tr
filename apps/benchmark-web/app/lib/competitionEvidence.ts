/** Public display/export projection. No prompts, credentials, raw logs or proof authority. */
import {workflowResultDisplay} from './strictVerdict';

type Data = Record<string, unknown>;
const record = (v: unknown): Data => v !== null && typeof v === 'object' && !Array.isArray(v) ? v as Data : {};
const hashes = (v: unknown): string | null => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v) ? v : null;
const states = new Set(['not_recorded','not_reached','not_executed','structurally_checked_unconfirmed','passed','rejected','unsupported',
  'needs_clarification','queued','running','loading','completed','cancelled','cancelling','timeout','tool_error','unknown',
  'verified','falsified','pending','needs_revalidation','awaiting_fidelity','accepted','failed','budget_exhausted','interrupted']);
const state = (v: unknown) => typeof v === 'string' && states.has(v) ? v : 'not_recorded';

export type PublicObservation = {
  schema_version: 'sylph-tr.public-observation/1';
  observation_kind: 'offline_public_preparation' | 'server_status_snapshot';
  source_snapshot: string | null;
  cases: Array<{case_id: string; requirement: string; compilation: string; source_target: string; security: string; execution_state: string}>;
  counts: {model_calls: number | null; tamarin_calls: number | null};
  accepted: false; proof_authority: 'none';
};

export function publicObservation(value: unknown): PublicObservation {
  const data=record(value), kernel=record(data.canonical_kernel_check);
  const verdict=workflowResultDisplay(value);
  return {schema_version:'sylph-tr.public-observation/1',observation_kind:'server_status_snapshot',
    source_snapshot:hashes(record(data.candidate_evidence_manifest).source_snapshot_sha256),
    cases:[{case_id:'current-workflow',requirement:'not_recorded',compilation:'not_recorded',
      source_target:state(record(kernel.source_target).checked === true ? record(kernel.source_target).passed === true ? 'passed' : 'rejected' : 'not_recorded'),
      security:state(verdict.proof_status),execution_state:state(data.execution_state ?? data.state)}],
    counts:{model_calls:null,tamarin_calls:null},accepted:false,proof_authority:'none'};
}

function exactKeys(value: Data, keys: string[]) {
  return Object.keys(value).sort().join('|') === [...keys].sort().join('|');
}

function validateObservation(value: unknown): PublicObservation {
  const data=record(value), counts=record(data.counts);
  if (!exactKeys(data,['schema_version','observation_kind','source_snapshot','cases','counts','accepted','proof_authority'])
      || data.schema_version !== 'sylph-tr.public-observation/1'
      || !['offline_public_preparation','server_status_snapshot'].includes(String(data.observation_kind))
      || data.accepted !== false || data.proof_authority !== 'none'
      || (data.source_snapshot !== null && hashes(data.source_snapshot) === null)
      || !exactKeys(counts,['model_calls','tamarin_calls'])
      || Object.values(counts).some(v=>v !== null && (typeof v !== 'number' || !Number.isSafeInteger(v) || v<0))
      || !Array.isArray(data.cases) || data.cases.length>32 || data.cases.length<1) throw new Error('公开观察报告格式无效。');
  for (const raw of data.cases) {
    const row=record(raw);
    if (!exactKeys(row,['case_id','requirement','compilation','source_target','security','execution_state'])
      || typeof row.case_id !== 'string' || !/^[a-z][a-z0-9-]{0,63}$/.test(row.case_id)
      || ['requirement','compilation','source_target','security','execution_state'].some(k=>typeof row[k] !== 'string' || !states.has(row[k] as string)))
      throw new Error('公开观察条目格式无效。');
  }
  return data as PublicObservation;
}

async function digest(text: string) {
  return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(text))))
    .map(x=>x.toString(16).padStart(2,'0')).join('');
}

export async function observationEnvelope(value: PublicObservation) {
  const payload=JSON.stringify(validateObservation(value));
  return {schema_version:'sylph-tr.public-observation-envelope/1',payload,payload_sha256:await digest(payload)};
}

export async function readObservationEnvelope(text: string) {
  if (new TextEncoder().encode(text).length>256000) throw new Error('公开观察报告超过 256 KB。');
  const envelope=record(JSON.parse(text));
  if (!exactKeys(envelope,['schema_version','payload','payload_sha256']) || envelope.schema_version !== 'sylph-tr.public-observation-envelope/1'
    || typeof envelope.payload !== 'string' || hashes(envelope.payload_sha256) === null) throw new Error('公开观察报告格式无效。');
  if (await digest(envelope.payload) !== envelope.payload_sha256) throw new Error('报告内容摘要不匹配。');
  return validateObservation(JSON.parse(envelope.payload));
}

export const observationLabels: Record<string,string> = {
  not_recorded:'未记录',not_reached:'未到达',not_executed:'未执行',structurally_checked_unconfirmed:'结构已检查，待确认',
  passed:'本项检查通过',rejected:'已拒绝',unsupported:'不支持',needs_clarification:'需要澄清',queued:'排队中',running:'执行中',
  loading:'加载中',completed:'执行完成',cancelled:'已取消',cancelling:'正在取消',timeout:'超时',tool_error:'工具失败',unknown:'未知',
  verified:'模型目标已验证',falsified:'模型目标被否证',pending:'等待',needs_revalidation:'需要重验',awaiting_fidelity:'等待保真审核',
  accepted:'后端记录接受',failed:'执行失败',budget_exhausted:'预算用尽',interrupted:'已中断',
};
