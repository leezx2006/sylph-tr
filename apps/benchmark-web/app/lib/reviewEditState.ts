import {availableRequirementCorrections, currentReviewGraph, currentRelationContext, type ClarificationRecord} from './requirementClarification';

export type ReviewEdits = {buffers: Record<string, string>; edits: Record<string, unknown>};
export const emptyReviewEdits = (): ReviewEdits => ({buffers: {}, edits: {}});
type EditAction = {type: 'reset'} | {type: 'restore'; state: ReviewEdits} | {type: 'buffer'; target: string; text: string | null}
  | {type: 'stage'; target: string; value: unknown; original: unknown};

// Presentation state only; host validation and evidence binding remain authoritative.
export function reduceReviewEdits(state: ReviewEdits, action: EditAction): ReviewEdits {
  if (action.type === 'reset') return emptyReviewEdits();
  if (action.type === 'restore') return {buffers: {...action.state.buffers}, edits: {...action.state.edits}};
  const buffers = {...state.buffers};
  if (action.type === 'buffer') {
    if (action.text === null) delete buffers[action.target];
    else buffers[action.target] = action.text;
    return {...state, buffers};
  }
  delete buffers[action.target];
  const edits = {...state.edits};
  if (JSON.stringify(action.value) === JSON.stringify(action.original)) delete edits[action.target];
  else edits[action.target] = action.value;
  return {buffers, edits};
}

export type ReviewInput = {editState: ReviewEdits; sourceQuote: string; supplement: string; issueReasons: Record<string, string>};
type InputStorage = Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>;
export function reviewInputKey(api: string, draft: ClarificationRecord) {
  return 'sylphtr.review-input.v1.' + JSON.stringify([api, draft.clarification_id, draft.draft_sha256, draft.source_sha256]);
}
export function storeReviewInput(storage: InputStorage, api: string, draft: ClarificationRecord, input: ReviewInput) {
  try {storage.setItem(reviewInputKey(api, draft), JSON.stringify(input)); return true;} catch {return false;}
}
export function clearReviewInput(storage: InputStorage, api: string, draft: ClarificationRecord) {
  storage.removeItem(reviewInputKey(api, draft));
}
/** A tab-local recovery copy is untrusted input; never persist confirmation. */
export function restoreReviewInput(storage: InputStorage, api: string, draft: ClarificationRecord): ReviewInput | null {
  try {
    const raw = storage.getItem(reviewInputKey(api, draft));
    if (!raw || raw.length > 1_000_000) return null;
    const input = JSON.parse(raw);
    const object = (v: unknown) => v && typeof v === 'object' && !Array.isArray(v);
    const allowed = new Set(availableRequirementCorrections(draft).filter(f=>f.operation==='replace').map(f=>f.target));
    if (!object(input) || !object(input.editState) || !object(input.editState.buffers) || !object(input.editState.edits)
      || !object(input.issueReasons) || typeof input.sourceQuote !== 'string' || input.sourceQuote.length > 16000
      || typeof input.supplement !== 'string' || input.supplement.length > 4000
      || Object.keys(input.editState.edits).some(k=>!allowed.has(k))
      || Object.entries(input.editState.buffers).some(([k,v])=>!allowed.has(k) || typeof v !== 'string' || v.length > 16000)
      || Object.entries(input.issueReasons).some(([k,v])=>!draft.issues?.some(i=>i.issue_id===k && i.authority==='model_proposal') || typeof v !== 'string' || v.length > 2000)) return null;
    // Explicit projection drops any forged accepted/confirmed/authorization flags.
    return {editState: {buffers: {...input.editState.buffers}, edits: {...input.editState.edits}}, sourceQuote: input.sourceQuote, supplement: input.supplement, issueReasons: input.issueReasons};
  } catch {return null;}
}

/** Conservative UI prompts, never a claim of complete dependency analysis. */
export function reviewDependencyImpact(state: ReviewEdits, draft: ClarificationRecord) {
  const targets = [...new Set([...Object.keys(state.buffers), ...Object.keys(state.edits)])];
  const related = (a: string, b: string) => typeof a === 'string' && typeof b === 'string' && (a === b || a.startsWith(b + '/') || b.startsWith(a + '/'));
  const addresses = (value: unknown): string[] => Array.isArray(value) ? value.filter((v): v is string=>typeof v === 'string') : [];
  const impacts = new Set<string>();
  const graph = currentReviewGraph(draft);
  if (graph) {
    const focus = graph.nodes.map(n=>n.id).filter(address=>targets.some(t=>related(t,address)));
    const visited = new Set(focus);
    const pending = [...focus];
    while (pending.length) {
      const source = pending.pop();
      for (const edge of graph.edges) if (edge.source === source && !visited.has(edge.target)) {
        visited.add(edge.target); pending.push(edge.target); impacts.add(edge.target);
      }
    }
  }
  for (const issue of draft.issues ?? []) {
    const context = currentRelationContext(draft, issue);
    if (!context) continue;
    if ([issue.target, ...addresses(context.focus), ...addresses(context.backward_inputs)].some(address=>targets.some(t=>related(t,address))))
      addresses(context.forward_impact).forEach(address=>impacts.add(address));
  }
  return {targets, impacts: [...impacts], checks: targets.length ? ['对象引用与消息字段', '角色、密钥与验证关系', '会话状态、接受条件与安全目标', '需求确认、模型与后续证明证据的版本绑定'] : []};
}

export function reviewEditingStatus(state: ReviewEdits, draft: Pick<ClarificationRecord, 'status' | 'failed_patch' | 'recovery'> | null) {
  const bufferCount = Object.keys(state.buffers).length;
  const editCount = Object.keys(state.edits).length;
  const dirty = bufferCount > 0 || editCount > 0;
  const phase = bufferCount ? 'editing' : editCount ? 'pending_save'
    : draft?.status === 'resolved_requires_fidelity_review' && draft.failed_patch === undefined && !draft.recovery?.can_retry_parent
      ? 'confirmed' : 'saved';
  return {phase, bufferCount, editCount, dirty} as const;
}

export function requireSavedReviewEdits(state: ReviewEdits) {
  if (Object.keys(state.buffers).length) throw new Error('还有正在编辑的字段，请先应用或撤销，再保存检查。');
  if (Object.keys(state.edits).length) throw new Error('还有待保存的修改，请先保存并重新检查，再确认需求。');
}
