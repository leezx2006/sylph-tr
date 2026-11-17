import type {ClarificationRecord} from './structuredRequirementClarification';

export type ReviewEdits = {buffers: Record<string, string>; edits: Record<string, unknown>};
export const emptyReviewEdits = (): ReviewEdits => ({buffers: {}, edits: {}});
type EditAction = {type: 'reset'} | {type: 'buffer'; target: string; text: string | null}
  | {type: 'stage'; target: string; value: unknown; original: unknown};

// Presentation state only; host validation and evidence binding remain authoritative.
export function reduceReviewEdits(state: ReviewEdits, action: EditAction): ReviewEdits {
  if (action.type === 'reset') return emptyReviewEdits();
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
