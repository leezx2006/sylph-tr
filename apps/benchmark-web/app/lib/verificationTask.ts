import type { SylphApi } from "./api";
import type { Job } from "../types";

export type VerificationMode = "generic" | "candidate" | "self_test";
type Candidate = { name: string; content_base64: string };

/** These are different backend checks, even though they share the task UI. */
export function verificationRequest(mode: VerificationMode, input: {
  candidate?: Candidate; timeout: number; caseId?: string; includeVariants?: boolean;
}) {
  if (!Number.isFinite(input.timeout) || input.timeout < 10 || input.timeout > 900) throw new Error("验证时限应在 10 到 900 秒之间。");
  if (mode === "self_test") return { endpoint: "/api/runs", body: {
    timeout_seconds: input.timeout, include_variants: input.includeVariants ?? true, jobs: 1,
  } };
  if (!input.candidate?.content_base64) throw new Error("请先导入模型或粘贴模型源码。");
  if (mode === "candidate" && !input.caseId?.trim()) throw new Error("请填写要评测的案例 ID。");
  return { endpoint: mode === "candidate" ? "/api/candidate-runs" : "/api/checks", body: {
    candidate: input.candidate, timeout_seconds: input.timeout,
    ...(mode === "candidate" ? { case_id: input.caseId!.trim(), jobs: 1 } : {}),
  } };
}

export async function trackVerificationJob(api: Pick<SylphApi, "poll" | "getJob">, initial: Job, signal: AbortSignal, onUpdate: (value: Job) => void): Promise<Job> {
  const update = (value: Job) => { if (!signal.aborted) onUpdate(value); };
  update(initial);
  const finished = await api.poll(() => api.getJob(initial.job_id), { signal, timeoutMs: 930_000, onUpdate: update });
  if (signal.aborted) throw new DOMException("Polling cancelled", "AbortError");
  return finished;
}
