import assert from "node:assert/strict";
import test from "node:test";
import path from "node:path";
import { existsSync } from "node:fs";
import { createElement as h } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { loadSource } from "./helpers/render-source.mjs";

test("all three task inputs belong to the same workspace rather than sending model verification elsewhere", () => {
  const { BenchmarkConsole } = loadSource(path.resolve("app/BenchmarkConsole.tsx"));
  const html = renderToStaticMarkup(h(BenchmarkConsole));
  const picker = html.match(/aria-label="任务方式">([\s\S]*?)<\/div>/)?.[1];
  assert.ok(picker);
  assert.match(picker, /验证已有模型/);
  assert.doesNotMatch(html, /class="sidebar-tools"|实验与历史路径/);
});

test("verification jobs share task progress and result panels without inheriting a generated-protocol certificate", () => {
  const { TaskStudio } = loadSource(path.resolve("app/components/TaskStudio.tsx"));
  const props = { lane: "verify", taskId: "job-123", setup: h("textarea", { "aria-label": "模型编辑器" }),
    progress: h("p", null, "检查 job-123 的状态"), result: h("p", null, "job-123 的验证证据"), setupTitle: "导入模型", onCancel() {} };
  const running = renderToStaticMarkup(h(TaskStudio, { ...props, state: "running" }));
  assert.match(running, /检查 job-123 的状态/);
  assert.match(running, /停止运行/);
  assert.doesNotMatch(running, /等待本次运行|等待严格验收/);
  const finished = renderToStaticMarkup(h(TaskStudio, { ...props, state: "succeeded" }));
  assert.match(finished, /job-123 的验证证据/);
  assert.doesNotMatch(finished, /严格验收通过|下载已验收模型|完整任务记录与原始数据/);
  assert.match(finished, /导入模型/);
});

test("verification requests keep standalone model checks separate from case evaluation and corpus self tests", () => {
  const file = path.resolve("app/lib/verificationTask.ts");
  assert.ok(existsSync(file), "the unified verification form needs an explicit request boundary");
  const { verificationRequest } = loadSource(file);
  const candidate = { name: "my-protocol.spthy", content_base64: "dGhlb3J5" };
  assert.deepEqual(verificationRequest("generic", { candidate, timeout: 70, caseId: "ignored" }), {
    endpoint: "/api/checks", body: { candidate, timeout_seconds: 70 },
  });
  assert.deepEqual(verificationRequest("candidate", { candidate, timeout: 90, caseId: "signed_delivery" }), {
    endpoint: "/api/candidate-runs", body: { candidate, timeout_seconds: 90, case_id: "signed_delivery", jobs: 1 },
  });
  assert.deepEqual(verificationRequest("self_test", { candidate, timeout: 60, includeVariants: false }), {
    endpoint: "/api/runs", body: { timeout_seconds: 60, include_variants: false, jobs: 1 },
  });
  assert.throws(() => verificationRequest("generic", { timeout: 60 }), /模型/);
  assert.throws(() => verificationRequest("candidate", { candidate, timeout: 60, caseId: " " }), /案例/);
});

test("completed model checks expose unknown proof evidence without claiming whole-protocol acceptance", () => {
  const file = path.resolve("app/components/VerificationEvidence.tsx");
  assert.ok(existsSync(file), "model verification needs readable evidence in the shared task result");
  const { VerificationEvidence } = loadSource(file);
  const html = renderToStaticMarkup(h(VerificationEvidence, { job: {
    job_id: "check-1", state: "succeeded", mode: "generic", candidate_filename: "protocol.spthy",
    summary: { metadata: { mode: "generic" }, summary: { total_cases: 1, passed_cases: 0, failed_cases: 0, unknown_cases: 1 } },
    results: [{ case_id: "uploaded", overall_outcome: "unknown", stages: [{ name: "property_verification", outcome: "unknown", diagnostic: "authentication timeout" }] }],
  } }));
  assert.match(html, /protocol.spthy|authentication timeout/);
  assert.match(html, /未得出结论/);
  assert.match(html, /<span>检查案例<\/span><strong>1<\/strong>/);
  assert.match(html, /<h3>uploaded<\/h3><span[^>]*>未得出结论<\/span>/);
  assert.doesNotMatch(html, /严格验收通过|下载已验收模型/);
});

test("restored running checks keep updating their own job and cancellation suppresses late responses", async () => {
  const { trackVerificationJob } = loadSource(path.resolve("app/lib/verificationTask.ts"));
  assert.equal(typeof trackVerificationJob, "function", "history restoration must reattach to the verification job");
  const { SylphApi } = loadSource(path.resolve("app/lib/api.ts"));
  const api = new SylphApi("http://localhost");
  const previousWindow = globalThis.window;
  globalThis.window = { setTimeout: fn => setTimeout(fn, 0), clearTimeout };
  try {
    const observed = [];
    const updates = [];
    const replies = [{ job_id: "restored", state: "running" }, { job_id: "restored", state: "succeeded" }];
    api.getJob = async id => { observed.push(id); return replies.shift(); };
    const finished = await trackVerificationJob(api, { job_id: "restored", state: "queued" }, new AbortController().signal, value => updates.push(value.state));
    assert.deepEqual(observed, ["restored", "restored"]);
    assert.deepEqual(updates, ["queued", "running", "succeeded"]);
    assert.equal(finished.state, "succeeded");
    const controller = new AbortController();
    api.getJob = async () => { controller.abort(); return { job_id: "old-job", state: "succeeded" }; };
    const cancelledUpdates = [];
    await assert.rejects(trackVerificationJob(api, { job_id: "old-job", state: "running" }, controller.signal, value => cancelledUpdates.push(value.state)), { name: "AbortError" });
    assert.deepEqual(cancelledUpdates, ["running"]);
  } finally { globalThis.window = previousWindow; }
});

test("retry is available with a failed task result rather than among disabled draft controls", () => {
  const { TaskStudio } = loadSource(path.resolve("app/components/TaskStudio.tsx"));
  const props = { lane: "sketch", setup: null, workflow: { workflow_id: "sketch-1", state: "failed" }, onRetry() {} };
  assert.match(renderToStaticMarkup(h(TaskStudio, { ...props, state: "failed" })), /重试本次任务/);
  assert.doesNotMatch(renderToStaticMarkup(h(TaskStudio, { ...props, state: "running" })), /重试本次任务/);
  assert.doesNotMatch(renderToStaticMarkup(h(TaskStudio, { ...props, workflow: null, state: "idle" })), /重试本次任务/);
});
