import assert from "node:assert/strict";
import test from "node:test";
import path from "node:path";
import { existsSync } from "node:fs";
import { createElement as h } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { loadSource } from "./helpers/render-source.mjs";

function studio() {
  const filename = path.resolve("app/components/TaskStudio.tsx");
  assert.ok(existsSync(filename), "the task studio must separate setup, live work and audit");
  return loadSource(filename);
}

const workflow = { workflow_id: "run-1", state: "running", current_node: "semantic_action_plan", semantic_action_plan: { steps: [{ step_id: "nonce_send", role: "Alice", action: "send" }] } };
const props = { lane: "semantic_action", state: "idle", setup: h("textarea", { "aria-label": "需求编辑器", defaultValue: "draft requirement" }), audit: h("div", null, "independent review controls") };

test("the landing workspace offers the task flow without exposing audit tools as primary navigation", () => {
  const { BenchmarkConsole } = loadSource(path.resolve("app/BenchmarkConsole.tsx"));
  const html = renderToStaticMarkup(h(BenchmarkConsole));
  assert.ok(html.includes("<strong>sylphtr</strong>"), "the workspace must display the current project name sylphtr");
  const nav = html.match(/<nav aria-label="工作区导航">([\s\S]*?)<\/nav>/)?.[1];
  assert.ok(nav);
  assert.match(nav, /协议任务/);
  assert.match(nav, /运行历史/);
  assert.match(nav, /连接设置/);
  assert.doesNotMatch(nav, /RAG|义务图|修复审计|Tamarin/);
  assert.match(html, /验证已有模型/);
});

test("a new task opens on its editable input without seven empty result sections", () => {
  const { TaskStudio } = studio();
  const html = renderToStaticMarkup(h(TaskStudio, props));
  assert.match(html, /aria-label="需求编辑器"/);
  assert.doesNotMatch(html, /id="workflow-section-|independent review controls/);
  assert.match(html, /role="tab"[^>]*aria-selected="true"[^>]*>.*填写需求/);
});

test("finished tasks open the result with next steps without treating execution as acceptance", () => {
  const { TaskStudio, resolveStudioPanel } = studio();
  for (const state of ["succeeded", "failed", "cancelled", "budget_exhausted", "awaiting_fidelity"]) {
    assert.equal(resolveStudioPanel(null, "semantic_action:run-1", true, state), "audit");
  }
  const html = renderToStaticMarkup(h(TaskStudio, { ...props, workflow: { ...workflow, state: "succeeded" }, state: "succeeded", onDownload() {} }));
  assert.match(html, /下一步/);
  assert.doesNotMatch(html, /下载已验收模型/);
  assert.match(html, /查看验证记录/);
});

test("repair evidence appears only for the current task with actual repair records", () => {
  const { TaskStudio } = studio();
  const clean = renderToStaticMarkup(h(TaskStudio, { ...props, workflow, state: "failed" }));
  assert.doesNotMatch(clean, /查看修复记录/);
  const repaired = renderToStaticMarkup(h(TaskStudio, { ...props, workflow: { ...workflow, semantic_action_repairs: [{ reason: "port conflict", patch: "reconnect" }] }, state: "failed" }));
  assert.match(repaired, /查看修复记录/);
  const { WorkflowDetail } = loadSource(path.resolve("app/components/WorkflowWorkspace.tsx"));
  const { buildWorkspace } = loadSource(path.resolve("app/lib/workflowWorkspace.ts"));
  const html = renderToStaticMarkup(h(WorkflowDetail, { data: buildWorkspace({ ...workflow, semantic_action_repairs: [{ reason: "port conflict" }], proofs: { secret: "unrelated proof" } }), panel: "repairs" }));
  assert.match(html, /port conflict/);
  assert.doesNotMatch(html, /unrelated proof/);
  const baseline = renderToStaticMarkup(h(TaskStudio, { ...props, workflow: { ...workflow, operator_cegis: [{ verification_status: "verified" }] }, state: "succeeded" }));
  assert.doesNotMatch(baseline, /查看修复记录/);
  const retry = renderToStaticMarkup(h(TaskStudio, { ...props, workflow: { ...workflow, operator_cegis: [{ verification_status: "falsified", blocking_constraint: { kind: "exclude_candidate_graph" } }] }, state: "failed" }));
  assert.match(retry, /查看修复记录/);
});

test("a started task opens its live output and keeps cancellation within reach", () => {
  const { TaskStudio } = studio();
  const html = renderToStaticMarkup(h(TaskStudio, { ...props, workflow, state: "running", onCancel() {} }));
  assert.match(html, /nonce_send/);
  assert.match(html, /停止运行/);
  assert.match(html, /class="studio-setup" hidden=""/);
  assert.match(html, /aria-label="需求编辑器"/); // Keep clarification/form state mounted while inspecting a run.
  assert.doesNotMatch(html, /independent review controls/);
});

test("manual task panels survive polling but never leak into another run or lane", () => {
  const { resolveStudioPanel } = studio();
  const selection = { key: "semantic_action:run-1", panel: "setup" };
  assert.equal(resolveStudioPanel(selection, "semantic_action:run-1", true, "running"), "setup");
  assert.equal(resolveStudioPanel(selection, "semantic_action:run-2", true, "running"), "run");
  assert.equal(resolveStudioPanel(selection, "sketch:draft", false, "idle"), "setup");
  assert.equal(resolveStudioPanel(null, "semantic_action:draft", false, "submitting"), "run");
});

test("a selected evidence panel displays only its own artifacts", () => {
  const { WorkflowDetail } = loadSource(path.resolve("app/components/WorkflowWorkspace.tsx"));
  assert.equal(typeof WorkflowDetail, "function", "evidence details must render independently of task setup");
  const { buildWorkspace } = loadSource(path.resolve("app/lib/workflowWorkspace.ts"));
  const data = buildWorkspace({ ...workflow, requirement_semantic_plan: { protocol_id: "ModelOutput" }, retrieval: { hits: [{ chunk_id: "kb-1", source_path: "knowledge/signatures", source_sha256: "abc", text: "Signature knowledge" }] } });
  const sketchHtml = renderToStaticMarkup(h(WorkflowDetail, { data, panel: "sketch" }));
  assert.match(sketchHtml, /nonce_send/);
  assert.doesNotMatch(sketchHtml, /ModelOutput|Signature knowledge/);
  const ragHtml = renderToStaticMarkup(h(WorkflowDetail, { data, panel: "retrieval" }));
  assert.match(ragHtml, /Signature knowledge|knowledge\/signatures/);
  assert.doesNotMatch(ragHtml, /nonce_send/);
});

test("failed calls remain inspectable while no unbound knowledge is claimed as consumed", () => {
  const { WorkflowDetail } = loadSource(path.resolve("app/components/WorkflowWorkspace.tsx"));
  assert.equal(typeof WorkflowDetail, "function");
  const { buildWorkspace } = loadSource(path.resolve("app/lib/workflowWorkspace.ts"));
  const data = buildWorkspace({ ...workflow, model_call_records: [{ call_id: "failed-call", success: false, model: "test-model", purpose: "extract requirements" }] });
  const html = renderToStaticMarkup(h(WorkflowDetail, { data, panel: "model_calls" }));
  assert.match(html, /failed-call/);
  assert.match(html, /调用未成功/);
});

test("tool results are visible without granting acceptance or a certified model download", () => {
  const { TaskStudio } = studio();
  const html = renderToStaticMarkup(h(TaskStudio, { ...props, state: 'awaiting_fidelity', onDownload() {},
    workflow: {...workflow, canonical_kernel_check: {status:'passed'}, proofs:[{lemma:'DemoAgreement',status:'verified'}]}}));
  assert.match(html, /工具执行结果/);assert.match(html,/DemoAgreement/);assert.match(html,/已验证/);
  assert.match(html,/完整协议安全与需求一致性仍以正式验收为准/);
  assert.doesNotMatch(html,/下载已验收模型/);
});

