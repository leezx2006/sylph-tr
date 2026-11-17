import assert from "node:assert/strict";
import test from "node:test";
import path from "node:path";
import { createElement as h } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { loadSource } from "./helpers/render-source.mjs";

const workspace = () => loadSource(path.resolve("app/lib/workflowWorkspace.ts"));

test("the task landing presents a route and keeps local authentication inside settings", () => {
  const { default: Page } = loadSource(path.resolve("app/page.tsx"));
  const html = renderToStaticMarkup(h(Page));
  assert.match(html, /aria-label="协议任务路线"/);
  assert.match(html, /每一步，都有依据/);
  assert.doesNotMatch(html, /本地控制台认证/);
  assert.match(html, /等待连接/);
});

test("the backend activity contract overrides legacy node guessing without inventing completed stages", () => {
  const { buildWorkspace } = workspace();
  const data = buildWorkspace({ workflow_id: "run", state: "running", current_node: "host_elaboration_and_tamarin",
    workbench: { schema_version: "sylph-tr.workbench/1.0", workflow_id: "run",
      activity: { stage_id: "compile", node: "deterministic_compile", title: "正在构建验证模型", description: "检查类型与来源", live: true },
      stages: [{ id: "compile", status: "active" }, { id: "verification", status: "pending" }] } });
  assert.equal(data.current, "compile");
  assert.equal(data.activity.title, "正在构建验证模型");
  assert.equal(data.steps.find(row => row.id === "verification").status, "pending");
});

test("terminal activity is stationary even when a stale server contract says live", () => {
  const { buildWorkspace } = workspace();
  const data = buildWorkspace({ workflow_id: "run", state: "budget_exhausted", current_node: "operator_search",
    semantic_action_plan: { steps: [] }, workbench: { schema_version: "sylph-tr.workbench/1.0", workflow_id: "run",
      activity: { stage_id: "sketch", title: "预算用尽", live: true }, stages: [{ id: "sketch", status: "active" }] } });
  assert.equal(data.activity.live, false);
  assert.equal(data.steps.find(row => row.id === "sketch").status, "stopped");
  assert.equal(data.artifacts.find(row => row.key === "semantic_action_plan").value.steps.length, 0);
});

test("result shortcuts reveal task-owned generation, knowledge, sketch and verification", () => {
  const { TaskStudio } = loadSource(path.resolve("app/components/TaskStudio.tsx"));
  const html = renderToStaticMarkup(h(TaskStudio, { lane: "semantic_action", state: "failed", setup: null, workflow: {workflow_id: "run", state: "failed",
    current_node: "semantic_action_plan", semantic_action_plan: {steps: [{role: "Alice", step_id: "send_nonce", action: "send"}]},
    retrieval: {hits: [{id: "kb", text: "reference"}]}, model_call_records: [{call_id: "call", success: false}] } }));
  assert.match(html, /aria-label="本次运行的关键产物"/);
  assert.match(html, /模型输出/);
  assert.match(html, /参考知识/);
  assert.match(html, /协议草图/);
  assert.match(html, /验证记录/);
  assert.match(html, /0 条已送入模型/);
});

test("sketch messages are readable rather than displaying the complete action JSON as the headline", () => {
  const { WorkflowDetail } = loadSource(path.resolve("app/components/WorkflowWorkspace.tsx"));
  const { buildWorkspace } = workspace();
  const data = buildWorkspace({semantic_action_plan: {steps: [{role: "Alice", step_id: "challenge", actions: [{kind: "send", message_id: "hello"}]}]}});
  const html = renderToStaticMarkup(h(WorkflowDetail, {data, panel: "sketch"}));
  assert.match(html, /发送消息/);
  assert.match(html, /hello/);
  assert.match(html, /查看完整内容/);
});

test("candidate roles and individual proof outcomes are visible before opening raw records", () => {
  const { WorkflowDetail } = loadSource(path.resolve("app/components/WorkflowWorkspace.tsx"));
  const { buildWorkspace } = workspace();
  const data = buildWorkspace({requirement_semantic_plan: {protocol_id: "SignedRequest", roles: ["Alice", "Bob"], security_goals: [{kind: "injective_agreement"}]},
    proofs: [{lemma: "auth", status: "falsified"}, {lemma: "freshness", status: "timeout"}]});
  const requirements = renderToStaticMarkup(h(WorkflowDetail, {data, panel: "requirements"}));
  assert.match(requirements, /aria-label="候选需求摘要"/);
  assert.match(requirements, /Alice/);
  const proof = renderToStaticMarkup(h(WorkflowDetail, {data, panel: "verification"}));
  assert.match(proof, /aria-label="逐项性质观察结果"/);
  assert.match(proof, /发现反例/);
  assert.match(proof, /验证超时/);
  assert.doesNotMatch(proof, /严格验收通过/);
});
