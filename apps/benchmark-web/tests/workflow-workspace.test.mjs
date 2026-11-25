import assert from "node:assert/strict";
import test from "node:test";
import path from "node:path";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { loadSource } from "./helpers/render-source.mjs";

async function model() {
  const implementation = await import("../app/lib/workflowWorkspace.ts").catch(() => null);
  assert.ok(implementation, "workflow evidence must be projected into a navigable workspace");
  return implementation;
}
const base = { workflow_id: "test-run", workflow_kind: "semantic_action", state: "running", current_node: "host_elaboration_and_tamarin", input: { natural_language: "Alice signs a nonce", requirement_environment: {} }, options: { executable_operator_mode: true }, model_call_records: [] };

test("kernel evidence remains a separate artifact and does not grant acceptance", async () => {
  const { buildWorkspace } = await model();
  const report = { status: "passed", passed: true, full_refinement_proved: false, protocol_security_proved: false };
  const result = buildWorkspace({ ...base, canonical_kernel_check: report, accepted: false });
  const artifact = result.artifacts.find(a => a.key === "canonical_kernel_check");
  assert.deepEqual(artifact.value, report);
  assert.match(artifact.title, /不代替协议证明与保真审核/);
  assert.equal(result.steps.find(s => s.id === "result").status, "pending");
});

test("a coarse backend node does not fabricate completed proof stages", async () => {
  const { buildWorkspace } = await model();
  const result = buildWorkspace({ ...base, semantic_action_plan: { steps: [{ step_id: "send", role: "Alice", action: "send" }] } });
  assert.equal(result.current, "verification");
  assert.equal(result.steps.find(s => s.id === "verification").status, "active");
  assert.equal(result.steps.find(s => s.id === "sketch").status, "available");
  assert.equal(result.steps.find(s => s.id === "requirements").status, "pending");
  assert.equal(result.steps.find(s => s.id === "result").status, "pending");
});

test("RAG rows require successful call binding before claiming model consumption", async () => {
  const { buildWorkspace } = await model();
  const workflow = { ...base, retrieval: { retrieved_atomic_operators: [{ operator_id: "sign", source_hash: "abc", contract: { kind: "signature" } }, { operator_id: "verify", source_hash: "def", contract: {} }] }, model_call_records: [{ call_id: "call-1", success: true, specific_retrieval_in_prompt: true, retrieval_context_bound: true, selected_retrieval_ids: ["sign"] }, { call_id: "failed", success: false, retrieval_context_bound: true, selected_retrieval_ids: ["verify"] }] };
  const result = buildWorkspace(workflow);
  assert.deepEqual(result.knowledge.map(k => [k.id, k.calls]), [["sign", ["call-1"]], ["verify", []]]);
  assert.equal(result.knowledge[0].sourceHash, "abc");
});

test("frozen and sketch runs explain why no LLM or RAG is used", async () => {
  const { buildWorkspace } = await model();
  const result = buildWorkspace({ ...base, input: { ...base.input, fixed_semantic_action_plan: { steps: [] } }, options: { model_output_authority: "none_frozen_model", text_rag_enabled: false } });
  assert.equal(result.steps.find(s => s.id === "retrieval").status, "skipped");
  assert.match(result.modelNote, /冻结/);
  assert.equal(result.artifacts.find(a => a.key === "semantic_action_plan").owner, "用户冻结输入");
  assert.match(buildWorkspace({ ...base, workflow_kind: "sketch" }).modelNote, /确定性/);
});

test("terminal failures retain artifacts without inventing a completed stage", async () => {
  const { buildWorkspace } = await model();
  const result = buildWorkspace({ ...base, state: "budget_exhausted", current_node: "operator_search", semantic_action_plan: { steps: [] }, terminal_reason: "limit reached" });
  assert.equal(result.steps.find(s => s.id === "sketch").status, "stopped");
  assert.equal(result.steps.find(s => s.id === "verification").status, "pending");
  assert.equal(result.artifacts.find(a => a.key === "semantic_action_plan").value.steps.length, 0);
});

test("workspace renders actual model output, source knowledge and sketch steps", async () => {
  await model();
  const { WorkflowWorkspace } = loadSource(path.resolve("app/components/WorkflowWorkspace.tsx"));
  const input = { ...base, semantic_action_plan: { steps: [{ step_id: "send_nonce", role: "Alice", action: "send" }] }, requirement_semantic_plan: { protocol_id: "SignedNonce" }, retrieval: { retrieved_atomic_operators: [{ operator_id: "sign", source_hash: "abc", contract: { kind: "signature" } }] } };
  const render = current_node => renderToStaticMarkup(createElement(WorkflowWorkspace, { workflow: { ...input, current_node } }));
  const html = render("semantic_action_plan");
  for (const text of ["流程与产物", "send_nonce", "Alice", "test-run", "主机确定性生成"]) assert.ok(html.includes(text), text);
  assert.match(render("requirement_semantic_plan"), /SignedNonce/);
  const rag = render("retrieval");
  for (const text of ["sign", "abc", "尚无调用绑定证据"]) assert.ok(rag.includes(text), text);
  assert.match(html, /id="workflow-artifact-semantic_action_plan"/);
  assert.ok(html.includes("执行中"));
});

test("a bound context without prompt delivery cannot claim model consumption", async () => {
  const { buildWorkspace } = await model();
  const result = buildWorkspace({ ...base, retrieval: { retrieval_sha256: "new-packet", hits: [{ chunk_id: "sign", text: "new content" }] }, model_call_records: [{ call_id: "old", success: true, retrieval_context_bound: true, specific_retrieval_in_prompt: false, selected_retrieval_ids: ["sign"] }] });
  assert.deepEqual(result.knowledge[0].calls, []);
});

test("closed-goal generation exposes its output without attributing host actions to the LLM", async () => {
  const { buildWorkspace } = await model();
  const result = buildWorkspace({ ...base, options: { signature_goal_mode: true }, input: { ...base.input, signature_goal: { signer: "Alice", verifier: "Bob" } }, semantic_action_plan: { steps: [] } });
  assert.equal(result.artifacts.find(a => a.key === "signature_goal")?.value.signer, "Alice");
  assert.equal(result.artifacts.find(a => a.key === "signature_goal")?.owner, "大语言模型候选");
  assert.equal(result.artifacts.find(a => a.key === "semantic_action_plan")?.owner, "主机确定性生成");
});
