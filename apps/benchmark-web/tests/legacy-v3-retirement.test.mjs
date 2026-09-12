import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { SylphApi, ApiError } from "../app/lib/api.ts";
import { loadSource } from "./helpers/render-source.mjs";

test("retired v3 start and resume reject locally without sending requests", async (t) => {
  let requests = 0;
  const previousFetch = globalThis.fetch;
  const previousWindow = globalThis.window;
  globalThis.window = globalThis;
  globalThis.fetch = async () => { requests += 1; return Response.json({ workflow_id: "old", state: "running" }); };
  t.after(() => { globalThis.fetch = previousFetch; globalThis.window = previousWindow; });
  const api = new SylphApi("http://unused.invalid");
  for (const invoke of [() => api.startSemanticV3Workflow({ pilot_id: "public-test/v3" }), () => api.resumeSemanticV3Workflow("old", 180)]) {
    await assert.rejects(invoke, (error) => error instanceof ApiError && error.status === 410 && error.code === "legacy_v3_retired");
  }
  assert.equal(requests, 0);
});

test("current canonical submission and historical lookup keep their actual API routes", async (t) => {
  const seen = [];
  const previousFetch = globalThis.fetch;
  const previousWindow = globalThis.window;
  globalThis.window = globalThis;
  globalThis.fetch = async (url, init) => {
    seen.push({ url, method: init.method ?? "GET", body: init.body ? JSON.parse(init.body) : null });
    return Response.json({ workflow_id: "test-record", state: "queued" });
  };
  t.after(() => { globalThis.fetch = previousFetch; globalThis.window = previousWindow; });
  const api = new SylphApi("http://unused.invalid");
  await api.startSemanticActionWorkflow({ host_task_id: "public-test" });
  await api.getCanonicalWorkflow("historical-test");
  await api.retryWorkflow("canonical-test");
  assert.deepEqual(seen, [
    { url: "http://unused.invalid/api/generation-workflows", method: "POST", body: { workflow_kind: "semantic_action", host_task_id: "public-test" } },
    { url: "http://unused.invalid/api/generation-workflows/historical-test", method: "GET", body: null },
    { url: "http://unused.invalid/api/generation-workflows/canonical-test/retry", method: "POST", body: {} },
  ]);
});

test("historical v3 results render for audit without execution controls or current certification", () => {
  const { LegacyV3History } = loadSource(fileURLToPath(new URL("../app/components/LegacyV3History.tsx", import.meta.url)));
  const record = {
    workflow_kind: "semantic_v3", workflow_id: "historical-fixture", state: "succeeded",
    input: { pilot_id: "public-fixture/v3", natural_language: "Public historical requirement" },
    options: { proof_timeout_seconds: 180 },
    accepted: true, semantic_fidelity_passed: true, executability_proved: true, security_goal_proved: true,
    compiled: { model_spthy: "theory HistoricalFixture begin end", model_sha256: "historical-hash" },
    selection: { choices: "historical-only" },
  };
  const original = JSON.stringify(record);
  const html = renderToStaticMarkup(createElement(LegacyV3History, { workflow: record, onDownload() {} }));
  assert.match(html, /已退役，仅供读取与审计/);
  assert.match(html, /historical-fixture|Public historical requirement/);
  assert.match(html, /theory HistoricalFixture begin end/);
  assert.match(html, /下载历史模型（未重新验证）/);
  assert.doesNotMatch(html, /<input|<select|<textarea|启动唯一主链|恢复证明|status-accepted|严格验收通过/);
  assert.equal(JSON.stringify(record), original);
});

test("historical v3 empty state does not request a disabled catalog", () => {
  const { LegacyV3History } = loadSource(fileURLToPath(new URL("../app/components/LegacyV3History.tsx", import.meta.url)));
  const html = renderToStaticMarkup(createElement(LegacyV3History, { workflow: null, onDownload() {} }));
  assert.match(html, /从运行历史打开或导入旧任务/);
  assert.doesNotMatch(html, /等待草图库|启动唯一主链|恢复证明|<input|<select/);
});

test("historical download handler preserves text and labels it unverified", () => {
  const { LegacyV3History } = loadSource(fileURLToPath(new URL("../app/components/LegacyV3History.tsx", import.meta.url)));
  const downloaded = [];
  const tree = LegacyV3History({
    workflow: { workflow_id: "old-public-task", compiled: { model_spthy: "theory Old\nbegin\nend\n" } },
    onDownload: (...args) => downloaded.push(args),
  });
  function buttons(node) {
    if (Array.isArray(node)) return node.flatMap(buttons);
    if (!node || typeof node !== "object") return [];
    return [...(node.type === "button" ? [node] : []), ...buttons(node.props?.children)];
  }
  const button = buttons(tree).find((item) => item.props.children === "下载历史模型（未重新验证）");
  assert.ok(button, "historical artifact remains downloadable from the real component");
  button.props.onClick();
  assert.deepEqual(downloaded, [["old-public-task-historical-unverified.spthy", "theory Old\nbegin\nend\n"]]);
});
