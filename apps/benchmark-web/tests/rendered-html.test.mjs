import assert from "node:assert/strict";
import { access, readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { once } from "node:events";
import test from "node:test";

const root = new URL("../", import.meta.url);

async function render() {
  const workerUrl = new URL("../dist/server/index.js", import.meta.url);
  workerUrl.searchParams.set("test", `${process.pid}-${Date.now()}`);
  const { default: worker } = await import(workerUrl.href);
  return worker.fetch(
    new Request("http://localhost/", { headers: { accept: "text/html" } }),
    { ASSETS: { fetch: async () => new Response("Not found", { status: 404 }) } },
    { waitUntil() {}, passThroughOnException() {} },
  );
}

test("server-renders the real Sylph-TR workspace", async () => {
  const response = await render();
  assert.equal(response.status, 200);
  assert.match(response.headers.get("content-type") ?? "", /^text\/html\b/i);

  const html = await response.text();
  assert.match(html, /<title>Sylph-TR · 协议生成与可信验证控制台<\/title>/i);
  assert.match(html, /从协议需求到可信验证/);
  assert.match(html, /开始生成协议/);
  assert.match(html, /验证已有模型/);
  for (const label of ["总览", "协议生成", "Test-time Search", "RAG 检索", "Tamarin 验证", "义务图", "修复审计", "运行历史", "设置与诊断"]) {
    assert.match(html, new RegExp(label));
  }
  assert.match(html, /所有状态直接来自当前 VM 后端/);
  assert.doesNotMatch(html, /codex-preview|react-loading-skeleton|mock data|demo result/i);
  assert.doesNotMatch(html, /[\uE000-\uF8FF\uFFFD]/u);
});

test("uses centralized real API contracts and keeps product metadata", async () => {
  const [page, layout, packageJson, consoleSource, apiSource, typesSource, pipelineSource, proxySource] = await Promise.all([
    readFile(new URL("../app/page.tsx", import.meta.url), "utf8"),
    readFile(new URL("../app/layout.tsx", import.meta.url), "utf8"),
    readFile(new URL("../package.json", import.meta.url), "utf8"),
    readFile(new URL("../app/BenchmarkConsole.tsx", import.meta.url), "utf8"),
    readFile(new URL("../app/lib/api.ts", import.meta.url), "utf8"),
    readFile(new URL("../app/types.ts", import.meta.url), "utf8"),
    readFile(new URL("../app/components/WorkflowPipeline.tsx", import.meta.url), "utf8"),
    readFile(new URL("../app/api/sylph/[...path]/route.ts", import.meta.url), "utf8"),
  ]);

  assert.match(page, /BenchmarkConsole/);
  assert.match(layout, /协议生成与可信验证控制台/);
  assert.match(layout, /\/og-workbench\.png/);
  assert.match(consoleSource, /new SylphApi/);
  assert.match(consoleSource, /\/api\/checks/);
  assert.match(consoleSource, /\/api\/obligation-attempts/);
  assert.match(apiSource, /\/api\/rag\/retrieve/);
  assert.match(apiSource, /\/api\/generation-contract/);
  assert.match(apiSource, /\/api\/history/);
  assert.match(apiSource, /\/api\/obligation-attempts/);
  assert.match(apiSource, /X-Sylph-TR-Client/);
  assert.match(apiSource, /AbortController/);
  assert.match(apiSource, /ApiError/);
  assert.match(apiSource, /onUpdate/);
  assert.match(apiSource, /acceptedStatuses/);
  assert.match(apiSource, /180_000, \[503\]/);
  assert.match(consoleSource, /\/api\/sylph/);
  assert.match(proxySource, /SYLPH_TR_BACKEND_URL/);
  assert.match(proxySource, /SYLPH_TR_CONSOLE_TOKEN/);
  assert.match(proxySource, /SYLPH_TR_CONSOLE_TOKEN_FILE/);
  assert.match(proxySource, /Bearer \$\{token\}/);
  assert.doesNotMatch(proxySource, /request\.headers\.get\(["']authorization["']\)/i);
  assert.match(typesSource, /WorkflowPipeline/);
  assert.match(typesSource, /graph_paths/);
  assert.match(typesSource, /protocol_dsl/);
  assert.match(typesSource, /knowledge_flow/);
  assert.match(consoleSource, /Typed DSL · 协议状态机/);
  assert.match(consoleSource, /Knowledge Flow · 精确 def-use/);
  assert.match(consoleSource, /Deterministic Compiler/);
  assert.match(consoleSource, /唯一生产入口|运行规范 Typed DSL 工作流/);
  assert.doesNotMatch(consoleSource, /\/deepseek-run/);
  assert.doesNotMatch(consoleSource, /deepseek_run/);
  assert.doesNotMatch(consoleSource, /generation-requests|generation-agent|agent_result_callback/);
  assert.doesNotMatch(consoleSource, /reasoning_mode|structured_cot|vost_cot|two_stage/);
  assert.match(consoleSource, /generation_workflow/);
  assert.doesNotMatch(consoleSource, /\b(?:lo|qlo)ra\b|adapter_loaded|local_adapter/i);
  assert.match(consoleSource, /Console API auth/);
  assert.match(consoleSource, /workflow\?\.pipeline/);
  assert.match(consoleSource, /retrieval_mode: retrievalMode/);
  assert.match(consoleSource, /search_ablation: searchAblation/);
  assert.match(consoleSource, /prompt_version: health\.generation_contract\.prompt_version/);
  assert.match(consoleSource, /patch_response_classification/);
  assert.match(consoleSource, /semantic_adequacy_contract: semanticContract/);
  assert.match(consoleSource, /semantic_adequacy_mode: semanticAdequacyMode/);
  assert.match(consoleSource, /tamarin_frontend_attestation/);
  assert.match(consoleSource, /Paper A · 独立语义充分性/);
  assert.match(consoleSource, /<dt>Paper B<\/dt>/);
  assert.match(typesSource, /generation_contract/);
  assert.match(typesSource, /semantic_adequacy_modes/);
  assert.match(typesSource, /patch_prompt_usage/);
  assert.match(consoleSource, /GraphPathList/);
  assert.match(pipelineSource, /C_sys certified/);
  assert.match(pipelineSource, /确定性图路径|GraphPathList/);
  assert.doesNotMatch(layout, /codex-preview|Starter Project|_sites-preview/);
  assert.doesNotMatch(packageJson, /react-loading-skeleton/);
  assert.doesNotMatch(consoleSource, /[\uE000-\uF8FF\uFFFD]/u);

  await access(new URL("../public/og-workbench.png", import.meta.url));
  await assert.rejects(access(new URL("../app/_sites-preview", root)));
});

test("same-origin proxy injects only the server-side console token", async (t) => {
  let observed = {};
  const backend = createServer((request, response) => {
    observed = { url: request.url, authorization: request.headers.authorization, client: request.headers["x-sylph-tr-client"] };
    const accepted = request.headers.authorization === "Bearer proxy-test-token";
    response.writeHead(accepted ? 200 : 401, { "content-type": "application/json" });
    response.end(JSON.stringify({ accepted }));
  });
  backend.listen(0, "127.0.0.1");
  await once(backend, "listening");
  t.after(() => backend.close());
  const address = backend.address();
  assert.ok(address && typeof address === "object");

  const previousBackend = process.env.SYLPH_TR_BACKEND_URL;
  const previousToken = process.env.SYLPH_TR_CONSOLE_TOKEN;
  process.env.SYLPH_TR_BACKEND_URL = `http://127.0.0.1:${address.port}`;
  process.env.SYLPH_TR_CONSOLE_TOKEN = "proxy-test-token";
  t.after(() => {
    if (previousBackend === undefined) delete process.env.SYLPH_TR_BACKEND_URL;
    else process.env.SYLPH_TR_BACKEND_URL = previousBackend;
    if (previousToken === undefined) delete process.env.SYLPH_TR_CONSOLE_TOKEN;
    else process.env.SYLPH_TR_CONSOLE_TOKEN = previousToken;
  });

  const workerUrl = new URL("../dist/server/index.js", import.meta.url);
  workerUrl.searchParams.set("proxy-test", `${process.pid}-${Date.now()}`);
  const { default: worker } = await import(workerUrl.href);
  const anonymous = await worker.fetch(
    new Request("http://localhost/api/sylph/api/history?limit=1"),
    { ASSETS: { fetch: async () => new Response("Not found", { status: 404 }) } },
    { waitUntil() {}, passThroughOnException() {} },
  );
  assert.equal(anonymous.status, 401);
  assert.deepEqual(await anonymous.json(), {
    error: "authentication_required",
    message: "请先登录后再访问 Sylph-TR 后端。",
  });

  const response = await worker.fetch(
    new Request("http://localhost/api/sylph/api/history?limit=1", {
      headers: {
        authorization: "Bearer browser-controlled-token",
        "oai-authenticated-user-id": "test-user",
      },
    }),
    { ASSETS: { fetch: async () => new Response("Not found", { status: 404 }) } },
    { waitUntil() {}, passThroughOnException() {} },
  );
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { accepted: true });
  assert.deepEqual(observed, {
    url: "/api/history?limit=1",
    authorization: "Bearer proxy-test-token",
    client: "benchmark-console",
  });
});

test("same-origin proxy enforces the request limit without Content-Length", async () => {
  const workerUrl = new URL("../dist/server/index.js", import.meta.url);
  workerUrl.searchParams.set("proxy-limit-test", `${process.pid}-${Date.now()}`);
  const { default: worker } = await import(workerUrl.href);
  const request = new Request("http://localhost/api/sylph/api/checks", {
    method: "POST",
    headers: {
      "content-type": "application/octet-stream",
      "oai-authenticated-user-id": "test-user",
    },
    body: new Uint8Array(8 * 1024 * 1024 + 1),
  });
  assert.equal(request.headers.get("content-length"), null);
  const response = await worker.fetch(
    request,
    { ASSETS: { fetch: async () => new Response("Not found", { status: 404 }) } },
    { waitUntil() {}, passThroughOnException() {} },
  );
  assert.equal(response.status, 413);
  assert.equal((await response.json()).error, "request_too_large");
});
