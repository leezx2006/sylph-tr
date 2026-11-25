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

test("server-renders the real sylphtr workspace", async () => {
  const response = await render();
  assert.equal(response.status, 200);
  assert.match(response.headers.get("content-type") ?? "", /^text\/html\b/i);
  assert.equal(response.headers.get("x-frame-options"), "DENY");
  assert.match(response.headers.get("content-security-policy") ?? "", /frame-ancestors 'none'/);

  const html = await response.text();
  assert.match(html, /<title>sylphtr · 协议生成与可信验证控制台<\/title>/i);
  assert.match(html, /id="workbench-stage-title"[^>]*>协议输入/);
  assert.doesNotMatch(html, /本地控制台认证|会话口令|登录本地会话/);
  assert.match(html, /aria-label="协议工作流"/);
  assert.match(html, /自然语言需求/);
  assert.match(html, /保存与确认/);
  assert.doesNotMatch(html, /<h2>核心能力<\/h2>/);
  for (const label of ["协议任务", "运行历史", "连接设置"]) {
    assert.match(html, new RegExp(label));
  }
  assert.match(html, /需求入口/);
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
  assert.doesNotMatch(page + consoleSource, /LocalSession|ensureLocalSession|sylph-local-session-ready/);
  assert.match(layout, /协议生成与可信验证控制台/);
  assert.match(layout, /\/og-workbench\.png/);
  assert.match(consoleSource, /new SylphApi/);
  assert.match(consoleSource, /\/api\/checks/);
  assert.match(consoleSource, /\/api\/obligation-attempts/);
  assert.match(apiSource, /\/api\/rag\/retrieve/);
  assert.match(apiSource, /\/api\/history/);
  assert.match(apiSource, /workflow_kind: "online"/);
  assert.match(apiSource, /workflow_kind: "semantic_action"/);
  // v3 execution is retired; behavioral rejection is covered by
  // legacy-v3-retirement.test.mjs rather than requiring a legacy POST payload.
  assert.match(apiSource, /\/api\/semantic-sketches-v3/);
  assert.doesNotMatch(apiSource, /\/api\/direct-generation-workflows/);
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
  assert.match(consoleSource, /workflow_kind: "typed_dsl"/);
  assert.match(consoleSource, /正式 benchmark 模式/);
  assert.match(consoleSource, /semantic_fidelity_trust_configured/);
  assert.doesNotMatch(consoleSource, /\/deepseek-run/);
  assert.match(consoleSource, /adapter_loaded/);
  assert.match(consoleSource, /Console API auth/);
  assert.match(consoleSource, /workflow\?\.pipeline/);
  assert.match(consoleSource, /GraphPathList/);
  assert.match(pipelineSource, /严格验收/);
  assert.doesNotMatch(pipelineSource, /接受真值|真值所有者|C_sys certified/);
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
  const previousMode = process.env.SYLPH_TR_PROXY_AUTH_MODE;
  process.env.SYLPH_TR_PROXY_AUTH_MODE = "local";
  process.env.SYLPH_TR_BACKEND_URL = `http://127.0.0.1:${address.port}`;
  process.env.SYLPH_TR_CONSOLE_TOKEN = "proxy-test-token";
  t.after(() => {
    if (previousBackend === undefined) delete process.env.SYLPH_TR_BACKEND_URL;
    else process.env.SYLPH_TR_BACKEND_URL = previousBackend;
    if (previousToken === undefined) delete process.env.SYLPH_TR_CONSOLE_TOKEN;
    else process.env.SYLPH_TR_CONSOLE_TOKEN = previousToken;
    if (previousMode === undefined) delete process.env.SYLPH_TR_PROXY_AUTH_MODE;
    else process.env.SYLPH_TR_PROXY_AUTH_MODE = previousMode;
  });

  const workerUrl = new URL("../dist/server/index.js", import.meta.url);
  workerUrl.searchParams.set("proxy-test", `${process.pid}-${Date.now()}`);
  const { default: worker } = await import(workerUrl.href);
  const anonymous = await worker.fetch(
    new Request("http://localhost/api/sylph/api/history?limit=1"),
    { ASSETS: { fetch: async () => new Response("Not found", { status: 404 }) } },
    { waitUntil() {}, passThroughOnException() {} },
  );
  assert.equal(anonymous.status, 200);
  assert.deepEqual(await anonymous.json(), { accepted: true });
  assert.equal(anonymous.headers.get("set-cookie"), null);
  const remote = await worker.fetch(
    new Request("http://remote.example/api/sylph/api/history?limit=1"),
    { ASSETS: { fetch: async () => new Response("Not found", { status: 404 }) } },
    { waitUntil() {}, passThroughOnException() {} },
  );
  assert.equal(remote.status, 403);

  const response = await worker.fetch(
    new Request("http://localhost/api/sylph/api/history?limit=1", {
      headers: {
        authorization: "Bearer browser-controlled-token",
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

test("same-origin proxy enforces the request limit without Content-Length", async (t) => {
  for (const [key, value] of Object.entries({SYLPH_TR_PROXY_AUTH_MODE: "local", SYLPH_TR_CONSOLE_TOKEN: "synthetic-limit-token", SYLPH_TR_BACKEND_URL: "http://127.0.0.1:8788"})) {
    const previous = process.env[key]; process.env[key] = value;
    t.after(() => { if (previous === undefined) delete process.env[key]; else process.env[key] = previous; });
  }
  const workerUrl = new URL("../dist/server/index.js", import.meta.url);
  workerUrl.searchParams.set("proxy-limit-test", `${process.pid}-${Date.now()}`);
  const { default: worker } = await import(workerUrl.href);
  const request = new Request("http://localhost/api/sylph/api/checks", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      origin: "http://localhost",
      "sec-fetch-site": "same-origin",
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
