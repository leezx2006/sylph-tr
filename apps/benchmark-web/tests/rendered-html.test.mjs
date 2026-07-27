import assert from "node:assert/strict";
import { access, readFile } from "node:fs/promises";
import test from "node:test";

const templateRoot = new URL("../", import.meta.url);

async function render() {
  const workerUrl = new URL("../dist/server/index.js", import.meta.url);
  workerUrl.searchParams.set("test", `${process.pid}-${Date.now()}`);
  const { default: worker } = await import(workerUrl.href);

  return worker.fetch(
    new Request("http://localhost/", {
      headers: { accept: "text/html" },
    }),
    {
      ASSETS: {
        fetch: async () => new Response("Not found", { status: 404 }),
      },
    },
    {
      waitUntil() {},
      passThroughOnException() {},
    },
  );
}

test("server-renders the Sylph-TR benchmark console", async () => {
  const response = await render();
  assert.equal(response.status, 200);
  assert.match(response.headers.get("content-type") ?? "", /^text\/html\b/i);

  const html = await response.text();
  assert.match(html, /<title>Sylph-TR Benchmark Console<\/title>/i);
  assert.match(html, /检查 Tamarin 协议/);
  assert.match(html, /13/);
  assert.match(html, /Tamarin 1\.12/);
  assert.match(html, /Benchmark 案例/);
  assert.match(html, /检测连接/);
  assert.match(html, /验证后端/);
  assert.match(html, /当前 Benchmark 基线/);
  assert.match(html, /通用检查/);
  assert.match(html, /Benchmark 任务评测/);
  assert.match(html, /上传待检查代码/);
  assert.match(html, /开始通用检查/);
  assert.match(html, /通用模式不要求案例接口/);
  assert.match(html, /检查 \/ 评测结果/);
  assert.match(html, /语义契约/);
  assert.match(html, /等待语法、可执行性、安全性质与语义契约证据/);
  assert.match(html, /导入已有报告（备用）/);
  assert.doesNotMatch(html, /codex-preview|react-loading-skeleton/i);
});

test("removes starter metadata and keeps product assets wired", async () => {
  const [page, layout, packageJson] = await Promise.all([
    readFile(new URL("../app/page.tsx", import.meta.url), "utf8"),
    readFile(new URL("../app/layout.tsx", import.meta.url), "utf8"),
    readFile(new URL("../package.json", import.meta.url), "utf8"),
  ]);

  assert.match(page, /BenchmarkConsole/);
  assert.match(layout, /Sylph-TR Benchmark Console/);
  assert.match(layout, /\/og-v2\.png/);
  assert.doesNotMatch(layout, /codex-preview|Starter Project|_sites-preview/);
  assert.doesNotMatch(packageJson, /react-loading-skeleton/);

  await access(new URL("../public/og-v2.png", import.meta.url));
  await assert.rejects(
    access(new URL("../app/_sites-preview", templateRoot)),
  );
});
