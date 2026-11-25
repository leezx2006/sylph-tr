import { readFileSync } from "node:fs";

const DEFAULT_BACKEND_URL = "http://127.0.0.1:8788";
const MAX_PROXY_REQUEST_BYTES = 8 * 1024 * 1024;
const MAX_PROXY_RESPONSE_BYTES = 24 * 1024 * 1024;
const DEFAULT_PROXY_TIMEOUT_MS = 180_000;
const MAX_PROXY_TIMEOUT_MS = 600_000;

type RouteContext = { params: Promise<{ path: string[] }> };

class BodyLimitError extends Error {
  readonly direction: "request" | "response";

  constructor(direction: "request" | "response") {
    super(`${direction} body exceeded the proxy limit`);
    this.name = "BodyLimitError";
    this.direction = direction;
  }
}

function backendUrl() {
  return (process.env.SYLPH_TR_BACKEND_URL ?? DEFAULT_BACKEND_URL).replace(/\/+$/, "");
}

function consoleToken() {
  const direct = process.env.SYLPH_TR_CONSOLE_TOKEN?.trim();
  if (direct) return direct;
  const tokenFile = process.env.SYLPH_TR_CONSOLE_TOKEN_FILE?.trim();
  if (!tokenFile) return "";
  try {
    return readFileSync(tokenFile, "utf-8").trim();
  } catch {
    return "";
  }
}

function jsonError(status: number, error: string, message: string) {
  return Response.json(
    { error, message },
    { status, headers: { "Cache-Control": "no-store" } },
  );
}

function writeRequestError(request: Request) {
  if (request.method === "GET" || request.method === "HEAD") return null;
  // Require the complete origin before injecting server-side backend authority.
  // A different local port is a different application.
  if (request.headers.get("origin") !== new URL(request.url).origin) {
    return jsonError(403, "same_origin_required", "写入请求必须来自当前控制台。");
  }
  const site = request.headers.get("sec-fetch-site");
  const mode = request.headers.get("sec-fetch-mode");
  if ((site !== null && site !== "same-origin") || mode === "navigate" || mode === "no-cors") {
    return jsonError(403, "same_origin_required", "写入请求必须来自当前控制台。");
  }
  if (request.headers.get("content-type")?.split(";", 1)[0].trim().toLowerCase() !== "application/json") {
    return jsonError(415, "json_content_type_required", "写入请求必须使用 application/json。");
  }
  return null;
}

function proxyTimeoutMs(path: string[]) {
  const configured = process.env.SYLPH_TR_PROXY_TIMEOUT_MS;
  if (configured === undefined) {
    return path.length === 2 && path[0] === "api" && path[1] === "capability-smokes"
      ? MAX_PROXY_TIMEOUT_MS : DEFAULT_PROXY_TIMEOUT_MS;
  }
  const value = Number(configured);
  return /^\d+$/.test(configured) && Number.isSafeInteger(value) && value > 0 && value <= MAX_PROXY_TIMEOUT_MS
    ? value : null;
}

function proxyAccessAllowed(request: Request) {
  const mode = process.env.SYLPH_TR_PROXY_AUTH_MODE ?? "local";
  if (mode === "platform") {
    // Only a trusted hosting gateway may supply this identity in hosted mode.
    return Boolean(request.headers.get("oai-authenticated-user-id")?.trim());
  }
  if (mode !== "local") return false;
  // Local access needs no browser login. Both ends must stay on loopback;
  // this is not an authentication scheme for a shared or remote deployment.
  if (["forwarded", "x-forwarded-for"].some(name => request.headers.has(name))) return false;
  const site = request.headers.get("sec-fetch-site");
  if (site !== null && site !== "same-origin" && site !== "none") return false;
  try {
    const incoming = new URL(request.url);
    const origin = request.headers.get("origin");
    if (origin !== null && origin !== incoming.origin) return false;
    // The local Worker can repeat the original host; it cannot replace it.
    const forwardedHost = request.headers.get("x-forwarded-host");
    if (forwardedHost !== null && forwardedHost !== incoming.host) return false;
    return [incoming, new URL(backendUrl())].every(url =>
      ["http:", "https:"].includes(url.protocol)
      && ["127.0.0.1", "localhost", "[::1]"].includes(url.hostname)
      && !url.username && !url.password);
  } catch { return false; }
}

async function readLimitedBody(
  stream: ReadableStream<Uint8Array> | null,
  maximumBytes: number,
  direction: "request" | "response",
  signal?: AbortSignal,
) {
  signal?.throwIfAborted();
  if (!stream) return undefined;
  const reader = stream.getReader();
  const cancel = () => { void reader.cancel(signal?.reason).catch(() => {}); };
  signal?.addEventListener("abort", cancel, { once: true });
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      signal?.throwIfAborted();
      const { done, value } = await reader.read();
      signal?.throwIfAborted();
      if (done) break;
      total += value.byteLength;
      if (total > maximumBytes) {
        await reader.cancel();
        throw new BodyLimitError(direction);
      }
      chunks.push(value);
    }
  } finally {
    signal?.removeEventListener("abort", cancel);
    reader.releaseLock();
  }
  const body = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    body.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return body.buffer;
}

async function proxy(request: Request, context: RouteContext) {
  const { path } = await context.params;
  if (!Array.isArray(path) || !path.length || path.some((part) => !/^[a-zA-Z0-9._-]+$/.test(part))) {
    return jsonError(400, "invalid_proxy_path", "后端代理路径不合法。");
  }

  if (path.length === 1 && path[0] === "local-session") {
    return jsonError(410, "frontend_login_removed", "前端登录已取消，请刷新页面直接使用本机控制台。");
  }

  const invalidWrite = writeRequestError(request);
  if (invalidWrite) return invalidWrite;
  if (!proxyAccessAllowed(request)) {
    return jsonError(403, "proxy_access_denied", "此入口不允许访问后端：本机模式仅限回环地址，托管模式需要受信身份。");
  }
  const timeoutMs = proxyTimeoutMs(path);
  if (timeoutMs === null) {
    return jsonError(503, "invalid_proxy_timeout", "前端代理超时配置必须为 1 到 600000 毫秒的整数。");
  }

  const incoming = new URL(request.url);
  const target = new URL(`/${path.join("/")}`, `${backendUrl()}/`);
  target.search = incoming.search;

  const declaredRequestLength = request.headers.get("content-length");
  const contentLength = declaredRequestLength === null ? null : Number(declaredRequestLength);
  if (contentLength !== null && (!Number.isFinite(contentLength) || contentLength < 0 || contentLength > MAX_PROXY_REQUEST_BYTES)) {
    return jsonError(413, "request_too_large", "请求体超过前端代理上限。");
  }

  const headers = new Headers({
    Accept: "application/json",
    "X-Sylph-TR-Client": "benchmark-console",
  });
  const contentType = request.headers.get("content-type");
  if (contentType) headers.set("Content-Type", contentType);
  if (request.headers.get("prefer") === "respond-async") headers.set("Prefer", "respond-async");
  const token = consoleToken();
  if (!token) return jsonError(503, "backend_token_unconfigured", "服务端尚未配置后端访问密钥，请检查启动配置。");
  headers.set("Authorization", `Bearer ${token}`);

  const deadline = new AbortController();
  const signal = AbortSignal.any([request.signal, deadline.signal]);
  const timer = setTimeout(() => deadline.abort(new DOMException("Proxy deadline exceeded", "TimeoutError")), timeoutMs);
  try {
    const requestBody = request.method === "GET" || request.method === "HEAD"
      ? undefined
      : await readLimitedBody(request.body, MAX_PROXY_REQUEST_BYTES, "request", signal);
    signal.throwIfAborted();
    const response = await fetch(target, {
      method: request.method,
      headers,
      body: requestBody,
      redirect: "manual",
      signal,
    });
    const responseHeaders = new Headers();
    for (const name of ["content-type", "retry-after", "www-authenticate", "content-disposition", "x-content-sha256"]) {
      const value = response.headers.get(name);
      if (value) responseHeaders.set(name, value);
    }
    const location = response.headers.get("location");
    if (location?.startsWith("/api/")) {
      responseHeaders.set("location", `/api/sylph${location}`);
    }
    responseHeaders.set("Cache-Control", "no-store");
    const declaredResponseLength = response.headers.get("content-length");
    const declaredLength = declaredResponseLength === null ? null : Number(declaredResponseLength);
    if (declaredLength !== null && (!Number.isFinite(declaredLength) || declaredLength < 0 || declaredLength > MAX_PROXY_RESPONSE_BYTES)) {
      await response.body?.cancel();
      return jsonError(502, "backend_response_too_large", "后端响应超过前端代理上限。");
    }
    const responseBody = await readLimitedBody(response.body, MAX_PROXY_RESPONSE_BYTES, "response", signal);
    return new Response(responseBody, { status: response.status, headers: responseHeaders });
  } catch (error) {
    // This ends only this HTTP exchange. Persisted async jobs require their
    // explicit /cancel endpoint; disconnecting must never issue another POST.
    if (request.signal.aborted) {
      return jsonError(499, "client_request_cancelled", "已停止等待本次请求；后台任务如已创建，仍需显式取消。");
    }
    if (deadline.signal.aborted) {
      return jsonError(504, "backend_timeout", "代理等待后端超时；后台任务如已创建，仍需显式取消。");
    }
    if (error instanceof BodyLimitError) {
      return error.direction === "request"
        ? jsonError(413, "request_too_large", "请求体超过前端代理上限。")
        : jsonError(502, "backend_response_too_large", "后端响应超过前端代理上限。");
    }
    const reason = error instanceof Error ? error.name : "connection_error";
    return jsonError(502, "backend_unreachable", `无法连接 Sylph-TR 后端（${reason}）。`);
  } finally {
    clearTimeout(timer);
  }
}

export const GET = proxy;
export const POST = proxy;
