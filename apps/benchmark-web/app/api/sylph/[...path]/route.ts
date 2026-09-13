import { readFileSync } from "node:fs";
import { timingSafeEqual } from "node:crypto";

const DEFAULT_BACKEND_URL = "http://127.0.0.1:8788";
const MAX_PROXY_REQUEST_BYTES = 8 * 1024 * 1024;
const MAX_PROXY_RESPONSE_BYTES = 24 * 1024 * 1024;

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

function proxyAccessAllowed(request: Request) {
  const secret = process.env.SYLPH_TR_LOCAL_SESSION_TOKEN?.trim();
  if (secret) {
    const credential = request.headers.get("cookie")?.split(";").map(v => v.trim()).find(v => v.startsWith("sylph_local_session="))?.slice("sylph_local_session=".length) ?? "";
    const actual = Buffer.from(credential), expected = Buffer.from(secret);
    return actual.length === expected.length && timingSafeEqual(actual, expected);
  }
  // Forwarded platform identity is trusted only in explicitly hosted mode.
  return process.env.SYLPH_TR_PROXY_AUTH_MODE === "platform" && Boolean(request.headers.get("oai-authenticated-user-id")?.trim());
}

function localAutomaticSessionAvailable(request: Request) {
  // Opt-in for the loopback-only launcher. This is not authentication for a
  // shared/hosted deployment, nor protection against programs on this computer.
  if (process.env.SYLPH_TR_LOCAL_AUTO_LOGIN !== "1"
    || process.env.SYLPH_TR_PROXY_AUTH_MODE !== "local"
    || !process.env.SYLPH_TR_LOCAL_SESSION_TOKEN?.trim()
    || !consoleToken()) return false;
  if (["forwarded", "x-forwarded-for"].some(name => request.headers.has(name))) return false;
  try {
    const incoming = new URL(request.url);
    // vinext's local Worker supplies this header even without a reverse proxy.
    // It may only repeat the actual loopback host, never replace its identity.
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
) {
  if (!stream) return undefined;
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maximumBytes) {
        await reader.cancel();
        throw new BodyLimitError(direction);
      }
      chunks.push(value);
    }
  } finally {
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

  if (path.length === 1 && path[0] === "local-session" && request.method === "GET") {
    return Response.json({
      authenticated: proxyAccessAllowed(request),
      automatic_available: localAutomaticSessionAvailable(request),
    }, { headers: { "Cache-Control": "no-store" } });
  }

  if (path.length === 1 && path[0] === "local-session" && request.method === "POST") {
    const secret = process.env.SYLPH_TR_LOCAL_SESSION_TOKEN?.trim();
    if (!secret) return jsonError(503, "local_session_unconfigured", "本地会话未配置。");
    if (request.headers.get("origin") !== new URL(request.url).origin) return jsonError(403, "same_origin_required", "请从当前控制台登录。");
    try {
      const body = await readLimitedBody(request.body, 4096, "request");
      const payload = JSON.parse(new TextDecoder().decode(body));
      if (payload.automatic === true) {
        // Origin plus browser-controlled Fetch Metadata blocks cross-site
        // bootstrap. Never accept an automatic GET, proxy hop or missing metadata.
        if (!localAutomaticSessionAvailable(request) || request.headers.get("sec-fetch-site") !== "same-origin") {
          return jsonError(403, "automatic_session_unavailable", "此入口不允许自动建立本机会话。");
        }
      } else {
        const actual = typeof payload.token === "string" ? Buffer.from(payload.token) : Buffer.alloc(0);
        const expected = Buffer.from(secret);
        if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) return jsonError(401, "invalid_session", "会话口令不正确。");
      }
      return Response.json({authenticated: true}, {headers: {"Cache-Control": "no-store", "Set-Cookie": `sylph_local_session=${secret}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800${new URL(request.url).protocol === "https:" ? "; Secure" : ""}`}});
    } catch { return jsonError(400, "invalid_login", "登录请求不合法。"); }
  }

  if (!proxyAccessAllowed(request)) {
    return jsonError(401, "authentication_required", "请先登录后再访问 Sylph-TR 后端。");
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
  const token = consoleToken();
  if (token) headers.set("Authorization", `Bearer ${token}`);

  try {
    const requestBody = request.method === "GET" || request.method === "HEAD"
      ? undefined
      : await readLimitedBody(request.body, MAX_PROXY_REQUEST_BYTES, "request");
    const response = await fetch(target, {
      method: request.method,
      headers,
      body: requestBody,
      redirect: "manual",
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
      return jsonError(502, "backend_response_too_large", "后端响应超过前端代理上限。");
    }
    const responseBody = await readLimitedBody(response.body, MAX_PROXY_RESPONSE_BYTES, "response");
    return new Response(responseBody, { status: response.status, headers: responseHeaders });
  } catch (error) {
    if (error instanceof BodyLimitError) {
      return error.direction === "request"
        ? jsonError(413, "request_too_large", "请求体超过前端代理上限。")
        : jsonError(502, "backend_response_too_large", "后端响应超过前端代理上限。");
    }
    const reason = error instanceof Error ? error.name : "connection_error";
    return jsonError(502, "backend_unreachable", `无法连接 Sylph-TR 后端（${reason}）。`);
  }
}

export const GET = proxy;
export const POST = proxy;
