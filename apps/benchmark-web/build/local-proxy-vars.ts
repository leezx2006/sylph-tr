import { readFileSync } from "node:fs";

// Development Worker bindings stay server-side. Production secrets are supplied
// at runtime, never serialized into the build or public browser environment.
export function localProxyVars(command: string, env: Record<string, string | undefined>) {
  if (command !== "serve") return {};
  let token = env.SYLPH_TR_CONSOLE_TOKEN?.trim() ?? "";
  if (!token && env.SYLPH_TR_CONSOLE_TOKEN_FILE?.trim()) {
    try { token = readFileSync(env.SYLPH_TR_CONSOLE_TOKEN_FILE.trim(), "utf-8").trim(); }
    catch { /* The proxy reports backend_token_unconfigured without disclosing paths. */ }
  }
  return {
    SYLPH_TR_CONSOLE_TOKEN: token,
    SYLPH_TR_BACKEND_URL: env.SYLPH_TR_BACKEND_URL ?? "http://127.0.0.1:8788",
    SYLPH_TR_PROXY_AUTH_MODE: env.SYLPH_TR_PROXY_AUTH_MODE ?? "local",
    ...(env.SYLPH_TR_PROXY_TIMEOUT_MS !== undefined
      ? { SYLPH_TR_PROXY_TIMEOUT_MS: env.SYLPH_TR_PROXY_TIMEOUT_MS } : {}),
  };
}
