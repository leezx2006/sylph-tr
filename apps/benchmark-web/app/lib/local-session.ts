type SessionStatus = { authenticated: boolean; automatic_available: boolean };
let pending: Promise<SessionStatus> | undefined;

// Share concurrent checks, but do not cache success across cookie expiry.
export function ensureLocalSession(): Promise<SessionStatus> {
  if (pending) return pending;
  pending = (async () => {
    const response = await fetch("/api/sylph/local-session", { cache: "no-store", credentials: "same-origin" });
    if (!response.ok) throw new Error("无法检查本地会话。");
    const status: SessionStatus = await response.json();
    if (status.authenticated || !status.automatic_available) return status;
    const login = await fetch("/api/sylph/local-session", {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json" }, body: JSON.stringify({ automatic: true }),
    });
    if (!login.ok) throw new Error("无法自动建立本地会话。");
    return { authenticated: (await login.json()).authenticated === true, automatic_available: true };
  })().finally(() => { pending = undefined; });
  return pending;
}
