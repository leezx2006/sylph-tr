"use client";
import { useEffect, useState } from "react";
import { ensureLocalSession } from "../lib/local-session";

export function LocalSession() {
  const [token, setToken] = useState("");
  const [message, setMessage] = useState("");
  const [state, setState] = useState<"checking" | "authenticated" | "manual">("checking");
  useEffect(() => {
    let active = true;
    void ensureLocalSession().then(status => {
      if (active) setState(status.authenticated ? "authenticated" : "manual");
    }).catch(() => {
      if (active) { setState("manual"); setMessage("无法自动连接；可重试刷新或使用本地会话口令。"); }
    });
    return () => { active = false; };
  }, []);
  if (state === "authenticated") return null;
  if (state === "checking") return <p role="status" style={{padding: "12px 24px"}}>正在连接本地控制台…</p>;
  return <details style={{padding: "12px 24px"}}><summary>本地控制台认证</summary>
    <form onSubmit={async event => {
      event.preventDefault();
      try {
        const response = await fetch("/api/sylph/local-session", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({token})});
        if (response.ok) {
          setToken(""); setState("authenticated");
          window.dispatchEvent(new Event("sylph-local-session-ready"));
        }
        else setMessage("认证失败，请检查 .local/console-auth/browser-session-token.txt。");
      } catch { setMessage("无法连接本地控制台。"); }
    }}>
      <label>会话口令 <input type="password" autoComplete="off" value={token} onChange={event => setToken(event.target.value)} /></label>
      <button type="submit">登录本地会话</button>
      <p role="status">{message || "此部署需要本地会话口令；后台证明通过后仍需独立保真审核。"}</p>
    </form>
  </details>;
}
