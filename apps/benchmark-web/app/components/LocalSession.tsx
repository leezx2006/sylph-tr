"use client";
import { useState } from "react";

export function LocalSession() {
  const [token, setToken] = useState("");
  const [message, setMessage] = useState("");
  return <details style={{padding: "12px 24px"}}><summary>本地控制台认证</summary>
    <form onSubmit={async event => {
      event.preventDefault();
      try {
        const response = await fetch("/api/sylph/local-session", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({token})});
        if (response.ok) { setToken(""); window.location.reload(); }
        else setMessage("认证失败，请检查启动目录中的 local-session-token.txt。 ");
      } catch { setMessage("无法连接本地控制台。"); }
    }}>
      <label>会话口令 <input type="password" autoComplete="off" value={token} onChange={event => setToken(event.target.value)} /></label>
      <button type="submit">登录本地会话</button>
      <p role="status">{message || "使用本次启动生成的会话口令；后台证明通过后仍需独立保真审核。"}</p>
    </form>
  </details>;
}
