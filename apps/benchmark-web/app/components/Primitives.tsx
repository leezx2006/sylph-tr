"use client";

import {useEffect, useRef, useState, type ReactNode} from "react";

export function StatusPill({ state, children }: { state: string; children?: ReactNode }) {
  const normalized = state.toLowerCase().replace(/[^a-z_]/g, "-");
  return <span className={`status-pill status-${normalized}`}>{children ?? state}</span>;
}

export function SectionTitle({
  eyebrow,
  title,
  description,
  actions,
}: {
  eyebrow: string;
  title: string;
  description: string;
  actions?: ReactNode;
}) {
  return (
    <header className="section-title">
      <div>
        <span className="eyebrow">{eyebrow}</span>
        <h1>{title}</h1>
        <p>{description}</p>
      </div>
      {actions ? <div className="section-actions">{actions}</div> : null}
    </header>
  );
}

export function EmptyState({ title, detail }: { title: string; detail: string }) {
  return (
    <div className="empty-state">
      <span aria-hidden="true" />
      <strong>{title}</strong>
      <p>{detail}</p>
    </div>
  );
}

export function JsonViewer({ value, label = "原始响应" }: { value: unknown; label?: string }) {
  const [copyResult, setCopyResult] = useState<{json: string; message: string; error: boolean} | null>(null);
  if (value == null) return null;
  const json = JSON.stringify(value, null, 2);
  async function copy() {
    try {
      await navigator.clipboard.writeText(json);
      setCopyResult({json, message: '已复制 JSON', error: false});
    } catch {
      setCopyResult({json, message: '复制失败，请下载 JSON，或选中下方内容手动复制。', error: true});
    }
  }
  return (
    <details className="json-viewer">
      <summary>{label}</summary>
      <div className="json-toolbar">
        <span>{new Blob([json]).size.toLocaleString()} bytes</span>
        <button type="button" onClick={() => void copy()}>复制 JSON</button>
        <button
          type="button"
          onClick={() => {
            const link = document.createElement("a");
            link.href = URL.createObjectURL(new Blob([json], { type: "application/json" }));
            link.download = `${label.replace(/\s+/g, "-")}.json`;
            link.click();
            setTimeout(() => URL.revokeObjectURL(link.href), 0);
          }}
        >下载</button>
      </div>
      {copyResult?.json === json && <p role={copyResult.error ? 'alert' : 'status'}>{copyResult.message}</p>}
      <pre>{json}</pre>
    </details>
  );
}

export function Metric({ label, value, note }: { label: string; value: ReactNode; note?: string }) {
  return (
    <div className="metric">
      <span>{label}</span>
      <strong>{value}</strong>
      {note ? <small>{note}</small> : null}
    </div>
  );
}

export function ErrorNotice({ message, focusOnChange = false }: { message: string; focusOnChange?: boolean }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {if (message && focusOnChange) ref.current?.focus();}, [message, focusOnChange]);
  if (!message) return null;
  return <div ref={ref} tabIndex={focusOnChange ? -1 : undefined} className="notice notice-error" role="alert">{message}</div>;
}

export function Notice({ children }: { children: ReactNode }) {
  return <div className="notice" role="status">{children}</div>;
}
