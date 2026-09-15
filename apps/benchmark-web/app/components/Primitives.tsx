"use client";

import type { ReactNode } from "react";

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
  if (value == null) return null;
  const json = JSON.stringify(value, null, 2);
  return (
    <details className="json-viewer">
      <summary>{label}</summary>
      <div className="json-toolbar">
        <span>{new Blob([json]).size.toLocaleString()} bytes</span>
        <button type="button" onClick={() => navigator.clipboard.writeText(json)}>复制 JSON</button>
        <button
          type="button"
          onClick={() => {
            const link = document.createElement("a");
            link.href = URL.createObjectURL(new Blob([json], { type: "application/json" }));
            link.download = `${label.replace(/\s+/g, "-")}.json`;
            link.click();
            URL.revokeObjectURL(link.href);
          }}
        >下载</button>
      </div>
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

export function ErrorNotice({ message }: { message: string }) {
  if (!message) return null;
  return <div className="notice notice-error" role="alert">{message}</div>;
}

export function Notice({ children }: { children: ReactNode }) {
  return <div className="notice" role="status">{children}</div>;
}
