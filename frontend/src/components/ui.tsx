import type { ReactNode } from "react";
import { AlertCircle, CheckCircle2, X } from "lucide-react";

import { readable, severityLabel } from "../lib/format";

// ---------------------------------------------------------
// Badges
// ---------------------------------------------------------

export function SeverityBadge({ value }: { value: number }) {
  const level = Math.max(1, Math.min(5, value));
  return (
    <span className={`severity-badge severity-badge-${level}`}>
      {severityLabel(level)}
    </span>
  );
}

/** Incidents use a 0-10 scale. */
export function IncidentSeverityBadge({ value }: { value: number }) {
  const level = Math.max(1, Math.min(5, Math.ceil(value / 2)));
  return (
    <span className={`severity-badge severity-badge-${level}`}>
      {severityLabel(level)} <span>{value}/10</span>
    </span>
  );
}

const STATUS_TONES: Record<string, string> = {
  OPEN: "warn",
  PENDING_APPROVAL: "warn",
  WAITING: "warn",
  ACKNOWLEDGED: "info",
  INVESTIGATING: "info",
  APPROVED: "info",
  EXECUTING: "info",
  MONITORING: "info",
  CONTAINED: "good",
  RESOLVED: "good",
  SUCCEEDED: "good",
  ACTIVE: "good",
  CLOSED: "muted",
  CANCELLED: "muted",
  INACTIVE: "muted",
  REJECTED: "bad",
  FAILED: "bad",
};

export function StatusBadge({ status }: { status: string }) {
  const tone = STATUS_TONES[status?.toUpperCase()] ?? "muted";
  return <span className={`ui-badge ui-badge-${tone}`}>{readable(status)}</span>;
}

// ---------------------------------------------------------
// Layout pieces
// ---------------------------------------------------------

export function ErrorBanner({ message }: { message: string }) {
  if (!message) return null;
  return (
    <div className="error-banner">
      <AlertCircle size={17} />
      <span className="ui-pre">{message}</span>
    </div>
  );
}

export function SuccessBanner({ message }: { message: string }) {
  if (!message) return null;
  return (
    <div className="ui-success">
      <CheckCircle2 size={17} />
      {message}
    </div>
  );
}

export function Empty({
  icon,
  title,
  text,
  children,
}: {
  icon: ReactNode;
  title: string;
  text?: string;
  children?: ReactNode;
}) {
  return (
    <div className="empty-state">
      {icon}
      <strong>{title}</strong>
      {text && <span>{text}</span>}
      {children}
    </div>
  );
}

export function Drawer({
  eyebrow,
  title,
  onClose,
  children,
  wide = false,
}: {
  eyebrow?: string;
  title: ReactNode;
  onClose: () => void;
  children: ReactNode;
  wide?: boolean;
}) {
  return (
    <>
      <button className="ev-overlay" onClick={onClose} aria-label="Close" />
      <aside className={`ev-drawer ${wide ? "ui-drawer-wide" : ""}`}>
        <div className="ev-drawer-head">
          <div>
            {eyebrow && <p className="eyebrow">{eyebrow}</p>}
            <h3 className="ui-drawer-title">{title}</h3>
          </div>
          <button className="icon-button" onClick={onClose} aria-label="Close">
            <X size={18} />
          </button>
        </div>
        {children}
      </aside>
    </>
  );
}

export function Modal({
  title,
  onClose,
  children,
  footer,
}: {
  title: string;
  onClose: () => void;
  children: ReactNode;
  footer: ReactNode;
}) {
  return (
    <>
      <button className="ev-overlay" onClick={onClose} aria-label="Close" />
      <div className="ui-modal" role="dialog" aria-label={title}>
        <div className="ev-drawer-head">
          <h3 className="ui-drawer-title">{title}</h3>
          <button className="icon-button" onClick={onClose} aria-label="Close">
            <X size={18} />
          </button>
        </div>
        <div className="ui-modal-body">{children}</div>
        <div className="ui-modal-footer">{footer}</div>
      </div>
    </>
  );
}

export function Section({ title, children, actions }: { title: string; children: ReactNode; actions?: ReactNode }) {
  return (
    <div className="ev-section">
      <div className="ui-section-head">
        <h4>{title}</h4>
        {actions}
      </div>
      {children}
    </div>
  );
}

export function KeyValues({ rows }: { rows: [string, ReactNode][] }) {
  const visible = rows.filter(([, value]) => value !== null && value !== undefined && value !== "");
  if (visible.length === 0) return null;

  return (
    <dl className="ui-kv">
      {visible.map(([label, value]) => (
        <div key={label}>
          <dt>{label}</dt>
          <dd>{value}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Field({
  label,
  hint,
  children,
}: {
  label: string;
  hint?: string;
  children: ReactNode;
}) {
  return (
    <label className="ui-field">
      <span>{label}</span>
      {children}
      {hint && <small>{hint}</small>}
    </label>
  );
}

export function Toolbar({ children }: { children: ReactNode }) {
  return <div className="ev-toolbar ui-toolbar">{children}</div>;
}
