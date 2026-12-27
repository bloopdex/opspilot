import { useEffect, useId, useRef, useState, type ReactNode } from "react";
import { AlertTriangle, CheckCircle2, Ban, CircleDashed, Clock, Loader2, PauseCircle, X, XCircle } from "lucide-react";
import type { ApiError, Class, Impact, Severity } from "../lib/api";

export function PageHeader({ title, description, actions }: { title: string; description?: ReactNode; actions?: ReactNode }) {
  useEffect(() => {
    document.title = `${title} · OpsPilot`;
  }, [title]);
  return (
    <div className="mb-6 flex flex-wrap items-start justify-between gap-4">
      <div className="min-w-0">
        <h1>{title}</h1>
        {description && <p className="mt-1 max-w-3xl text-sm text-muted">{description}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

export function Card({ title, actions, children, className = "" }: { title?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={`card ${className}`}>
      {(title || actions) && (
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-3">
          {title && <h2>{title}</h2>}
          {actions}
        </div>
      )}
      <div className="p-4">{children}</div>
    </section>
  );
}

const STATUS: Record<string, { label: string; cls: string; Icon: typeof CheckCircle2; spin?: boolean }> = {
  // executions
  succeeded: { label: "Succeeded", cls: "bg-ok-soft text-ok", Icon: CheckCircle2 },
  failed: { label: "Failed", cls: "bg-bad-soft text-bad", Icon: XCircle },
  rejected: { label: "Rejected by agent", cls: "bg-bad-soft text-bad", Icon: Ban },
  timed_out: { label: "Timed out", cls: "bg-bad-soft text-bad", Icon: Clock },
  lost: { label: "Lost (outcome unknown)", cls: "bg-warn-soft text-warn", Icon: AlertTriangle },
  expired: { label: "Expired in queue", cls: "bg-warn-soft text-warn", Icon: PauseCircle },
  cancelled: { label: "Cancelled", cls: "bg-surface-2 text-muted", Icon: CircleDashed },
  dispatched: { label: "Running", cls: "bg-accent-soft text-accent", Icon: Loader2, spin: true },
  queued: { label: "Queued", cls: "bg-surface-2 text-muted", Icon: Clock },
  // agents
  online: { label: "Online", cls: "bg-ok-soft text-ok", Icon: CheckCircle2 },
  stale: { label: "Stale", cls: "bg-warn-soft text-warn", Icon: AlertTriangle },
  offline: { label: "Offline", cls: "bg-bad-soft text-bad", Icon: XCircle },
  revoked: { label: "Revoked", cls: "bg-surface-2 text-muted", Icon: Ban },
  not_enrolled: { label: "No agent", cls: "bg-surface-2 text-muted", Icon: CircleDashed },
  enrolled: { label: "Enrolled, not seen", cls: "bg-surface-2 text-muted", Icon: Clock },
  // checks
  up: { label: "Up", cls: "bg-ok-soft text-ok", Icon: CheckCircle2 },
  down: { label: "Down", cls: "bg-bad-soft text-bad", Icon: XCircle },
  unknown: { label: "Unknown", cls: "bg-surface-2 text-muted", Icon: CircleDashed },
  // runs and approvals
  running: { label: "Running", cls: "bg-accent-soft text-accent", Icon: Loader2, spin: true },
  pending_approval: { label: "Waiting for approval", cls: "bg-warn-soft text-warn", Icon: Clock },
  pending: { label: "Pending", cls: "bg-warn-soft text-warn", Icon: Clock },
  approved: { label: "Approved", cls: "bg-ok-soft text-ok", Icon: CheckCircle2 },
  // alerts and incidents
  firing: { label: "Firing", cls: "bg-bad-soft text-bad", Icon: AlertTriangle },
  resolved: { label: "Resolved", cls: "bg-ok-soft text-ok", Icon: CheckCircle2 },
  open: { label: "Open", cls: "bg-bad-soft text-bad", Icon: AlertTriangle },
  acknowledged: { label: "Acknowledged", cls: "bg-warn-soft text-warn", Icon: Clock },
  // resource health (3.0)
  healthy: { label: "Healthy", cls: "bg-ok-soft text-ok", Icon: CheckCircle2 },
  degraded: { label: "Degraded", cls: "bg-warn-soft text-warn", Icon: AlertTriangle },
  // notifications and maintenance windows (3.0)
  sent: { label: "Sent", cls: "bg-ok-soft text-ok", Icon: CheckCircle2 },
  active: { label: "Active", cls: "bg-warn-soft text-warn", Icon: Clock },
  scheduled: { label: "Scheduled", cls: "bg-surface-2 text-muted", Icon: Clock },
  ended: { label: "Ended", cls: "bg-surface-2 text-muted", Icon: CircleDashed },
};

/** A status as icon + text (never color alone). */
export function StatusBadge({ status, label }: { status: string | null | undefined; label?: string }) {
  if (!status) return <span className="text-sm text-muted">—</span>;
  const base = STATUS[status] ?? { label: status.replaceAll("_", " "), cls: "bg-surface-2 text-muted", Icon: AlertTriangle };
  const s = label ? { ...base, label } : base;
  return (
    <span className={`badge ${s.cls}`}>
      <s.Icon aria-hidden size={13} className={s.spin ? "animate-spin" : ""} />
      {s.label}
    </span>
  );
}

export function Field({ label, hint, error, children }: { label: string; hint?: ReactNode; error?: string | null; children: (id: string, describedBy: string | undefined) => ReactNode }) {
  const id = useId();
  const hintId = hint ? `${id}-hint` : undefined;
  const errId = error ? `${id}-err` : undefined;
  return (
    <div>
      <label htmlFor={id} className="label">
        {label}
      </label>
      {children(id, [hintId, errId].filter(Boolean).join(" ") || undefined)}
      {hint && (
        <p id={hintId} className="hint">
          {hint}
        </p>
      )}
      {error && (
        <p id={errId} className="mt-1 text-sm text-bad">
          {error}
        </p>
      )}
    </div>
  );
}

/** A native modal dialog: focus moves in, Escape closes, focus returns to the opener. */
export function Modal({ open, title, onClose, children, footer, wide }: { open: boolean; title: string; onClose: () => void; children: ReactNode; footer?: ReactNode; wide?: boolean }) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (open && !d.open) d.showModal();
    if (!open && d.open) d.close();
  }, [open]);
  return (
    <dialog
      ref={ref}
      className="modal"
      style={wide ? { width: "min(60rem, calc(100vw - 2rem))" } : undefined}
      aria-labelledby={titleId}
      onClose={onClose}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
    >
      {open && (
        <div className="flex max-h-[calc(100vh-2rem)] flex-col">
          <div className="flex items-center justify-between gap-2 border-b border-border px-5 py-3">
            <h2 id={titleId}>{title}</h2>
            <button type="button" className="btn btn-ghost btn-sm" onClick={onClose} aria-label="Close dialog">
              <X size={16} aria-hidden />
            </button>
          </div>
          <div className="overflow-y-auto px-5 py-4">{children}</div>
          {footer && <div className="flex flex-wrap justify-end gap-2 border-t border-border px-5 py-3">{footer}</div>}
        </div>
      )}
    </dialog>
  );
}

/** Confirmation for actions that write or destroy: the user types the exact name. */
export function ConfirmDialog({
  open,
  title,
  children,
  confirmText,
  actionLabel,
  danger,
  busy,
  error,
  onConfirm,
  onClose,
}: {
  open: boolean;
  title: string;
  children: ReactNode;
  confirmText: string;
  actionLabel: string;
  danger?: boolean;
  busy?: boolean;
  error?: ApiError | Error | null;
  onConfirm: () => void;
  onClose: () => void;
}) {
  const [typed, setTyped] = useState("");
  // Each opening starts empty: reset during render when `open` changes.
  const [wasOpen, setWasOpen] = useState(open);
  if (wasOpen !== open) {
    setWasOpen(open);
    if (open) setTyped("");
  }
  const ok = typed === confirmText;
  return (
    <Modal
      open={open}
      title={title}
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" form="confirm-form" className={`btn ${danger ? "btn-danger" : "btn-primary"}`} disabled={!ok || busy}>
            {busy && <Loader2 size={15} className="animate-spin" aria-hidden />}
            {actionLabel}
          </button>
        </>
      }
    >
      <form
        id="confirm-form"
        onSubmit={(e) => {
          e.preventDefault();
          if (ok) onConfirm();
        }}
        className="space-y-4"
      >
        <div className="space-y-2 text-sm">{children}</div>
        <Field label={`Type ${confirmText} to confirm`}>
          {(id, d) => <input id={id} aria-describedby={d} className="input font-mono" value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="off" spellCheck={false} />}
        </Field>
        <ErrorNote error={error} />
      </form>
    </Modal>
  );
}

export function ErrorNote({ error }: { error: ApiError | Error | null | undefined }) {
  if (!error) return null;
  return (
    <div role="alert" className="flex gap-2 rounded-lg border border-bad/40 bg-bad-soft px-3 py-2 text-sm text-bad">
      <AlertTriangle size={16} className="mt-0.5 shrink-0" aria-hidden />
      <span className="min-w-0 break-words">{error.message}</span>
    </div>
  );
}

export function Empty({ icon, title, children }: { icon?: ReactNode; title: string; children?: ReactNode }) {
  return (
    <div className="flex flex-col items-center gap-2 px-4 py-10 text-center">
      {icon && <div className="text-muted">{icon}</div>}
      <p className="font-semibold">{title}</p>
      {children && <div className="max-w-md text-sm text-muted">{children}</div>}
    </div>
  );
}

export function Loading({ rows = 3, label = "Loading" }: { rows?: number; label?: string }) {
  return (
    <div role="status" aria-label={label} className="space-y-2">
      {Array.from({ length: rows }, (_, i) => (
        <div key={i} className="skeleton h-9" />
      ))}
    </div>
  );
}

export function Spinner({ label }: { label: string }) {
  return (
    <span role="status" className="inline-flex items-center gap-2 text-sm text-muted">
      <Loader2 size={15} className="animate-spin" aria-hidden />
      {label}
    </span>
  );
}

const dtf = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });

export function Time({ at }: { at: string | null | undefined }) {
  if (!at) return <span className="text-muted">—</span>;
  const d = new Date(at);
  return (
    <time dateTime={at} title={d.toISOString()}>
      {dtf.format(d)}
    </time>
  );
}

export function duration(s: number | null | undefined): string {
  if (s === null || s === undefined) return "—";
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
  return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
}

export const num = (n: number | null | undefined) => (n === null || n === undefined ? "—" : n.toLocaleString());

export function Stat({ label, value, hint }: { label: string; value: ReactNode; hint?: ReactNode }) {
  return (
    <div className="card p-4">
      <p className="text-sm text-muted">{label}</p>
      <p className="mt-1 text-2xl font-semibold tabular-nums">{value}</p>
      {hint && <p className="mt-1 text-xs text-muted">{hint}</p>}
    </div>
  );
}

const CLASS: Record<Class, { label: string; cls: string }> = {
  observe: { label: "Observe", cls: "bg-surface-2 text-muted" },
  operate: { label: "Operate", cls: "bg-warn-soft text-warn" },
  disruptive: { label: "Disruptive", cls: "bg-bad-soft text-bad" },
};

/** The risk class of an action: observe (reads), operate (changes state), disruptive (may interrupt service). */
export function ClassBadge({ value }: { value: Class }) {
  const c = CLASS[value];
  return <span className={`badge ${c.cls}`}>{c.label}</span>;
}

export function bytes(n: number | null | undefined): string {
  if (n === null || n === undefined) return "—";
  const u = ["B", "KiB", "MiB", "GiB", "TiB"];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) {
    n /= 1024;
    i++;
  }
  return `${n.toFixed(i === 0 ? 0 : 1)} ${u[i]}`;
}

export const pct = (n: number | null | undefined) => (n === null || n === undefined || !Number.isFinite(n) ? "—" : `${n.toFixed(n < 10 ? 1 : 0)} %`);

const SEVERITY: Record<Severity, string> = { minor: "bg-surface-2 text-muted", major: "bg-warn-soft text-warn", critical: "bg-bad-soft text-bad" };

export function SeverityBadge({ value }: { value: Severity }) {
  return <span className={`badge ${SEVERITY[value]}`}>{value.charAt(0).toUpperCase() + value.slice(1)}</span>;
}

/** What an action may affect, from the dependency model, with the reason for each. */
export function ImpactList({ items }: { items: Impact[] | undefined }) {
  if (!items?.length) return null;
  return (
    <div className="rounded-lg border border-warn/40 bg-warn-soft px-3 py-2 text-sm">
      <p className="font-medium text-warn">May affect {items.length === 1 ? "1 resource" : `${items.length} resources`}:</p>
      <ul className="mt-1 list-disc space-y-0.5 pl-5">
        {items.map((i) => (
          <li key={i.id}>
            <strong>{i.name}</strong> <span className="text-muted">({i.kind})</span>: {i.why}
          </li>
        ))}
      </ul>
    </div>
  );
}
