import { useState, type FormEvent, type ReactNode } from "react";
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, KeyRound, Loader2, Lock, OctagonX, Plus, ShieldAlert, Unlock } from "lucide-react";
import { get, patch, post, put, type AuditVerification, type Class, type Page, type Role } from "../lib/api";
import { useAuth } from "../lib/auth";
import { Card, ClassBadge, ConfirmDialog, duration, Empty, ErrorNote, Field, Loading, Modal, PageHeader, Spinner, Time } from "../components/ui";

interface AdminUser {
  id: number;
  username: string;
  role: Role;
  disabled: boolean;
  must_change_password: boolean;
  locked: boolean;
  created_at: string;
  active_sessions: number;
  /** null: every server. A list (possibly empty): only servers in these groups (3.0). Admins are never limited. */
  groups: number[] | null;
}

interface Group {
  id: number;
  name: string;
}

function ScopeEditor({ user, onClose }: { user: AdminUser; onClose: () => void }) {
  const qc = useQueryClient();
  const groups = useQuery({ queryKey: ["groups"], queryFn: () => get<{ items: Group[] }>("/groups") });
  const [limited, setLimited] = useState(user.groups !== null);
  const [picked, setPicked] = useState<number[]>(user.groups ?? []);
  const save = useMutation({
    mutationFn: () => patch(`/users/${user.id}`, { groups: limited ? picked : null }),
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ["users"] });
      onClose();
    },
  });
  return (
    <Modal
      open
      title={`Servers ${user.username} may see`}
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button type="button" className="btn btn-primary" disabled={save.isPending} onClick={() => save.mutate()}>
            Save
          </button>
        </>
      }
    >
      <div className="space-y-4">
        <p className="text-sm text-muted">
          A limited user sees and acts only on servers in the chosen groups: other servers, their executions and alerts are hidden, and procedures run only if every step is within the limit. Checks, incidents and resources stay
          visible to everyone. Administrators are never limited.
        </p>
        <label className="flex items-center gap-2 text-sm">
          <input type="radio" name="scope" checked={!limited} onChange={() => setLimited(false)} /> Every server
        </label>
        <label className="flex items-center gap-2 text-sm">
          <input type="radio" name="scope" checked={limited} onChange={() => setLimited(true)} /> Only servers in these groups
        </label>
        {limited && (
          <fieldset className="ml-6">
            <legend className="sr-only">Groups</legend>
            {groups.data?.items.length ? (
              groups.data.items.map((g) => (
                <label key={g.id} className="flex items-center gap-2 text-sm">
                  <input type="checkbox" checked={picked.includes(g.id)} onChange={(e) => setPicked(e.target.checked ? [...picked, g.id] : picked.filter((x) => x !== g.id))} />
                  {g.name}
                </label>
              ))
            ) : (
              <p className="text-sm text-muted">No groups yet: with none chosen, this user sees no server.</p>
            )}
          </fieldset>
        )}
        <ErrorNote error={save.error} />
      </div>
    </Modal>
  );
}

const ROLES: { value: Role; label: string }[] = [
  { value: "viewer", label: "Viewer: reads everything except administration" },
  { value: "operator", label: "Operator: also runs observe and operate actions, manages checks" },
  { value: "admin", label: "Admin: also disruptive actions, servers, agents, users, policy and audit" },
];

export function Users() {
  const { me } = useAuth();
  const qc = useQueryClient();
  const [creating, setCreating] = useState(false);
  const [resetting, setResetting] = useState<AdminUser | null>(null);
  const [disabling, setDisabling] = useState<AdminUser | null>(null);
  const [scoping, setScoping] = useState<AdminUser | null>(null);
  const q = useQuery({ queryKey: ["users"], queryFn: () => get<{ items: AdminUser[] }>("/users") });
  const groups = useQuery({ queryKey: ["groups"], queryFn: () => get<{ items: Group[] }>("/groups") });
  const groupName = (id: number) => groups.data?.items.find((g) => g.id === id)?.name ?? `#${id}`;
  const change = useMutation({
    mutationFn: ({ id, ...body }: { id: number; role?: Role; disabled?: boolean; unlock?: boolean }) => patch<AdminUser>(`/users/${id}`, body),
    onSuccess: async () => {
      setDisabling(null);
      await qc.invalidateQueries({ queryKey: ["users"] });
    },
  });
  return (
    <>
      <PageHeader
        title="Users"
        description="Changing a role or disabling an account signs that user out everywhere. New users choose their own password at first sign-in."
        actions={
          <button type="button" className="btn btn-primary" onClick={() => setCreating(true)}>
            <Plus size={16} aria-hidden /> New user
          </button>
        }
      />
      <ErrorNote error={q.error ?? (disabling ? null : change.error)} />
      <Card>
        {q.isLoading ? (
          <Loading />
        ) : (
          <div tabIndex={0} role="region" aria-label="Scrollable table" className="overflow-x-auto">
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">User</th>
                  <th scope="col">Role</th>
                  <th scope="col">State</th>
                  <th scope="col">Servers</th>
                  <th scope="col">Sessions</th>
                  <th scope="col">Created</th>
                  <th scope="col">
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {q.data?.items.map((u) => {
                  const self = u.id === me?.user.id;
                  return (
                    <tr key={u.id}>
                      <td className="font-medium">
                        {u.username}
                        {self && <span className="ml-2 text-xs text-muted">(you)</span>}
                      </td>
                      <td>
                        <label className="sr-only" htmlFor={`role-${u.id}`}>
                          Role of {u.username}
                        </label>
                        <select
                          id={`role-${u.id}`}
                          className="input py-1"
                          value={u.role}
                          disabled={change.isPending}
                          onChange={(e) => change.mutate({ id: u.id, role: e.target.value as Role })}
                        >
                          <option value="viewer">Viewer</option>
                          <option value="operator">Operator</option>
                          <option value="admin">Admin</option>
                        </select>
                      </td>
                      <td className="space-x-1 text-sm">
                        {u.disabled ? <span className="badge bg-surface-2 text-muted">Disabled</span> : <span className="badge bg-ok-soft text-ok">Active</span>}
                        {u.locked && (
                          <span className="badge bg-warn-soft text-warn">
                            <Lock size={12} aria-hidden /> Locked
                          </span>
                        )}
                        {u.must_change_password && <span className="badge bg-surface-2 text-muted">Must change password</span>}
                      </td>
                      <td className="text-sm">
                        {u.role === "admin" ? (
                          "all"
                        ) : (
                          <button type="button" className="underline decoration-dotted" onClick={() => setScoping(u)}>
                            {u.groups === null ? "all" : u.groups.length ? u.groups.map(groupName).join(", ") : "none"}
                            <span className="sr-only"> — change the servers {u.username} may see</span>
                          </button>
                        )}
                      </td>
                      <td className="tabular-nums">{u.active_sessions}</td>
                      <td>
                        <Time at={u.created_at} />
                      </td>
                      <td className="whitespace-nowrap text-right">
                        <div className="flex justify-end gap-1">
                          {u.locked && (
                            <button type="button" className="btn btn-sm" onClick={() => change.mutate({ id: u.id, unlock: true })}>
                              <Unlock size={14} aria-hidden /> Unlock<span className="sr-only"> {u.username}</span>
                            </button>
                          )}
                          <button type="button" className="btn btn-sm" onClick={() => setResetting(u)}>
                            <KeyRound size={14} aria-hidden /> Reset password<span className="sr-only"> of {u.username}</span>
                          </button>
                          {u.disabled ? (
                            <button type="button" className="btn btn-sm" onClick={() => change.mutate({ id: u.id, disabled: false })}>
                              Enable<span className="sr-only"> {u.username}</span>
                            </button>
                          ) : (
                            !self && (
                              <button type="button" className="btn btn-sm btn-ghost text-bad" onClick={() => setDisabling(u)}>
                                Disable<span className="sr-only"> {u.username}</span>
                              </button>
                            )
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      <NewUser open={creating} onClose={() => setCreating(false)} />
      {scoping && <ScopeEditor user={scoping} onClose={() => setScoping(null)} />}
      <ResetPassword user={resetting} onClose={() => setResetting(null)} />
      <ConfirmDialog
        open={disabling !== null}
        title="Disable account"
        confirmText={disabling?.username ?? ""}
        actionLabel="Disable account"
        danger
        busy={change.isPending}
        error={change.error}
        onConfirm={() => disabling && change.mutate({ id: disabling.id, disabled: true })}
        onClose={() => setDisabling(null)}
      >
        <p>
          <strong>{disabling?.username}</strong> is signed out everywhere and cannot sign in until an admin enables the account again. Their jobs and audit entries are kept.
        </p>
      </ConfirmDialog>
    </>
  );
}

function NewUser({ open, onClose }: { open: boolean; onClose: () => void }) {
  const qc = useQueryClient();
  const [username, setUsername] = useState("");
  const [role, setRole] = useState<Role>("viewer");
  const [password, setPassword] = useState("");
  const create = useMutation({
    mutationFn: () => post("/users", { username, role, password }),
    onSuccess: async () => {
      setUsername("");
      setPassword("");
      await qc.invalidateQueries({ queryKey: ["users"] });
      onClose();
    },
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    create.mutate();
  };
  return (
    <Modal
      open={open}
      title="New user"
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" form="user-form" className="btn btn-primary" disabled={create.isPending}>
            Create user
          </button>
        </>
      }
    >
      <form id="user-form" onSubmit={submit} className="space-y-4">
        <Field label="Username">
          {(id) => <input id={id} className="input" value={username} onChange={(e) => setUsername(e.target.value)} required autoComplete="off" />}
        </Field>
        <Field label="Role">
          {(id) => (
            <select id={id} className="input" value={role} onChange={(e) => setRole(e.target.value as Role)}>
              {ROLES.map((r) => (
                <option key={r.value} value={r.value}>
                  {r.label}
                </option>
              ))}
            </select>
          )}
        </Field>
        <Field label="Initial password" hint="12 to 256 characters. Give it to the user through a private channel; they must replace it at first sign-in.">
          {(id, d) => (
            <input id={id} aria-describedby={d} className="input" type="password" value={password} onChange={(e) => setPassword(e.target.value)} required minLength={12} autoComplete="new-password" />
          )}
        </Field>
        <ErrorNote error={create.error} />
      </form>
    </Modal>
  );
}

function ResetPassword({ user, onClose }: { user: AdminUser | null; onClose: () => void }) {
  const qc = useQueryClient();
  const [password, setPassword] = useState("");
  const reset = useMutation({
    mutationFn: () => post(`/users/${user?.id}/password`, { password }),
    onSuccess: async () => {
      setPassword("");
      await qc.invalidateQueries({ queryKey: ["users"] });
      onClose();
    },
  });
  return (
    <Modal
      open={user !== null}
      title={`Reset the password of ${user?.username ?? ""}`}
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" form="reset-form" className="btn btn-primary" disabled={reset.isPending}>
            Reset password
          </button>
        </>
      }
    >
      <form
        id="reset-form"
        onSubmit={(e) => {
          e.preventDefault();
          reset.mutate();
        }}
        className="space-y-4"
      >
        <p className="text-sm text-muted">Their sessions end, and they must choose a new password at next sign-in.</p>
        <Field label="Temporary password" hint="12 to 256 characters.">
          {(id, d) => (
            <input id={id} aria-describedby={d} className="input" type="password" value={password} onChange={(e) => setPassword(e.target.value)} required minLength={12} autoComplete="new-password" />
          )}
        </Field>
        <ErrorNote error={reset.error} />
      </form>
    </Modal>
  );
}

interface AuditEntry {
  id: number;
  at: string;
  actor: string | null;
  action: string;
  target: string | null;
  outcome: string;
  ip: string | null;
  detail: string | null;
}

const ANCHOR = /^\d+:[0-9a-fA-F]{64}$/;

/** The record the chain breaks at, as it is stored now (cursor: ids below it). */
function BrokenRecord({ id }: { id: number }) {
  const q = useQuery({ queryKey: ["audit", "record", id], queryFn: () => get<Page<AuditEntry>>(`/audit?limit=1&cursor=${id + 1}`) });
  const r = q.data?.items[0];
  if (q.isLoading) return <Spinner label={`Loading record #${id}`} />;
  if (!r || r.id !== id) return <p className="text-sm">Record #{id} cannot be shown.</p>;
  return (
    <dl className="mt-2 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
      <dt className="text-muted">Record</dt>
      <dd>#{r.id}</dd>
      <dt className="text-muted">Time</dt>
      <dd>
        <Time at={r.at} />
      </dd>
      <dt className="text-muted">Actor</dt>
      <dd>{r.actor ?? "anonymous"}</dd>
      <dt className="text-muted">Action</dt>
      <dd className="font-mono text-xs">{r.action}</dd>
      <dt className="text-muted">Target</dt>
      <dd>{r.target ?? "—"}</dd>
      <dt className="text-muted">Outcome</dt>
      <dd>{r.outcome}</dd>
    </dl>
  );
}

function VerifyResult({ r, anchorId }: { r: AuditVerification; anchorId: number | null }) {
  const bad = (title: string, body: ReactNode) => (
    <div className="rounded-lg border border-bad/40 bg-bad-soft px-3 py-2 text-sm text-bad">
      <p className="flex items-center gap-2 font-semibold">
        <ShieldAlert size={16} aria-hidden />
        {title}
      </p>
      <div className="mt-1 text-fg">{body}</div>
    </div>
  );
  if (r.broken_at !== null)
    return bad(`Broken at record #${r.broken_at}`, (
      <>
        <p>{r.reason}. Every record from #{r.broken_at} on is unproven; the records before it are intact.</p>
        <BrokenRecord id={r.broken_at} />
      </>
    ));
  if (r.anchor_status === "missing")
    return bad(`The anchor's record #${anchorId} is gone`, <p>Records were removed from the end of the log after the anchor was noted, or the anchor is from another installation. The {r.records} records that remain are chained correctly.</p>);
  if (r.anchor_status === "differs")
    return bad(`The anchor does not match record #${anchorId}`, <p>That record now has another hash: the log was rewritten from there on and its chain recomputed, or the anchor was copied wrongly.</p>);
  return (
    <div className="rounded-lg border border-ok/40 bg-ok-soft px-3 py-2 text-sm">
      <p className="flex items-center gap-2 font-semibold text-ok">
        <CheckCircle2 size={16} aria-hidden />
        Intact: {r.records.toLocaleString()} records verified
        {r.anchor_status === "matches" && `, and the anchor matches record #${anchorId}`}
      </p>
      <p className="mt-1">
        Current anchor: <code className="break-all font-mono text-xs">{r.anchor}</code>
      </p>
      <p className="hint">Note it somewhere OpsPilot cannot write (a ticket, a password manager): checking against it later also finds records removed from the end.</p>
    </div>
  );
}

/** FR-61 in the dashboard: recompute the audit chain, optionally against an anchor noted earlier. */
export function AuditVerify() {
  const qc = useQueryClient();
  const [anchor, setAnchor] = useState("");
  const last = useQuery({ queryKey: ["audit", "last-verify"], queryFn: () => get<Page<AuditEntry>>("/audit?action=audit_verify&limit=1") });
  const verify = useMutation({
    mutationFn: (a: string) => get<AuditVerification>(`/audit/verify${a ? `?anchor=${encodeURIComponent(a)}` : ""}`),
    onSettled: () => void qc.invalidateQueries({ queryKey: ["audit"] }),
  });
  const trimmed = anchor.trim();
  const anchorError = trimmed && !ANCHOR.test(trimmed) ? "An anchor is <record id>:<64 hex digits>." : null;
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!anchorError) verify.mutate(trimmed);
  };
  const used = verify.variables ? Number(verify.variables.split(":")[0]) : null;
  const prev = last.data?.items[0];
  return (
    <Card title="Integrity" className="mb-6">
      <p className="mb-4 max-w-3xl text-sm text-muted">
        Every record carries a hash of itself and the record before it. Verifying recomputes the whole chain: a changed, inserted or deleted record breaks it. Records removed from the end show only against an anchor noted
        earlier (the server prints one at start; <code>opspilot-server verify-audit</code> and backup manifests have one too).
      </p>
      <form onSubmit={submit} className="flex flex-wrap items-end gap-3">
        <div className="min-w-0 flex-1 basis-96">
          <Field label="Anchor (optional)" hint="<record id>:<hash>, as noted earlier" error={anchorError}>
            {(id, d) => <input id={id} aria-describedby={d} aria-invalid={!!anchorError} className="input font-mono text-xs" value={anchor} onChange={(e) => setAnchor(e.target.value)} spellCheck={false} autoComplete="off" />}
          </Field>
        </div>
        <button type="submit" className="btn btn-primary mb-6" disabled={verify.isPending || !!anchorError}>
          {verify.isPending && <Loader2 size={15} className="animate-spin" aria-hidden />}
          {verify.isSuccess || verify.isError ? "Verify again" : "Verify now"}
        </button>
      </form>
      <div aria-live="polite" className="space-y-3">
        {verify.isPending && <Spinner label="Verifying every record…" />}
        {verify.isError && (
          <div role="alert" className="rounded-lg border border-warn/40 bg-warn-soft px-3 py-2 text-sm">
            <p className="font-semibold">The verification could not be completed</p>
            <p className="mt-1">{verify.error.message} Nothing was verified: this is not a result.</p>
          </div>
        )}
        {verify.isSuccess && !verify.isPending && <VerifyResult r={verify.data} anchorId={used} />}
      </div>
      <p className="mt-4 text-sm text-muted">
        {prev ? (
          <>
            Last verification: <Time at={prev.at} /> by {prev.actor ?? "anonymous"}, <span className={prev.outcome === "ok" ? "" : "font-medium text-bad"}>{prev.outcome === "ok" ? "intact" : "broken"}</span>
            {prev.detail && <> ({prev.detail})</>}.
          </>
        ) : last.isSuccess ? (
          "Not verified from the dashboard or API yet."
        ) : null}
      </p>
    </Card>
  );
}

export function Audit() {
  const q = useInfiniteQuery({
    queryKey: ["audit"],
    initialPageParam: null as number | null,
    queryFn: ({ pageParam }) => get<Page<AuditEntry>>(`/audit?limit=50${pageParam !== null ? `&cursor=${pageParam}` : ""}`),
    getNextPageParam: (last) => last.next_cursor,
  });
  const items = q.data?.pages.flatMap((p) => p.items) ?? [];
  return (
    <>
      <PageHeader title="Audit log" description="Sign-ins, account and policy changes, enrollments, revocations and every operate or disruptive request, newest first. Entries never hold passwords or tokens." />
      <AuditVerify />
      <ErrorNote error={q.error} />
      <Card>
        {q.isLoading ? (
          <Loading />
        ) : !items.length ? (
          <Empty title="No entries" />
        ) : (
          <div tabIndex={0} role="region" aria-label="Scrollable table" className="overflow-x-auto">
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">Time</th>
                  <th scope="col">Actor</th>
                  <th scope="col">Action</th>
                  <th scope="col">Target</th>
                  <th scope="col">Outcome</th>
                  <th scope="col">Address</th>
                  <th scope="col">Detail</th>
                </tr>
              </thead>
              <tbody>
                {items.map((a) => (
                  <tr key={a.id}>
                    <td className="whitespace-nowrap">
                      <Time at={a.at} />
                    </td>
                    <td>{a.actor ?? <span className="text-muted">anonymous</span>}</td>
                    <td className="font-mono text-xs">{a.action}</td>
                    <td className="text-sm">{a.target ?? "—"}</td>
                    <td className={a.outcome === "ok" ? "" : "font-medium text-bad"}>{a.outcome}</td>
                    <td className="font-mono text-xs text-muted">{a.ip ?? "—"}</td>
                    <td className="max-w-sm break-words text-sm text-muted">{a.detail ?? ""}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {q.hasNextPage && (
          <div className="mt-4 flex justify-center">
            <button type="button" className="btn" onClick={() => void q.fetchNextPage()} disabled={q.isFetchingNextPage}>
              {q.isFetchingNextPage && <Loader2 size={15} className="animate-spin" aria-hidden />}
              Load older entries
            </button>
          </div>
        )}
      </Card>
    </>
  );
}

interface SystemInfo {
  version: string;
  protocol: { min: number; max: number };
  schema_version: number;
  transport: string;
  public_url: string | null;
  uptime_secs: number;
  emergency_stop: string | null;
  control_plane_key: string;
}

type Policy = { required_role: Record<Class, Role>; approval: Record<Class, boolean>; min_agent_version: string | null };

function MinAgentVersion({ current }: { current: string | null }) {
  const qc = useQueryClient();
  const [v, setV] = useState(current ?? "");
  const save = useMutation({
    mutationFn: () => put<Policy>("/system/policy", { min_agent_version: v.trim() }),
    onSuccess: (p) => {
      qc.setQueryData(["policy"], p);
      void qc.invalidateQueries({ queryKey: ["servers"] });
    },
  });
  return (
    <form
      className="flex flex-wrap items-end gap-2"
      onSubmit={(e: FormEvent) => {
        e.preventDefault();
        save.mutate();
      }}
    >
      <Field label="Minimum agent version" hint="major.minor.patch. Older agents are flagged on the overview and the servers page; they keep working. Empty: no minimum.">
        {(id, d) => <input id={id} aria-describedby={d} className="input w-40 font-mono" value={v} onChange={(e) => setV(e.target.value)} placeholder="3.0.0" pattern="(\d+\.\d+\.\d+)?" />}
      </Field>
      <button type="submit" className="btn" disabled={save.isPending}>
        Save
      </button>
      <ErrorNote error={save.error} />
    </form>
  );
}

function Row({ k, children }: { k: string; children: React.ReactNode }) {
  return (
    <div className="grid gap-1 border-b border-border py-2 last:border-0 sm:grid-cols-[14rem_1fr]">
      <dt className="text-sm text-muted">{k}</dt>
      <dd className="min-w-0 break-words text-sm">{children}</dd>
    </div>
  );
}

const CLASSES: { c: Class; help: string }[] = [
  { c: "observe", help: "Reads: system info, processes, service status, logs, checks." },
  { c: "operate", help: "Changes state but is expected to be safe: start a service, run an operate command." },
  { c: "disruptive", help: "May interrupt service: stop or restart a service. Always needs the server name typed." },
];

export function Settings() {
  const qc = useQueryClient();
  const info = useQuery({ queryKey: ["system-info"], queryFn: () => get<SystemInfo>("/system/info") });
  const policy = useQuery({ queryKey: ["policy"], queryFn: () => get<Policy>("/system/policy") });
  const setRole = useMutation({
    mutationFn: (p: Partial<Record<Class, Role>>) => put<Policy>("/system/policy", { required_role: p }),
    onSuccess: (p) => qc.setQueryData(["policy"], p),
  });
  const setApproval = useMutation({
    mutationFn: (p: Partial<Record<Class, boolean>>) => put<Policy>("/system/policy", { approval: p }),
    onSuccess: (p) => qc.setQueryData(["policy"], p),
  });
  const [reason, setReason] = useState("");
  const [resume, setResume] = useState(false);
  const stop = useMutation({
    mutationFn: (enabled: boolean) => post("/system/emergency-stop", { enabled, reason }),
    onSuccess: () => {
      setReason("");
      setResume(false);
      void qc.invalidateQueries({ queryKey: ["system-info"] });
      void qc.invalidateQueries({ queryKey: ["overview"] });
    },
  });
  const s = info.data;
  return (
    <>
      <PageHeader title="Settings" description="Execution policy, the emergency stop and this control plane. Network and storage settings come from the server's configuration file or environment (docs/configuration.md)." />
      <ErrorNote error={info.error ?? policy.error} />
      <div className="space-y-6">
        <Card title="Emergency stop">
          {s?.emergency_stop ? (
            <div className="space-y-3">
              <div role="status" className="flex gap-2 rounded-lg bg-bad-soft px-3 py-2 text-sm text-bad">
                <OctagonX size={16} className="mt-0.5 shrink-0" aria-hidden />
                <span>
                  <strong>Engaged.</strong> No execution is queued or dispatched. {s.emergency_stop}
                </span>
              </div>
              <button type="button" className="btn" onClick={() => setResume(true)}>
                Resume execution…
              </button>
            </div>
          ) : (
            <form
              className="space-y-3"
              onSubmit={(e: FormEvent) => {
                e.preventDefault();
                stop.mutate(true);
              }}
            >
              <p className="text-sm">Halts all execution at once: new requests are refused and queued jobs are not handed to agents. Jobs an agent already started run to their timeout. Monitoring continues.</p>
              <Field label="Reason">{(id) => <input id={id} className="input" value={reason} onChange={(e) => setReason(e.target.value)} maxLength={300} />}</Field>
              <button type="submit" className="btn btn-danger" disabled={stop.isPending}>
                <OctagonX size={16} aria-hidden /> Engage emergency stop
              </button>
            </form>
          )}
          <ErrorNote error={stop.error} />
        </Card>
        <ConfirmDialog open={resume} title="Resume execution" confirmText="resume" actionLabel="Resume execution" busy={stop.isPending} error={stop.error} onConfirm={() => stop.mutate(false)} onClose={() => setResume(false)}>
          <p>Queued jobs that have not expired will be dispatched to their agents again.</p>
        </ConfirmDialog>
        <Card title="Who may run what">
          <p className="mb-3 text-sm text-muted">The minimum role per action class. Viewers never execute. Each agent applies its own local policy as well: an action needs both.</p>
          {!policy.data ? (
            <Loading rows={3} />
          ) : (
            <dl>
              {CLASSES.map(({ c, help }) => (
                <div key={c} className="grid items-center gap-2 border-b border-border py-3 last:border-0 sm:grid-cols-[14rem_1fr_12rem]">
                  <dt>
                    <ClassBadge value={c} />
                  </dt>
                  <dd className="text-sm text-muted">{help}</dd>
                  <dd>
                    <label className="sr-only" htmlFor={`role-${c}`}>
                      Minimum role for {c} actions
                    </label>
                    <select id={`role-${c}`} className="input" value={policy.data.required_role[c]} disabled={setRole.isPending} onChange={(e) => setRole.mutate({ [c]: e.target.value as Role })}>
                      <option value="operator">Operator</option>
                      <option value="admin">Admin</option>
                    </select>
                    <label className="mt-2 flex items-center gap-2 text-sm">
                      <input type="checkbox" checked={policy.data.approval[c]} disabled={setApproval.isPending} onChange={(e) => setApproval.mutate({ [c]: e.target.checked })} />
                      Needs a second person&apos;s approval
                    </label>
                  </dd>
                </div>
              ))}
            </dl>
          )}
          <ErrorNote error={setRole.error ?? setApproval.error} />
        </Card>
        <Card title="Agents">{policy.data && <MinAgentVersion current={policy.data.min_agent_version} />}</Card>
        <Card title="Control plane">
          {!s ? (
            info.isLoading && <Loading rows={5} />
          ) : (
            <dl>
              <Row k="Version">{s.version}</Row>
              <Row k="Agent protocol">
                {s.protocol.min}–{s.protocol.max}
              </Row>
              <Row k="Database schema">{s.schema_version}</Row>
              <Row k="Transport">{s.transport}</Row>
              <Row k="Public URL">{s.public_url ?? "— (set public_url so enrollment commands use it)"}</Row>
              <Row k="Uptime">{duration(s.uptime_secs)}</Row>
              <Row k="Job signing key (Ed25519)">
                <code className="break-all text-xs">{s.control_plane_key}</code>
              </Row>
            </dl>
          )}
        </Card>
      </div>
    </>
  );
}
