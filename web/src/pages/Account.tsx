import { useState, type FormEvent } from "react";
import { useSearchParams } from "react-router";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { KeyRound, Loader2 } from "lucide-react";
import { ApiError, del, get, post } from "../lib/api";
import { useAuth } from "../lib/auth";
import { Card, ConfirmDialog, Empty, ErrorNote, Field, Loading, PageHeader, Time } from "../components/ui";

export function Account() {
  const { me } = useAuth();
  const qc = useQueryClient();
  const [params] = useSearchParams();
  const required = params.get("required") === "1" || !!me?.user.must_change_password;
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [repeat, setRepeat] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const [done, setDone] = useState(false);
  const mismatch = repeat.length > 0 && repeat !== next;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setDone(false);
    try {
      await post("/auth/password", { current_password: current, new_password: next });
      setCurrent("");
      setNext("");
      setRepeat("");
      setDone(true);
      await qc.invalidateQueries({ queryKey: ["me"] });
    } catch (err) {
      setError(err as ApiError);
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <PageHeader title="Account" description={me ? `${me.user.username} · ${me.user.role}` : undefined} />
      {required && !done && (
        <div role="alert" className="mb-4 rounded-lg border border-warn/40 bg-warn-soft px-4 py-3 text-sm text-warn">
          Choose a new password before continuing. The current one was set by an administrator.
        </div>
      )}
      <div className="grid gap-6 lg:grid-cols-2">
        <Card title="Change password">
          <form onSubmit={submit} className="space-y-4">
            <Field label="Current password">
              {(id) => <input id={id} className="input" type="password" value={current} onChange={(e) => setCurrent(e.target.value)} autoComplete="current-password" required />}
            </Field>
            <Field label="New password" hint="At least 12 characters, not your username. Your other sessions end.">
              {(id, d) => <input id={id} aria-describedby={d} className="input" type="password" value={next} onChange={(e) => setNext(e.target.value)} autoComplete="new-password" required />}
            </Field>
            <Field label="Repeat new password" error={mismatch ? "The passwords differ." : null}>
              {(id, d) => <input id={id} aria-describedby={d} aria-invalid={mismatch} className="input" type="password" value={repeat} onChange={(e) => setRepeat(e.target.value)} autoComplete="new-password" required />}
            </Field>
            <ErrorNote error={error} />
            {done && (
              <p role="status" className="text-sm text-ok">
                Password changed. Other sessions were signed out.
              </p>
            )}
            <button type="submit" className="btn btn-primary" disabled={busy || !current || next.length < 12 || next !== repeat}>
              {busy && <Loader2 size={15} className="animate-spin" aria-hidden />}
              Change password
            </button>
          </form>
        </Card>
        <Card title="Session">
          <dl className="space-y-2 text-sm">
            <div className="flex justify-between gap-4">
              <dt className="text-muted">Role</dt>
              <dd className="font-medium">{me?.user.role}</dd>
            </div>
            <div className="flex justify-between gap-4">
              <dt className="text-muted">Password last changed</dt>
              <dd>
                <Time at={me?.user.password_changed_at} />
              </dd>
            </div>
          </dl>
          <p className="mt-4 text-sm text-muted">Sessions end after inactivity or at their maximum age (set by the server administrator), and at sign-out.</p>
        </Card>
      </div>
      {!required && <Tokens />}
    </>
  );
}

interface Token {
  id: number;
  name: string;
  created_at: string;
  expires_at: string;
  expired: boolean;
  last_used_at: string | null;
}

/** API tokens for the CLI and scripts: they act with this account's role and cannot mint other tokens. */
function Tokens() {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["tokens"], queryFn: () => get<{ items: Token[] }>("/tokens") });
  const [name, setName] = useState("");
  const [days, setDays] = useState(90);
  const [created, setCreated] = useState<string | null>(null);
  const [remove, setRemove] = useState<Token | null>(null);
  const refresh = () => qc.invalidateQueries({ queryKey: ["tokens"] });
  const create = useMutation({
    mutationFn: () => post<{ token: string }>("/tokens", { name, expires_in_days: days }),
    onSuccess: (r) => {
      setCreated(r.token);
      setName("");
      void refresh();
    },
  });
  const drop = useMutation({
    mutationFn: (id: number) => del(`/tokens/${id}`),
    onSuccess: () => {
      setRemove(null);
      void refresh();
    },
  });
  return (
    <Card title="API tokens" className="mt-6">
      <p className="mb-4 text-sm text-muted">
        For the <code>opspilot</code> CLI and scripts (<code>opspilot login</code> creates one for you). A token acts with your role. It is shown once.
      </p>
      <form
        className="mb-4 grid gap-3 sm:grid-cols-[1fr_10rem_auto] sm:items-end"
        onSubmit={(e) => {
          e.preventDefault();
          create.mutate();
        }}
      >
        <Field label="Token name">{(id) => <input id={id} className="input" value={name} onChange={(e) => setName(e.target.value)} maxLength={64} required />}</Field>
        <Field label="Valid for (days)">{(id) => <input id={id} className="input" type="number" min={1} max={365} value={days} onChange={(e) => setDays(Number(e.target.value))} required />}</Field>
        <button type="submit" className="btn btn-primary" disabled={create.isPending || !name.trim()}>
          <KeyRound size={15} aria-hidden /> Create token
        </button>
      </form>
      <ErrorNote error={create.error} />
      {created && (
        <div role="status" className="mb-4 space-y-2 rounded-lg border border-ok/40 bg-ok-soft px-3 py-2 text-sm text-ok">
          <p>Copy this token now; it is not shown again.</p>
          <code className="block break-all font-mono text-fg">{created}</code>
        </div>
      )}
      {q.isLoading ? (
        <Loading rows={2} />
      ) : !q.data?.items.length ? (
        <Empty title="No API tokens" />
      ) : (
        <div tabIndex={0} role="region" aria-label="API tokens" className="overflow-x-auto">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">Name</th>
                <th scope="col">Created</th>
                <th scope="col">Expires</th>
                <th scope="col">Last used</th>
                <th scope="col">
                  <span className="sr-only">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {q.data.items.map((t) => (
                <tr key={t.id}>
                  <td className="font-medium">{t.name}</td>
                  <td>
                    <Time at={t.created_at} />
                  </td>
                  <td>{t.expired ? <span className="text-bad">expired</span> : <Time at={t.expires_at} />}</td>
                  <td>
                    <Time at={t.last_used_at} />
                  </td>
                  <td className="text-right">
                    <button type="button" className="btn btn-sm" onClick={() => setRemove(t)}>
                      Delete<span className="sr-only"> token {t.name}</span>
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <ConfirmDialog open={!!remove} title="Delete API token" confirmText={remove?.name ?? ""} actionLabel="Delete token" danger busy={drop.isPending} error={drop.error} onConfirm={() => remove && drop.mutate(remove.id)} onClose={() => setRemove(null)}>
        <p>Scripts and CLI sessions that use this token stop working at once.</p>
      </ConfirmDialog>
    </Card>
  );
}
