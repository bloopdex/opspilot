import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Megaphone, Plus, Send, Trash2 } from "lucide-react";
import { del, get, post, put, type Channel, type ChannelKind, type Notification, type Severity } from "../lib/api";
import { useAuth } from "../lib/auth";
import { Card, ConfirmDialog, Empty, ErrorNote, Field, Loading, Modal, PageHeader, StatusBadge, Time } from "../components/ui";

const KINDS: { value: ChannelKind; label: string; hint: string }[] = [
  { value: "webhook", label: "Webhook", hint: "The alert as JSON, POSTed to the URL." },
  { value: "slack", label: "Slack", hint: "An incoming-webhook URL (hooks.slack.com/services/…)." },
  { value: "discord", label: "Discord", hint: "A channel webhook URL (discord.com/api/webhooks/…). Mentions are disabled." },
  { value: "ntfy", label: "ntfy", hint: "A topic URL, for example https://ntfy.sh/your-secret-topic." },
];

function NewChannel({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  const [f, setF] = useState({ name: "", kind: "webhook" as ChannelKind, url: "", min_severity: "minor" as Severity });
  const create = useMutation({
    mutationFn: () => post<Channel>("/channels", f),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["channels"] });
      onClose();
    },
  });
  return (
    <Modal
      open
      title="New notification channel"
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" form="channel-form" className="btn btn-primary" disabled={create.isPending}>
            Create
          </button>
        </>
      }
    >
      <form
        id="channel-form"
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault();
          create.mutate();
        }}
      >
        <Field label="Name">{(id) => <input id={id} className="input font-mono" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} required maxLength={64} />}</Field>
        <Field label="Kind" hint={KINDS.find((k) => k.value === f.kind)?.hint}>
          {(id, d) => (
            <select id={id} aria-describedby={d} className="input" value={f.kind} onChange={(e) => setF({ ...f, kind: e.target.value as ChannelKind })}>
              {KINDS.map((k) => (
                <option key={k.value} value={k.value}>
                  {k.label}
                </option>
              ))}
            </select>
          )}
        </Field>
        <Field label="URL" hint="Stored encrypted and never shown again; only its host is displayed.">
          {(id, d) => <input id={id} aria-describedby={d} className="input font-mono" type="url" value={f.url} onChange={(e) => setF({ ...f, url: e.target.value })} required maxLength={2000} autoComplete="off" spellCheck={false} />}
        </Field>
        <Field label="Only alerts of at least">
          {(id) => (
            <select id={id} className="input" value={f.min_severity} onChange={(e) => setF({ ...f, min_severity: e.target.value as Severity })}>
              <option>minor</option>
              <option>major</option>
              <option>critical</option>
            </select>
          )}
        </Field>
        <ErrorNote error={create.error} />
      </form>
    </Modal>
  );
}

export function Channels() {
  const { can } = useAuth();
  const qc = useQueryClient();
  const [adding, setAdding] = useState(false);
  const [deleting, setDeleting] = useState<Channel | null>(null);
  const channels = useQuery({ queryKey: ["channels"], queryFn: () => get<{ items: Channel[] }>("/channels") });
  const log = useQuery({ queryKey: ["notifications"], queryFn: () => get<{ items: Notification[] }>("/notifications"), enabled: can("operator"), refetchInterval: 10_000 });
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["channels"] });
    void qc.invalidateQueries({ queryKey: ["notifications"] });
  };
  const test = useMutation({ mutationFn: (id: number) => post(`/channels/${id}/test`), onSuccess: refresh });
  const update = useMutation({ mutationFn: ({ id, body }: { id: number; body: object }) => put(`/channels/${id}`, body), onSuccess: refresh });
  const remove = useMutation({
    mutationFn: (id: number) => del(`/channels/${id}`),
    onSuccess: () => {
      setDeleting(null);
      refresh();
    },
  });
  const items = channels.data?.items ?? [];
  return (
    <>
      <PageHeader
        title="Channels"
        description="Where alerts are sent when they fire and when they resolve. An alert rule chooses its channels; each channel skips alerts below its severity. Failed deliveries are retried 4 times over about 8 minutes."
        actions={
          can("admin") && (
            <button type="button" className="btn btn-primary" onClick={() => setAdding(true)}>
              <Plus size={15} aria-hidden /> New channel
            </button>
          )
        }
      />
      <ErrorNote error={channels.error ?? test.error ?? update.error} />
      <div className="space-y-6">
        <Card>
          {channels.isLoading ? (
            <Loading />
          ) : !items.length ? (
            <Empty icon={<Megaphone size={28} aria-hidden />} title="No channels">
              Alerts appear only in the dashboard.
            </Empty>
          ) : (
            <div tabIndex={0} role="region" aria-label="Channels" className="overflow-x-auto">
              <table className="table">
                <thead>
                  <tr>
                    <th scope="col">Channel</th>
                    <th scope="col">Sends to</th>
                    <th scope="col">Severity</th>
                    <th scope="col">Rules</th>
                    <th scope="col">Last sent</th>
                    <th scope="col">
                      <span className="sr-only">Actions</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((c) => (
                    <tr key={c.id}>
                      <td>
                        <span className="font-mono">{c.name}</span> <span className="text-xs text-muted">{c.kind}</span>
                        {!c.enabled && <span className="badge ml-2 bg-surface-2 text-muted">Disabled</span>}
                        {c.failed_last_day > 0 && <p className="text-xs text-bad">{c.failed_last_day} failed in the last day</p>}
                      </td>
                      <td className="font-mono text-xs">{c.url_hint}</td>
                      <td>{c.min_severity} and above</td>
                      <td className="tabular-nums">{c.rules}</td>
                      <td>
                        <Time at={c.last_sent_at} />
                      </td>
                      <td className="whitespace-nowrap text-right">
                        {can("admin") && (
                          <div className="flex justify-end gap-1">
                            <button type="button" className="btn btn-sm" onClick={() => test.mutate(c.id)} disabled={test.isPending}>
                              <Send size={14} aria-hidden /> Test<span className="sr-only"> {c.name}</span>
                            </button>
                            <button type="button" className="btn btn-sm" onClick={() => update.mutate({ id: c.id, body: { enabled: !c.enabled } })}>
                              {c.enabled ? "Disable" : "Enable"}
                              <span className="sr-only"> {c.name}</span>
                            </button>
                            <button type="button" className="btn btn-sm btn-ghost" aria-label={`Delete channel ${c.name}`} onClick={() => setDeleting(c)}>
                              <Trash2 size={15} aria-hidden />
                            </button>
                          </div>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
        {can("operator") && (
          <Card title="Delivery log">
            {log.isLoading ? (
              <Loading />
            ) : !log.data?.items.length ? (
              <p className="text-sm text-muted">Nothing sent yet.</p>
            ) : (
              <div tabIndex={0} role="region" aria-label="Delivery log" className="overflow-x-auto">
                <table className="table">
                  <thead>
                    <tr>
                      <th scope="col">When</th>
                      <th scope="col">Channel</th>
                      <th scope="col">Event</th>
                      <th scope="col">Status</th>
                      <th scope="col">Attempts</th>
                    </tr>
                  </thead>
                  <tbody>
                    {log.data.items.map((n) => (
                      <tr key={n.id}>
                        <td>
                          <Time at={n.created_at} />
                        </td>
                        <td className="font-mono">{n.channel}</td>
                        <td>
                          {n.event}
                          {n.alert_id !== null && <span className="text-xs text-muted"> (alert #{n.alert_id})</span>}
                        </td>
                        <td>
                          <StatusBadge status={n.status} />
                          {n.error && <p className="max-w-md text-xs break-words text-bad">{n.error}</p>}
                        </td>
                        <td className="tabular-nums">{n.attempts}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            <ErrorNote error={log.error} />
          </Card>
        )}
      </div>
      {adding && <NewChannel onClose={() => setAdding(false)} />}
      <ConfirmDialog
        open={deleting !== null}
        title="Delete channel"
        confirmText={deleting?.name ?? ""}
        actionLabel="Delete channel"
        danger
        busy={remove.isPending}
        error={remove.error}
        onConfirm={() => deleting && remove.mutate(deleting.id)}
        onClose={() => setDeleting(null)}
      >
        <p>Rules that use it stop sending there. Its delivery log goes with it.</p>
      </ConfirmDialog>
    </>
  );
}
