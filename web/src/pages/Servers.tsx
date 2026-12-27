import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus, Server as ServerIcon } from "lucide-react";
import { del, get, post, type MetricPoint, type MetricSample, type Page, type Execution, type Server } from "../lib/api";
import { useAuth } from "../lib/auth";
import { bytes, Card, ConfirmDialog, duration, Empty, ErrorNote, Field, Loading, Modal, PageHeader, pct, StatusBadge, Time } from "../components/ui";
import { MetricChart } from "../components/MetricChart";
import { ExecutionsTable, RunAction } from "./Executions";

const memPct = (m: MetricSample | null) => (m && m.mem_total > 0 ? (100 * m.mem_used) / m.mem_total : null);
const diskPct = (m: MetricSample | null) => (m?.disks.length ? Math.max(...m.disks.map((d) => (d.total ? (100 * d.used) / d.total : 0))) : null);

export function Servers() {
  const { can } = useAuth();
  const [q, setQ] = useState("");
  const [adding, setAdding] = useState(false);
  const list = useQuery({ queryKey: ["servers", q], queryFn: () => get<{ items: Server[] }>(`/servers${q ? `?q=${encodeURIComponent(q)}` : ""}`), refetchInterval: 15_000 });
  const items = list.data?.items ?? [];
  return (
    <>
      <PageHeader
        title="Servers"
        description="Every managed server, the state of its agent and its latest metrics. Metrics arrive with each heartbeat (every 15 s)."
        actions={
          can("admin") && (
            <button type="button" className="btn btn-primary" onClick={() => setAdding(true)}>
              <Plus size={16} aria-hidden /> Add server
            </button>
          )
        }
      />
      <ErrorNote error={list.error} />
      <Card>
        <div className="mb-4 max-w-xs">
          <Field label="Filter by name or host name">{(id) => <input id={id} className="input" type="search" value={q} onChange={(e) => setQ(e.target.value)} />}</Field>
        </div>
        {list.isLoading ? (
          <Loading />
        ) : !items.length ? (
          <Empty icon={<ServerIcon size={28} aria-hidden />} title={q ? "No server matches" : "No servers yet"}>
            {!q && "Add a server, then enroll its agent with the one-time command OpsPilot shows you."}
          </Empty>
        ) : (
          <div tabIndex={0} role="region" aria-label="Servers" className="overflow-x-auto">
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">Name</th>
                  <th scope="col">Agent</th>
                  <th scope="col">System</th>
                  <th scope="col">CPU</th>
                  <th scope="col">Memory</th>
                  <th scope="col">Fullest disk</th>
                  <th scope="col">Failed services</th>
                  <th scope="col">Last heartbeat</th>
                </tr>
              </thead>
              <tbody>
                {items.map((s) => (
                  <tr key={s.id}>
                    <td>
                      <Link to={`/servers/${s.id}`} className="font-medium">
                        {s.name}
                      </Link>
                      {s.group?.name && <span className="ml-2 text-xs text-muted">{s.group.name}</span>}
                    </td>
                    <td>
                      <StatusBadge status={s.agent.status} />
                      {s.agent.outdated && <span className="badge ml-1 bg-warn-soft text-warn">outdated</span>}
                    </td>
                    <td className="text-sm text-muted">{s.agent.hostname ? `${s.agent.hostname} · ${s.agent.os ?? ""}` : "—"}</td>
                    <td className="tabular-nums">{pct(s.metrics?.cpu_pct)}</td>
                    <td className="tabular-nums">{pct(memPct(s.metrics))}</td>
                    <td className="tabular-nums">{pct(diskPct(s.metrics))}</td>
                    <td className={`tabular-nums ${s.failed_services ? "font-medium text-bad" : ""}`}>{s.failed_services || "—"}</td>
                    <td>
                      <Time at={s.agent.last_seen} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      <AddServer open={adding} onClose={() => setAdding(false)} />
    </>
  );
}

function AddServer({ open, onClose }: { open: boolean; onClose: () => void }) {
  const qc = useQueryClient();
  const nav = useNavigate();
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const m = useMutation({
    mutationFn: () => post<Server>("/servers", { name, description }),
    onSuccess: (s) => {
      void qc.invalidateQueries({ queryKey: ["servers"] });
      setName("");
      setDescription("");
      onClose();
      nav(`/servers/${s.id}`);
    },
  });
  return (
    <Modal
      open={open}
      title="Add server"
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" form="add-server" className="btn btn-primary" disabled={m.isPending || !name}>
            Add server
          </button>
        </>
      }
    >
      <form
        id="add-server"
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault();
          m.mutate();
        }}
      >
        <Field label="Name" hint="1–64 letters, digits, '.', '_' or '-'. Used when confirming disruptive actions.">
          {(id, d) => <input id={id} aria-describedby={d} className="input" value={name} onChange={(e) => setName(e.target.value)} required maxLength={64} autoComplete="off" />}
        </Field>
        <Field label="Description">{(id) => <input id={id} className="input" value={description} onChange={(e) => setDescription(e.target.value)} maxLength={500} />}</Field>
        <ErrorNote error={m.error} />
      </form>
    </Modal>
  );
}

const RANGES = ["1h", "6h", "24h", "7d", "30d"] as const;

export function ServerDetail() {
  const id = Number(useParams().id);
  const { can } = useAuth();
  const qc = useQueryClient();
  const nav = useNavigate();
  const [range, setRange] = useState<(typeof RANGES)[number]>("1h");
  const [enroll, setEnroll] = useState<{ command: string; expires_at: string } | null>(null);
  const [revoking, setRevoking] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const s = useQuery({ queryKey: ["server", id], queryFn: () => get<Server>(`/servers/${id}`), refetchInterval: 15_000 });
  const metrics = useQuery({
    queryKey: ["metrics", id, range],
    queryFn: () => get<{ bucket_secs: number; points: MetricPoint[] }>(`/servers/${id}/metrics?range=${range}`),
    refetchInterval: 30_000,
  });
  const execs = useQuery({ queryKey: ["executions", { server: id }], queryFn: () => get<Page<Execution>>(`/executions?server_id=${id}&limit=10`), refetchInterval: 10_000 });
  const refresh = () => qc.invalidateQueries({ queryKey: ["server", id] });
  const mkEnroll = useMutation({ mutationFn: () => post<{ command: string; expires_at: string }>(`/servers/${id}/enrollment`), onSuccess: setEnroll });
  const revoke = useMutation({
    mutationFn: () => post(`/servers/${id}/revoke`, { confirm: s.data?.name }),
    onSuccess: () => {
      setRevoking(false);
      void refresh();
    },
  });
  const rotate = useMutation({ mutationFn: () => post(`/servers/${id}/rotate-key`), onSuccess: () => void refresh() });
  const remove = useMutation({
    mutationFn: () => del(`/servers/${id}`, { confirm: s.data?.name }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["servers"] });
      nav("/servers");
    },
  });

  if (s.isLoading) return <Loading rows={6} />;
  if (!s.data) return <ErrorNote error={s.error} />;
  const srv = s.data;
  const a = srv.agent;
  const m = srv.metrics;
  const pts = metrics.data?.points ?? [];
  const series = (f: (p: MetricPoint) => number) => ({ t: pts.map((p) => p.t), v: pts.map(f) });
  const bucket = metrics.data?.bucket_secs ?? 15;
  const active = a.status !== "not_enrolled" && a.status !== "revoked";

  return (
    <>
      <PageHeader
        title={srv.name}
        description={srv.description || undefined}
        actions={
          <>
            <StatusBadge status={a.status} />
            {can("admin") && !active && (
              <button type="button" className="btn btn-primary" onClick={() => mkEnroll.mutate()} disabled={mkEnroll.isPending}>
                {a.status === "revoked" ? "Enroll a new agent" : "Enroll agent"}
              </button>
            )}
            {can("admin") && active && (
              <button type="button" className="btn" onClick={() => rotate.mutate()} disabled={rotate.isPending || a.key_rotation_requested_at !== null}>
                {a.key_rotation_requested_at ? "Key rotation pending" : "Rotate agent key"}
              </button>
            )}
            {can("admin") && active && (
              <button type="button" className="btn" onClick={() => setRevoking(true)}>
                Revoke agent…
              </button>
            )}
            {can("admin") && (
              <button type="button" className="btn btn-ghost" onClick={() => setDeleting(true)}>
                Delete…
              </button>
            )}
          </>
        }
      />
      <ErrorNote error={mkEnroll.error ?? rotate.error} />
      {a.outdated && (
        <p role="status" className="mb-4 rounded-lg bg-warn-soft px-3 py-2 text-sm text-warn">
          This agent ({a.version ?? "unknown version"}) is older than the minimum version set in Settings. It keeps working; upgrade it when you can.
        </p>
      )}
      <div className="space-y-6">
        {a.status === "not_enrolled" && (
          <Card title="No agent yet">
            <p className="text-sm">
              Install <code>opspilot-agent</code> on the server, then {can("admin") ? "choose Enroll agent to get a one-time enrollment command (valid 15 minutes)." : "ask an administrator for an enrollment command."} The agent starts observe-only; what it may do is set in its own <code>agent.toml</code>.
            </p>
          </Card>
        )}
        <div className="grid gap-6 lg:grid-cols-3">
          <Card title="System" className="lg:col-span-1">
            <dl className="space-y-1.5 text-sm">
              {(
                [
                  ["Host name", a.hostname],
                  ["Operating system", a.os],
                  ["Kernel", a.kernel],
                  ["Architecture", a.arch],
                  ["Agent version", a.version && `${a.version} (protocol ${a.protocol})`],
                  ["Agent key rotated", a.key_rotated_at && new Date(a.key_rotated_at).toLocaleString()],
                  ["Uptime", m ? duration(m.uptime_secs) : null],
                  ["Processes", m?.process_count],
                  ["Load (1, 5, 15 min)", m && `${m.load1.toFixed(2)}, ${m.load5.toFixed(2)}, ${m.load15.toFixed(2)}`],
                  ["Memory", m && `${bytes(m.mem_used)} of ${bytes(m.mem_total)}`],
                  ["Swap", m && `${bytes(m.swap_used)} of ${bytes(m.swap_total)}`],
                ] as const
              ).map(([k, v]) => (
                <div key={k} className="flex justify-between gap-4">
                  <dt className="text-muted">{k}</dt>
                  <dd className="text-right">{v ?? "—"}</dd>
                </div>
              ))}
              <div className="flex justify-between gap-4">
                <dt className="text-muted">Last heartbeat</dt>
                <dd>
                  <Time at={a.last_seen} />
                </dd>
              </div>
              <div className="flex justify-between gap-4">
                <dt className="text-muted">Enrolled</dt>
                <dd>
                  <Time at={a.enrolled_at} />
                </dd>
              </div>
            </dl>
          </Card>
          <Card title="Disks" className="lg:col-span-2">
            {!m?.disks.length ? (
              <Empty title="No disk data" />
            ) : (
              <table className="table">
                <thead>
                  <tr>
                    <th scope="col">Mount</th>
                    <th scope="col">Used</th>
                    <th scope="col">Size</th>
                    <th scope="col">Use</th>
                  </tr>
                </thead>
                <tbody>
                  {m.disks.map((d) => {
                    const p = d.total ? (100 * d.used) / d.total : 0;
                    return (
                      <tr key={d.mount}>
                        <td className="font-mono text-sm">{d.mount}</td>
                        <td className="tabular-nums">{bytes(d.used)}</td>
                        <td className="tabular-nums">{bytes(d.total)}</td>
                        <td className={`tabular-nums ${p >= 90 ? "font-medium text-bad" : ""}`}>{pct(p)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </Card>
        </div>

        <section aria-labelledby="metrics-h">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <h2 id="metrics-h">Metrics</h2>
            <div role="group" aria-label="Time range" className="flex gap-1">
              {RANGES.map((r) => (
                <button key={r} type="button" className={`btn btn-sm ${r === range ? "btn-primary" : ""}`} aria-pressed={r === range} onClick={() => setRange(r)}>
                  {r}
                </button>
              ))}
            </div>
          </div>
          <ErrorNote error={metrics.error} />
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
            <MetricChart title="CPU" data={series((p) => p.cpu)} bucket={bucket} format={pct} max={100} />
            <MetricChart title="Memory" data={series((p) => p.mem_pct)} bucket={bucket} format={pct} max={100} />
            <MetricChart title="Fullest disk" data={series((p) => p.disk_pct)} bucket={bucket} format={pct} max={100} />
            <MetricChart title="Load (1 min)" data={series((p) => p.load1)} bucket={bucket} format={(n) => n.toFixed(2)} />
            <MetricChart title="Network in" data={series((p) => p.net_rx)} bucket={bucket} format={(n) => `${bytes(n)}/s`} />
            <MetricChart title="Network out" data={series((p) => p.net_tx)} bucket={bucket} format={(n) => `${bytes(n)}/s`} />
          </div>
        </section>

        <div className="grid gap-6 lg:grid-cols-2">
          <Card title="Services">
            {!srv.services?.length ? (
              <Empty title="No services reported">The agent reports the services listed in its policy (services.allowed).</Empty>
            ) : (
              <ul className="divide-y divide-border">
                {srv.services.map((x) => (
                  <li key={x.unit} className="flex items-center justify-between gap-2 py-2">
                    <span className="font-mono text-sm">{x.unit}</span>
                    <span className={`badge ${x.state === "active" ? "bg-ok-soft text-ok" : x.state === "failed" ? "bg-bad-soft text-bad" : "bg-surface-2 text-muted"}`}>{x.state}</span>
                  </li>
                ))}
              </ul>
            )}
          </Card>
          <Card title="Run an action">
            {can("operator") ? <RunAction server={srv} /> : <p className="text-sm text-muted">Viewers cannot run actions.</p>}
          </Card>
        </div>

        <Card title="Recent executions" actions={<Link to={`/executions?server_id=${id}`}>All executions on this server</Link>}>
          {execs.isLoading ? <Loading /> : <ExecutionsTable items={execs.data?.items ?? []} showServer={false} />}
        </Card>
      </div>

      <Modal open={!!enroll} title="Enroll the agent" onClose={() => setEnroll(null)}>
        <div className="space-y-3 text-sm">
          <p>Run this on {srv.name}. The token works once and expires <Time at={enroll?.expires_at} />.</p>
          <pre className="overflow-x-auto rounded-lg bg-surface-2 p-3 font-mono text-xs">{enroll?.command}</pre>
          <p className="text-muted">The agent creates its own key pair and sends only the public key. Then start the service: <code>systemctl enable --now opspilot-agent</code>.</p>
        </div>
      </Modal>
      <ConfirmDialog open={revoking} title="Revoke agent" confirmText={srv.name} actionLabel="Revoke agent" danger busy={revoke.isPending} error={revoke.error} onConfirm={() => revoke.mutate()} onClose={() => setRevoking(false)}>
        <p>The agent's key stops working at once: it can no longer report or take jobs, and it exits. Its queued jobs are cancelled. History is kept.</p>
      </ConfirmDialog>
      <ConfirmDialog open={deleting} title="Delete server" confirmText={srv.name} actionLabel="Delete server" danger busy={remove.isPending} error={remove.error} onConfirm={() => remove.mutate()} onClose={() => setDeleting(false)}>
        <p>Removes the server, its agent identity and its metrics, and cancels its queued jobs. Execution history is kept.</p>
      </ConfirmDialog>
    </>
  );
}
