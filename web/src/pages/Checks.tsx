import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Activity, Plus } from "lucide-react";
import { del, get, patch, post, type Check } from "../lib/api";
import { useAuth } from "../lib/auth";
import { Card, ConfirmDialog, Empty, ErrorNote, Field, Loading, Modal, PageHeader, pct, StatusBadge, Time } from "../components/ui";
import { MetricChart } from "../components/MetricChart";

export function Checks() {
  const { can } = useAuth();
  const [adding, setAdding] = useState(false);
  const q = useQuery({ queryKey: ["checks"], queryFn: () => get<{ items: Check[] }>("/checks"), refetchInterval: 15_000 });
  const items = q.data?.items ?? [];
  return (
    <>
      <PageHeader
        title="Checks"
        description="HTTP and TCP checks run by the control plane. A check is down after two failures in a row."
        actions={
          can("operator") && (
            <button type="button" className="btn btn-primary" onClick={() => setAdding(true)}>
              <Plus size={16} aria-hidden /> New check
            </button>
          )
        }
      />
      <ErrorNote error={q.error} />
      <Card>
        {q.isLoading ? (
          <Loading />
        ) : !items.length ? (
          <Empty icon={<Activity size={28} aria-hidden />} title="No checks yet">
            Add an HTTP check for a website or API, or a TCP check for a database port.
          </Empty>
        ) : (
          <div tabIndex={0} role="region" aria-label="Checks" className="overflow-x-auto">
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">Name</th>
                  <th scope="col">Status</th>
                  <th scope="col">Target</th>
                  <th scope="col">Latency</th>
                  <th scope="col">Last checked</th>
                  <th scope="col">Last error</th>
                </tr>
              </thead>
              <tbody>
                {items.map((c) => (
                  <tr key={c.id}>
                    <td>
                      <Link to={`/checks/${c.id}`} className="font-medium">
                        {c.name}
                      </Link>
                      {!c.enabled && <span className="ml-2 text-xs text-muted">paused</span>}
                    </td>
                    <td>
                      <StatusBadge status={c.status} />
                    </td>
                    <td className="font-mono text-xs">
                      {c.kind.toUpperCase()} {c.target}
                    </td>
                    <td className="tabular-nums">{c.last_latency_ms !== null ? `${c.last_latency_ms} ms` : "—"}</td>
                    <td>
                      <Time at={c.last_checked} />
                    </td>
                    <td className="max-w-xs break-words text-sm text-muted">{c.last_error ?? ""}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      <NewCheck open={adding} onClose={() => setAdding(false)} />
    </>
  );
}

function NewCheck({ open, onClose }: { open: boolean; onClose: () => void }) {
  const qc = useQueryClient();
  const nav = useNavigate();
  const [f, setF] = useState({ name: "", kind: "http", target: "", expect_status: "", body_contains: "", interval_secs: "60", timeout_secs: "10", cert_warn_days: "" });
  const set = (k: keyof typeof f) => (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value });
  const m = useMutation({
    mutationFn: () =>
      post<Check>("/checks", {
        name: f.name,
        kind: f.kind,
        target: f.target.trim(),
        expect_status: f.kind === "http" && f.expect_status ? Number(f.expect_status) : undefined,
        body_contains: f.kind === "http" && f.body_contains ? f.body_contains : undefined,
        interval_secs: Number(f.interval_secs),
        timeout_secs: Number(f.timeout_secs),
        cert_warn_days: f.kind === "http" && f.target.startsWith("https://") && f.cert_warn_days ? Number(f.cert_warn_days) : undefined,
      }),
    onSuccess: (c) => {
      void qc.invalidateQueries({ queryKey: ["checks"] });
      onClose();
      nav(`/checks/${c.id}`);
    },
  });
  return (
    <Modal
      open={open}
      title="New check"
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" form="new-check" className="btn btn-primary" disabled={m.isPending}>
            Create check
          </button>
        </>
      }
    >
      <form
        id="new-check"
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault();
          m.mutate();
        }}
      >
        <Field label="Name">{(id) => <input id={id} className="input" value={f.name} onChange={set("name")} required maxLength={64} autoComplete="off" />}</Field>
        <Field label="Type">
          {(id) => (
            <select id={id} className="input" value={f.kind} onChange={set("kind")}>
              <option value="http">HTTP</option>
              <option value="tcp">TCP</option>
            </select>
          )}
        </Field>
        <Field label="Target" hint={f.kind === "http" ? "An http or https URL. Redirects are not followed." : "host:port, for example db.internal:5432."}>
          {(id, d) => <input id={id} aria-describedby={d} className="input font-mono" value={f.target} onChange={set("target")} required autoComplete="off" spellCheck={false} />}
        </Field>
        {f.kind === "http" && (
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="Expected status (optional)" hint="Default: any 2xx or 3xx.">
              {(id, d) => <input id={id} aria-describedby={d} className="input" type="number" min={100} max={599} value={f.expect_status} onChange={set("expect_status")} />}
            </Field>
            <Field label="Body contains (optional)">{(id) => <input id={id} className="input" value={f.body_contains} onChange={set("body_contains")} maxLength={200} />}</Field>
            {f.target.startsWith("https://") && (
              <Field label="Certificate warning (days, optional)" hint="Down when the certificate expires within this many days (1–365).">
                {(id, d) => <input id={id} aria-describedby={d} className="input" type="number" min={1} max={365} value={f.cert_warn_days} onChange={set("cert_warn_days")} />}
              </Field>
            )}
          </div>
        )}
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Every (seconds)">{(id) => <input id={id} className="input" type="number" min={10} max={86400} value={f.interval_secs} onChange={set("interval_secs")} required />}</Field>
          <Field label="Timeout (seconds)">{(id) => <input id={id} className="input" type="number" min={1} max={60} value={f.timeout_secs} onChange={set("timeout_secs")} required />}</Field>
        </div>
        <ErrorNote error={m.error} />
      </form>
    </Modal>
  );
}

interface Results {
  points: { t: number; total: number; ok: number; latency_avg: number | null; latency_max: number | null }[];
  recent_failures: { at: string; error: string | null }[];
  availability_pct: number | null;
}

const RANGES = ["1h", "24h", "7d", "30d"] as const;

export function CheckDetail() {
  const id = Number(useParams().id);
  const { can } = useAuth();
  const qc = useQueryClient();
  const nav = useNavigate();
  const [range, setRange] = useState<(typeof RANGES)[number]>("24h");
  const [deleting, setDeleting] = useState(false);
  const c = useQuery({ queryKey: ["check", id], queryFn: () => get<Check>(`/checks/${id}`), refetchInterval: 10_000 });
  const r = useQuery({ queryKey: ["check-results", id, range], queryFn: () => get<Results>(`/checks/${id}/results?range=${range}`), refetchInterval: 30_000 });
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["check", id] });
    void qc.invalidateQueries({ queryKey: ["check-results", id] });
  };
  const runNow = useMutation({ mutationFn: () => post(`/checks/${id}/run`), onSuccess: () => setTimeout(refresh, 2500) });
  const toggle = useMutation({ mutationFn: (enabled: boolean) => patch<Check>(`/checks/${id}`, { enabled }), onSuccess: (x) => qc.setQueryData(["check", id], x) });
  const remove = useMutation({
    mutationFn: () => del(`/checks/${id}`, { confirm: c.data?.name }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["checks"] });
      nav("/checks");
    },
  });
  if (c.isLoading) return <Loading rows={5} />;
  if (!c.data) return <ErrorNote error={c.error} />;
  const k = c.data;
  const pts = (r.data?.points ?? []).filter((p) => p.latency_avg !== null);
  return (
    <>
      <PageHeader
        title={k.name}
        description={
          <span className="font-mono">
            {k.kind.toUpperCase()} {k.target}
          </span>
        }
        actions={
          <>
            <StatusBadge status={k.status} />
            {can("operator") && (
              <>
                <button type="button" className="btn" onClick={() => runNow.mutate()} disabled={runNow.isPending || !k.enabled}>
                  Check now
                </button>
                <button type="button" className="btn" onClick={() => toggle.mutate(!k.enabled)} disabled={toggle.isPending}>
                  {k.enabled ? "Pause" : "Resume"}
                </button>
                <button type="button" className="btn btn-ghost" onClick={() => setDeleting(true)}>
                  Delete…
                </button>
              </>
            )}
          </>
        }
      />
      <ErrorNote error={runNow.error ?? toggle.error} />
      <div className="grid gap-6 lg:grid-cols-3">
        <Card title="Now">
          <dl className="space-y-1.5 text-sm">
            {(
              [
                ["Since", <Time key="s" at={k.status_since} />],
                ["Last checked", <Time key="l" at={k.last_checked} />],
                ["Latency", k.last_latency_ms !== null ? `${k.last_latency_ms} ms` : "—"],
                ["Failures in a row", k.consecutive_failures],
                ["Every", `${k.interval_secs} s (timeout ${k.timeout_secs} s)`],
                ["Expected", k.kind === "http" ? `${k.expect_status ?? "2xx/3xx"}${k.body_contains ? `, body contains "${k.body_contains}"` : ""}` : "connection accepted"],
                ["Availability", pct(r.data?.availability_pct)],
                ["Certificate expires", k.cert_warn_days ? <span key="c">{k.cert_expires_at ? <Time at={k.cert_expires_at} /> : "not seen yet"} (warns {k.cert_warn_days} days ahead)</span> : "not watched"],
              ] as const
            ).map(([label, v]) => (
              <div key={label} className="flex justify-between gap-4">
                <dt className="text-muted">{label}</dt>
                <dd className="text-right">{v}</dd>
              </div>
            ))}
          </dl>
          {k.last_error && <p className="mt-3 break-words text-sm text-bad">{k.last_error}</p>}
        </Card>
        <div className="lg:col-span-2">
          <div role="group" aria-label="Time range" className="mb-3 flex gap-1">
            {RANGES.map((x) => (
              <button key={x} type="button" className={`btn btn-sm ${x === range ? "btn-primary" : ""}`} aria-pressed={x === range} onClick={() => setRange(x)}>
                {x}
              </button>
            ))}
          </div>
          <MetricChart title="Latency (average)" data={{ t: pts.map((p) => p.t), v: pts.map((p) => p.latency_avg ?? 0) }} bucket={60} format={(n) => `${Math.round(n)} ms`} />
        </div>
      </div>
      <Card title="Recent failures" className="mt-6">
        {!r.data?.recent_failures.length ? (
          <Empty title="No failures recorded" />
        ) : (
          <ul className="divide-y divide-border text-sm">
            {r.data.recent_failures.map((f) => (
              <li key={f.at} className="flex flex-wrap justify-between gap-2 py-2">
                <Time at={f.at} />
                <span className="text-bad">{f.error ?? "failed"}</span>
              </li>
            ))}
          </ul>
        )}
      </Card>
      <ConfirmDialog open={deleting} title="Delete check" confirmText={k.name} actionLabel="Delete check" danger busy={remove.isPending} error={remove.error} onConfirm={() => remove.mutate()} onClose={() => setDeleting(false)}>
        <p>The check and its history are removed.</p>
      </ConfirmDialog>
    </>
  );
}
