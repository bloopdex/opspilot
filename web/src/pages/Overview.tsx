import { Link } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { Construction, OctagonX, Server } from "lucide-react";
import { get, type Severity } from "../lib/api";
import { Card, Empty, ErrorNote, Loading, PageHeader, SeverityBadge, Stat, StatusBadge, Time } from "../components/ui";

interface ExecItem {
  id: number;
  server: string;
  summary: string;
  status: string;
  requested_by: string;
  created_at: string;
  error: string | null;
}

interface Overview {
  servers: Record<string, number>;
  attention: { server: { id: number; name: string }; status: string; reasons: string[] }[];
  checks: { up: number; down: number; unknown: number; failing: { id: number; name: string; target: string; error: string | null; since: string | null }[] };
  executions: { active: ExecItem[]; recent_failures: ExecItem[]; last_24h: { total: number; succeeded: number } };
  emergency_stop: string | null;
  alerts: { id: number; rule: string; subject: string; severity: Severity; message: string; since: string; incident_id: number | null }[];
  incidents: { id: number; title: string; severity: Severity; status: string; created_at: string }[];
  pending_approvals: number;
  running_runs: number;
  maintenance: { id: number; name: string; covers: string; ends_at: string; block_automation: boolean }[];
}

function ExecList({ items, empty }: { items: ExecItem[]; empty: string }) {
  if (!items.length) return <p className="text-sm text-muted">{empty}</p>;
  return (
    <ul className="divide-y divide-border">
      {items.map((e) => (
        <li key={e.id} className="flex flex-wrap items-center justify-between gap-2 py-2 text-sm">
          <span className="min-w-0">
            <Link to={`/executions/${e.id}`} className="font-mono">
              {e.summary}
            </Link>
            <span className="text-muted">
              {" "}
              on {e.server} · {e.requested_by} · <Time at={e.created_at} />
            </span>
            {e.error && <span className="block text-bad">{e.error}</span>}
          </span>
          <StatusBadge status={e.status} />
        </li>
      ))}
    </ul>
  );
}

export function Overview() {
  const q = useQuery({ queryKey: ["overview"], queryFn: () => get<Overview>("/overview"), refetchInterval: 10_000 });
  const o = q.data;
  const total = o ? Object.values(o.servers).reduce((a, b) => a + b, 0) : 0;
  return (
    <>
      <PageHeader title="Overview" description="What needs attention, what is running and what failed." />
      <ErrorNote error={q.error} />
      {!o ? (
        q.isLoading && <Loading rows={6} />
      ) : (
        <div className="space-y-6">
          {o.emergency_stop && (
            <div role="alert" className="flex gap-2 rounded-lg border border-bad/40 bg-bad-soft px-4 py-3 text-sm text-bad">
              <OctagonX size={18} className="shrink-0" aria-hidden />
              <span>
                <strong>Emergency stop engaged.</strong> No execution is queued or dispatched. {o.emergency_stop}
              </span>
            </div>
          )}
          {o.maintenance.length > 0 && (
            <div role="status" className="flex gap-2 rounded-lg border border-warn/40 bg-warn-soft px-4 py-3 text-sm text-warn">
              <Construction size={18} className="shrink-0" aria-hidden />
              <ul>
                {o.maintenance.map((m) => (
                  <li key={m.id}>
                    <strong>Maintenance {m.name}</strong> on {m.covers} until <Time at={m.ends_at} />: new alerts are held back
                    {m.block_automation ? " and automations do not run" : ""}. <Link to="/maintenance">Windows</Link>
                  </li>
                ))}
              </ul>
            </div>
          )}
          {total === 0 ? (
            <Card>
              <Empty icon={<Server size={28} aria-hidden />} title="Nothing here yet">
                Add a server under <Link to="/servers">Servers</Link> and enroll its agent. Metrics, services and actions appear once the agent reports.
              </Empty>
            </Card>
          ) : (
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
              <Stat label="Servers online" value={`${o.servers.online ?? 0} / ${total}`} hint={[o.servers.stale && `${o.servers.stale} stale`, o.servers.offline && `${o.servers.offline} offline`].filter(Boolean).join(" · ") || undefined} />
              <Stat label="Need attention" value={o.attention.length} />
              <Stat label="Checks down" value={o.checks.down} hint={`${o.checks.up} up · ${o.checks.unknown} unknown`} />
              <Stat label="Executions, last 24 h" value={`${o.executions.last_24h.succeeded} / ${o.executions.last_24h.total}`} hint="succeeded / requested" />
            </div>
          )}
          {(o.pending_approvals > 0 || o.running_runs > 0) && (
            <p className="rounded-lg bg-surface-2 px-3 py-2 text-sm">
              {o.pending_approvals > 0 && (
                <>
                  <Link to="/approvals">{o.pending_approvals} request(s) wait for approval</Link>.{" "}
                </>
              )}
              {o.running_runs > 0 && <Link to="/runs">{o.running_runs} procedure run(s) in progress</Link>}
            </p>
          )}
          <div className="grid gap-6 lg:grid-cols-2">
            <Card title="Firing alerts">
              {!o.alerts.length ? (
                <p className="text-sm text-muted">Nothing is firing.</p>
              ) : (
                <ul className="divide-y divide-border">
                  {o.alerts.map((a) => (
                    <li key={a.id} className="flex flex-wrap items-center justify-between gap-2 py-2 text-sm">
                      <span>
                        <SeverityBadge value={a.severity} /> {a.message}
                      </span>
                      {a.incident_id && <Link to={`/incidents/${a.incident_id}`}>incident #{a.incident_id}</Link>}
                    </li>
                  ))}
                </ul>
              )}
            </Card>
            <Card title="Open incidents">
              {!o.incidents.length ? (
                <p className="text-sm text-muted">No open incident.</p>
              ) : (
                <ul className="divide-y divide-border">
                  {o.incidents.map((i) => (
                    <li key={i.id} className="flex flex-wrap items-center justify-between gap-2 py-2 text-sm">
                      <Link to={`/incidents/${i.id}`}>
                        #{i.id} {i.title}
                      </Link>
                      <span className="flex gap-1">
                        <SeverityBadge value={i.severity} />
                        <StatusBadge status={i.status} />
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </Card>
            <Card title="Needs attention">
              {!o.attention.length ? (
                <p className="text-sm text-muted">No server needs attention.</p>
              ) : (
                <ul className="divide-y divide-border">
                  {o.attention.map((a) => (
                    <li key={a.server.id} className="py-2">
                      <div className="flex items-center justify-between gap-2">
                        <Link to={`/servers/${a.server.id}`} className="font-medium">
                          {a.server.name}
                        </Link>
                        <StatusBadge status={a.status} />
                      </div>
                      <ul className="mt-1 list-disc pl-5 text-sm text-muted">
                        {a.reasons.map((r) => (
                          <li key={r}>{r}</li>
                        ))}
                      </ul>
                    </li>
                  ))}
                </ul>
              )}
            </Card>
            <Card title="Failing checks">
              {!o.checks.failing.length ? (
                <p className="text-sm text-muted">No check is down.</p>
              ) : (
                <ul className="divide-y divide-border">
                  {o.checks.failing.map((c) => (
                    <li key={c.id} className="py-2 text-sm">
                      <Link to={`/checks/${c.id}`} className="font-medium">
                        {c.name}
                      </Link>{" "}
                      <span className="font-mono text-xs text-muted">{c.target}</span>
                      <span className="block text-bad">
                        {c.error ?? "down"} · since <Time at={c.since} />
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </Card>
            <Card title="Running and queued">
              <ExecList items={o.executions.active} empty="Nothing is running." />
            </Card>
            <Card title="Failed in the last 24 hours">
              <ExecList items={o.executions.recent_failures} empty="No failures." />
            </Card>
          </div>
        </div>
      )}
    </>
  );
}
