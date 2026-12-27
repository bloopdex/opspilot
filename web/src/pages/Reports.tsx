import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Download } from "lucide-react";
import { get, type Report } from "../lib/api";
import { Card, ErrorNote, Field, Loading, PageHeader, pct, Stat } from "../components/ui";

const minutes = (s: number | null) => (s === null ? "—" : s < 3600 ? `${Math.round(s / 60)} min` : `${(s / 3600).toFixed(1)} h`);

function Counts({ label, items }: { label: string; items: Record<string, number> }) {
  const entries = Object.entries(items);
  return (
    <div>
      <h3 className="mb-1 text-sm font-medium">{label}</h3>
      {entries.length ? (
        <ul className="text-sm">
          {entries.map(([k, n]) => (
            <li key={k} className="flex justify-between gap-4 border-b border-border py-1 last:border-0">
              <span>{k.replaceAll("_", " ")}</span>
              <span className="tabular-nums">{n}</span>
            </li>
          ))}
        </ul>
      ) : (
        <p className="text-sm text-muted">None.</p>
      )}
    </div>
  );
}

export function Reports() {
  const [days, setDays] = useState(7);
  const q = useQuery({ queryKey: ["report", days], queryFn: () => get<Report>(`/reports?days=${days}`) });
  const r = q.data;
  return (
    <>
      <PageHeader
        title="Reports"
        description="Availability, operations and incident response over the last days. Check results are kept 30 days."
        actions={
          <a className="btn" href={`/api/v1/reports?days=${days}&format=csv`} download>
            <Download size={15} aria-hidden /> CSV
          </a>
        }
      />
      <div className="mb-4 max-w-xs">
        <Field label="Period">
          {(id) => (
            <select id={id} className="input" value={days} onChange={(e) => setDays(Number(e.target.value))}>
              <option value={1}>Last day</option>
              <option value={7}>Last 7 days</option>
              <option value={30}>Last 30 days</option>
            </select>
          )}
        </Field>
      </div>
      <ErrorNote error={q.error} />
      {!r ? (
        q.isLoading && <Loading rows={6} />
      ) : (
        <div className="space-y-6">
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <Stat label="Executions" value={r.executions.total} hint={`${r.executions.by_status.succeeded ?? 0} succeeded`} />
            <Stat label="Procedure runs" value={r.runs.total} hint={`${r.runs.by_status.succeeded ?? 0} succeeded`} />
            <Stat label="Incidents" value={r.incidents.opened} hint={`${r.incidents.resolved} resolved`} />
            <Stat label="Mean time to resolve" value={minutes(r.incidents.mttr_secs)} hint={`to acknowledge: ${minutes(r.incidents.mtta_secs)}`} />
          </div>
          <Card title="Availability">
            {!r.availability.length ? (
              <p className="text-sm text-muted">No checks.</p>
            ) : (
              <div tabIndex={0} role="region" aria-label="Availability" className="overflow-x-auto">
                <table className="table">
                  <thead>
                    <tr>
                      <th scope="col">Check</th>
                      <th scope="col">Availability</th>
                      <th scope="col">Samples</th>
                    </tr>
                  </thead>
                  <tbody>
                    {r.availability.map((a) => (
                      <tr key={a.check.id}>
                        <td className="font-mono">{a.check.name}</td>
                        <td className="tabular-nums">{a.percent === null ? "no data" : pct(a.percent)}</td>
                        <td className="tabular-nums">
                          {a.ok} / {a.samples}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
          <Card title="Operations">
            <div className="grid gap-6 sm:grid-cols-3">
              <Counts label="Executions by outcome" items={r.executions.by_status} />
              <Counts label="Executions by class" items={r.executions.by_class} />
              <Counts label="Runs by outcome" items={r.runs.by_status} />
            </div>
          </Card>
        </div>
      )}
    </>
  );
}
