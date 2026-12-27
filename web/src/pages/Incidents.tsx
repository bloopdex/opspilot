import { useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCheck, Loader2, Plus, ShieldCheck, Siren } from "lucide-react";
import { get, post, type Approval, type Incident, type Page, type Severity } from "../lib/api";
import { useAuth } from "../lib/auth";
import { Card, ClassBadge, Empty, ErrorNote, Field, Loading, Modal, PageHeader, SeverityBadge, StatusBadge, Time } from "../components/ui";

// ------------------------------------------------------------------------------------------------------ approvals

const APPROVAL_LABEL = { rejected: "Rejected" } as const;

export function Approvals() {
  const { me, can } = useAuth();
  const qc = useQueryClient();
  const held = useSearchParams()[0].get("held");
  const [all, setAll] = useState(false);
  const [deciding, setDeciding] = useState<{ a: Approval; approve: boolean } | null>(null);
  const [note, setNote] = useState("");
  const q = useQuery({
    queryKey: ["approvals", all],
    queryFn: () => get<Page<Approval>>(all ? "/approvals?limit=100" : "/approvals?status=pending&limit=100"),
    refetchInterval: 10_000,
  });
  const decide = useMutation({
    mutationFn: ({ a, approve }: { a: Approval; approve: boolean }) => post<Approval>(`/approvals/${a.id}/${approve ? "approve" : "reject"}`, { note: note || undefined }),
    onSuccess: () => {
      setDeciding(null);
      setNote("");
      void qc.invalidateQueries({ queryKey: ["approvals"] });
    },
  });
  const items = q.data?.items ?? [];
  return (
    <>
      <PageHeader
        title="Approvals"
        description="Requests that the approval policy holds until another person decides. The requester cannot approve their own request; nothing runs before approval."
        actions={
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} /> Show decided requests
          </label>
        }
      />
      {held && (
        <p role="status" className="mb-4 rounded-lg bg-warn-soft px-3 py-2 text-sm">
          Your request #{held} waits for another person&apos;s approval. Nothing has run yet.
        </p>
      )}
      <ErrorNote error={q.error} />
      <Card>
        {q.isLoading ? (
          <Loading />
        ) : !items.length ? (
          <Empty icon={<ShieldCheck size={28} aria-hidden />} title={all ? "No approval requests" : "Nothing waits for approval"} />
        ) : (
          <div tabIndex={0} role="region" aria-label="Approval requests" className="overflow-x-auto">
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">Request</th>
                  <th scope="col">Class</th>
                  <th scope="col">Requested by</th>
                  <th scope="col">Needs</th>
                  <th scope="col">Status</th>
                  <th scope="col">Expires</th>
                  <th scope="col">
                    <span className="sr-only">Decide</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {items.map((a) => {
                  const own = a.requested_by === me?.user.username;
                  return (
                    <tr key={a.id}>
                      <td>
                        <span className="font-mono text-sm">{a.summary}</span>
                        {a.run_id && (
                          <p className="text-xs">
                            <Link to={`/runs/${a.run_id}`}>Run #{a.run_id}</Link>
                          </p>
                        )}
                        {a.execution_id && (
                          <p className="text-xs">
                            <Link to={`/executions/${a.execution_id}`}>Execution #{a.execution_id}</Link>
                          </p>
                        )}
                      </td>
                      <td>
                        <ClassBadge value={a.class} />
                      </td>
                      <td>{a.requested_by}</td>
                      <td>{a.required_role} or above</td>
                      <td>
                        <StatusBadge status={a.status} label={a.status === "rejected" ? APPROVAL_LABEL.rejected : undefined} />
                        {a.decided_by && <p className="text-xs text-muted">by {a.decided_by}</p>}
                      </td>
                      <td className="whitespace-nowrap">
                        <Time at={a.expires_at} />
                      </td>
                      <td className="whitespace-nowrap">
                        {a.status === "pending" && can("operator") && (
                          <div className="flex gap-1">
                            {!own && (
                              <button type="button" className="btn btn-sm btn-primary" onClick={() => setDeciding({ a, approve: true })}>
                                Approve…
                              </button>
                            )}
                            <button type="button" className="btn btn-sm" onClick={() => setDeciding({ a, approve: false })}>
                              {own ? "Withdraw…" : "Reject…"}
                            </button>
                          </div>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      <Modal
        open={deciding !== null}
        title={deciding?.approve ? `Approve request #${deciding.a.id}` : `Reject request #${deciding?.a.id ?? ""}`}
        onClose={() => setDeciding(null)}
        footer={
          <>
            <button type="button" className="btn" onClick={() => setDeciding(null)}>
              Cancel
            </button>
            <button type="button" className={`btn ${deciding?.approve ? "btn-primary" : "btn-danger"}`} disabled={decide.isPending} onClick={() => deciding && decide.mutate(deciding)}>
              {decide.isPending && <Loader2 size={15} className="animate-spin" aria-hidden />}
              {deciding?.approve ? "Approve and run" : "Reject"}
            </button>
          </>
        }
      >
        {deciding && (
          <div className="space-y-3 text-sm">
            <p>
              <strong>{deciding.a.requested_by}</strong> asks for <span className="font-mono">{deciding.a.summary}</span> <ClassBadge value={deciding.a.class} />.
            </p>
            {deciding.a.request && (
              <>
                <p>Reason: {deciding.a.request.reason ?? "none given"}</p>
                <p className="text-muted">{deciding.a.request.decision}</p>
              </>
            )}
            {deciding.approve && <p>Approving queues it now. The emergency stop, the server&apos;s agent and its policy are checked again.</p>}
            <Field label="Note (optional)">{(id) => <input id={id} className="input" value={note} onChange={(e) => setNote(e.target.value)} maxLength={500} />}</Field>
            <ErrorNote error={decide.error} />
          </div>
        )}
      </Modal>
    </>
  );
}

// ------------------------------------------------------------------------------------------------------ incidents

const SEVERITIES: Severity[] = ["minor", "major", "critical"];

export function Incidents() {
  const { can } = useAuth();
  const nav = useNavigate();
  const [all, setAll] = useState(false);
  const [opening, setOpening] = useState(false);
  const [title, setTitle] = useState("");
  const [severity, setSeverity] = useState<Severity>("major");
  const [summary, setSummary] = useState("");
  const q = useQuery({ queryKey: ["incidents", all ? "all" : "active"], queryFn: () => get<Page<Incident>>(all ? "/incidents?limit=100" : "/incidents?status=active&limit=100"), refetchInterval: 15_000 });
  const open = useMutation({ mutationFn: () => post<Incident>("/incidents", { title, severity, summary }), onSuccess: (i) => nav(`/incidents/${i.id}`) });
  const items = q.data?.items ?? [];
  return (
    <>
      <PageHeader
        title="Incidents"
        description="What is broken, what it affects, and everything done about it: alerts, executions, procedure runs and notes on one timeline."
        actions={
          <>
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} /> Include resolved
            </label>
            {can("operator") && (
              <button type="button" className="btn btn-primary" onClick={() => setOpening(true)}>
                <Plus size={15} aria-hidden /> Open incident
              </button>
            )}
          </>
        }
      />
      <ErrorNote error={q.error} />
      <Card>
        {q.isLoading ? (
          <Loading />
        ) : !items.length ? (
          <Empty icon={<Siren size={28} aria-hidden />} title={all ? "No incidents" : "No open incidents"} />
        ) : (
          <div tabIndex={0} role="region" aria-label="Incidents" className="overflow-x-auto">
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">Incident</th>
                  <th scope="col">Severity</th>
                  <th scope="col">Status</th>
                  <th scope="col">Opened by</th>
                  <th scope="col">Opened</th>
                </tr>
              </thead>
              <tbody>
                {items.map((i) => (
                  <tr key={i.id}>
                    <td>
                      <Link to={`/incidents/${i.id}`}>
                        #{i.id} {i.title}
                      </Link>
                    </td>
                    <td>
                      <SeverityBadge value={i.severity} />
                    </td>
                    <td>
                      <StatusBadge status={i.status} />
                    </td>
                    <td>{i.opened_by}</td>
                    <td className="whitespace-nowrap">
                      <Time at={i.created_at} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      <Modal
        open={opening}
        title="Open an incident"
        onClose={() => setOpening(false)}
        footer={
          <>
            <button type="button" className="btn" onClick={() => setOpening(false)}>
              Cancel
            </button>
            <button type="submit" form="incident-form" className="btn btn-primary" disabled={open.isPending}>
              Open incident
            </button>
          </>
        }
      >
        <form
          id="incident-form"
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault();
            open.mutate();
          }}
        >
          <Field label="Title">{(id) => <input id={id} className="input" value={title} onChange={(e) => setTitle(e.target.value)} required maxLength={200} />}</Field>
          <Field label="Severity">
            {(id) => (
              <select id={id} className="input" value={severity} onChange={(e) => setSeverity(e.target.value as Severity)}>
                {SEVERITIES.map((s) => (
                  <option key={s}>{s}</option>
                ))}
              </select>
            )}
          </Field>
          <Field label="Summary (optional)">{(id) => <textarea id={id} className="input h-24" value={summary} onChange={(e) => setSummary(e.target.value)} maxLength={4000} />}</Field>
          <ErrorNote error={open.error} />
        </form>
      </Modal>
    </>
  );
}

export function IncidentDetail() {
  const id = Number(useParams().id);
  const { can } = useAuth();
  const qc = useQueryClient();
  const [note, setNote] = useState("");
  const q = useQuery({ queryKey: ["incident", id], queryFn: () => get<Incident>(`/incidents/${id}`), refetchInterval: 10_000 });
  const done = (i: Incident) => {
    qc.setQueryData(["incident", id], i);
    void qc.invalidateQueries({ queryKey: ["incidents"] });
  };
  const status = useMutation({ mutationFn: (s: string) => post<Incident>(`/incidents/${id}/status`, { status: s }), onSuccess: done });
  const addNote = useMutation({
    mutationFn: () => post<Incident>(`/incidents/${id}/notes`, { message: note }),
    onSuccess: (i) => {
      setNote("");
      done(i);
    },
  });
  if (q.isLoading) return <Loading rows={6} />;
  if (!q.data) return <ErrorNote error={q.error} />;
  const i = q.data;
  return (
    <>
      <PageHeader
        title={`Incident #${i.id}: ${i.title}`}
        description={i.summary || undefined}
        actions={
          <>
            <SeverityBadge value={i.severity} />
            <StatusBadge status={i.status} />
            {can("operator") && i.status === "open" && (
              <button type="button" className="btn" onClick={() => status.mutate("acknowledged")} disabled={status.isPending}>
                Acknowledge
              </button>
            )}
            {can("operator") && i.status !== "resolved" && (
              <button type="button" className="btn btn-primary" onClick={() => status.mutate("resolved")} disabled={status.isPending}>
                <CheckCheck size={15} aria-hidden /> Resolve
              </button>
            )}
            {can("operator") && i.status === "resolved" && (
              <button type="button" className="btn" onClick={() => status.mutate("open")} disabled={status.isPending}>
                Reopen
              </button>
            )}
          </>
        }
      />
      <ErrorNote error={status.error} />
      <div className="grid gap-6 lg:grid-cols-[2fr_1fr]">
        <Card title="Timeline">
          <ol className="space-y-2 text-sm">
            {i.timeline?.map((e, n) => (
              <li key={n} className="grid gap-1 border-b border-border pb-2 last:border-0 sm:grid-cols-[11rem_1fr]">
                <Time at={e.at} />
                <div className="min-w-0 break-words">
                  <span className="font-medium">{e.actor ?? "system"}</span> <span className="text-muted">({e.kind})</span> {e.message}
                  {e.kind === "execution" && e.ref_id && (
                    <>
                      {" "}
                      <Link to={`/executions/${e.ref_id}`}>open</Link>
                    </>
                  )}
                  {e.kind === "run" && e.ref_id && (
                    <>
                      {" "}
                      <Link to={`/runs/${e.ref_id}`}>open</Link>
                    </>
                  )}
                </div>
              </li>
            ))}
          </ol>
          {can("operator") && (
            <form
              className="mt-4 flex flex-wrap items-end gap-2"
              onSubmit={(e) => {
                e.preventDefault();
                addNote.mutate();
              }}
            >
              <div className="min-w-0 flex-1">
                <Field label="Add a note">{(fid) => <input id={fid} className="input" value={note} onChange={(e) => setNote(e.target.value)} required maxLength={4000} />}</Field>
              </div>
              <button type="submit" className="btn" disabled={addNote.isPending}>
                Add note
              </button>
            </form>
          )}
          <ErrorNote error={addNote.error} />
        </Card>
        <div className="space-y-6">
          <Card title="Affected resources">
            {i.resources?.length ? (
              <ul className="space-y-1 text-sm">
                {i.resources.map((r) => (
                  <li key={r.id}>
                    {r.name} <span className="text-muted">({r.kind})</span>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-sm text-muted">None recorded. Model your applications under Resources to see the blast radius here.</p>
            )}
          </Card>
          <Card title="Alerts">
            {i.alerts?.length ? (
              <ul className="space-y-1 text-sm">
                {i.alerts.map((a) => (
                  <li key={a.id}>
                    <StatusBadge status={a.status} /> {a.message}
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-sm text-muted">Opened by hand.</p>
            )}
          </Card>
          <Card title="Actions taken">
            <ul className="space-y-1 text-sm">
              {i.runs?.map((r) => (
                <li key={`r${r.id}`}>
                  <Link to={`/runs/${r.id}`}>
                    Run #{r.id} {r.procedure} v{r.version}
                  </Link>{" "}
                  <StatusBadge status={r.status} />
                </li>
              ))}
              {i.executions?.map((e) => (
                <li key={`e${e.id}`}>
                  <Link to={`/executions/${e.id}`} className="font-mono">
                    {e.summary}
                  </Link>{" "}
                  on {e.server} <StatusBadge status={e.status} />
                </li>
              ))}
              {!i.runs?.length && !i.executions?.length && <li className="text-muted">None yet. Link a run or an execution to this incident when you start it.</li>}
            </ul>
          </Card>
        </div>
      </div>
    </>
  );
}
