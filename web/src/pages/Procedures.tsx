import { useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router";
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ListChecks, Loader2, Pencil, Play, Plus, Workflow } from "lucide-react";
import { get, post, put, type Approval, type Incident, type Page, type Plan, type Procedure, type ProcedureSummary, type Run, type RunStatus } from "../lib/api";
import { useAuth } from "../lib/auth";
import { Card, ClassBadge, ConfirmDialog, Empty, ErrorNote, Field, ImpactList, Loading, Modal, PageHeader, StatusBadge, Time } from "../components/ui";

const TEMPLATE = `[
  {"name": "Check the service", "server": "web-1", "action": "service.status", "params": {"unit": "app.service"}},
  {"name": "Restart it", "server": "web-1", "action": "service.restart", "params": {"unit": "app.service"}, "retries": 1, "retry_delay_secs": 15},
  {"name": "Collect logs if it failed", "server": "web-1", "action": "logs.tail", "params": {"source": "app"}, "when": "failure"}
]`;

const WHEN: Record<string, string> = { success: "if all earlier steps succeeded", failure: "only after a failure", always: "always" };

/** Create a procedure, or save a new version of one. Steps are JSON: procedures are reviewed as text. */
function ProcedureEditor({ open, onClose, current }: { open: boolean; onClose: () => void; current?: Procedure }) {
  const nav = useNavigate();
  const qc = useQueryClient();
  const [name, setName] = useState(current?.name ?? "");
  const [description, setDescription] = useState(current?.description ?? "");
  const [approval, setApproval] = useState(current?.requires_approval ?? false);
  const [steps, setSteps] = useState(current ? JSON.stringify(current.steps, null, 2) : TEMPLATE);
  const [syntax, setSyntax] = useState<string | null>(null);
  const save = useMutation({
    mutationFn: (body: unknown) => (current ? put<Procedure>(`/procedures/${current.id}`, body) : post<Procedure>("/procedures", body)),
    onSuccess: (p) => {
      void qc.invalidateQueries({ queryKey: ["procedures"] });
      qc.setQueryData(["procedure", p.id, null], p);
      onClose();
      nav(`/procedures/${p.id}`);
    },
  });
  const submit = () => {
    let parsed: unknown;
    try {
      parsed = JSON.parse(steps);
    } catch (e) {
      setSyntax(`The steps are not valid JSON: ${(e as Error).message}`);
      return;
    }
    setSyntax(null);
    save.mutate({ ...(current ? {} : { name }), description, requires_approval: approval, steps: parsed });
  };
  return (
    <Modal
      open={open}
      wide
      title={current ? `New version of ${current.name}` : "New procedure"}
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" form="procedure-form" className="btn btn-primary" disabled={save.isPending}>
            {save.isPending && <Loader2 size={15} className="animate-spin" aria-hidden />}
            {current ? `Save as version ${current.version + 1}` : "Create"}
          </button>
        </>
      }
    >
      <form
        id="procedure-form"
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault();
          submit();
        }}
      >
        {!current && (
          <Field label="Name" hint="Letters, digits, '.', '_' or '-'. It cannot be changed later.">
            {(id, d) => <input id={id} aria-describedby={d} className="input font-mono" value={name} onChange={(e) => setName(e.target.value)} required maxLength={64} />}
          </Field>
        )}
        <Field label="Description (optional)">{(id) => <input id={id} className="input" value={description} onChange={(e) => setDescription(e.target.value)} maxLength={1000} />}</Field>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={approval} onChange={(e) => setApproval(e.target.checked)} />
          Every run needs a second person&apos;s approval
        </label>
        <Field
          label="Steps (JSON)"
          hint={
            <>
              Each step: <code>name</code>, <code>server</code> (name), <code>action</code>, <code>params</code>; optional <code>when</code> (success, failure, always), <code>retries</code> (0–5),{" "}
              <code>retry_delay_secs</code>, <code>timeout_secs</code>. Instead of server and action, a step can have <code>wait_for_check</code> (a check name): it waits until that check is up, for at most <code>timeout_secs</code> (default 300). Saving checks every step against the catalog, the servers and the checks.
            </>
          }
          error={syntax}
        >
          {(id, d) => <textarea id={id} aria-describedby={d} className="input h-72 font-mono text-xs" value={steps} onChange={(e) => setSteps(e.target.value)} spellCheck={false} />}
        </Field>
        <ErrorNote error={save.error} />
      </form>
    </Modal>
  );
}

export function Procedures() {
  const { can } = useAuth();
  const [creating, setCreating] = useState(false);
  const q = useQuery({ queryKey: ["procedures"], queryFn: () => get<{ items: ProcedureSummary[] }>("/procedures") });
  return (
    <>
      <PageHeader
        title="Procedures"
        description="Named, versioned multi-step operations. A run records every decision: which step ran, which was skipped and why, which was retried."
        actions={
          <>
            <Link to="/runs" className="btn">
              <ListChecks size={15} aria-hidden /> Runs
            </Link>
            {can("admin") && (
              <button type="button" className="btn btn-primary" onClick={() => setCreating(true)}>
                <Plus size={15} aria-hidden /> New procedure
              </button>
            )}
          </>
        }
      />
      <ErrorNote error={q.error} />
      <Card>
        {q.isLoading ? (
          <Loading />
        ) : !q.data?.items.length ? (
          <Empty icon={<Workflow size={28} aria-hidden />} title="No procedures yet">
            An admin writes procedures; operators run them.
          </Empty>
        ) : (
          <div tabIndex={0} role="region" aria-label="Procedures" className="overflow-x-auto">
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">Name</th>
                  <th scope="col">Version</th>
                  <th scope="col">Steps</th>
                  <th scope="col">Approval</th>
                  <th scope="col">Last run</th>
                </tr>
              </thead>
              <tbody>
                {q.data.items.map((p) => (
                  <tr key={p.id}>
                    <td>
                      <Link to={`/procedures/${p.id}`} className="font-medium">
                        {p.name}
                      </Link>
                      {p.description && <p className="text-xs text-muted">{p.description}</p>}
                    </td>
                    <td>v{p.version}</td>
                    <td>{p.steps}</td>
                    <td>{p.requires_approval ? "Required" : "—"}</td>
                    <td>
                      <Time at={p.last_run_at} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      <ProcedureEditor open={creating} onClose={() => setCreating(false)} />
    </>
  );
}

function PlanView({ plan }: { plan: Plan }) {
  return (
    <div className="space-y-3 text-sm">
      <p>
        Highest class <ClassBadge value={plan.highest_class} /> — needs the <strong>{plan.required_role}</strong> role
        {plan.needs_approval && ", and a second person's approval"}.
      </p>
      <ol className="space-y-2">
        {plan.steps.map((s) => (
          <li key={s.step} className="rounded-lg border border-border p-2">
            <p>
              <strong>
                {s.step}. {s.name}
              </strong>{" "}
              {s.server ? `on ${s.server}` : ""} {s.class && <ClassBadge value={s.class} />} <span className="text-muted">— {s.would}</span>
            </p>
            {s.ok ? <p className="font-mono text-xs">{s.summary}</p> : <p className="text-bad">Cannot run: {s.error}</p>}
            <div className="mt-1">
              <ImpactList items={s.impact} />
            </div>
          </li>
        ))}
      </ol>
      {plan.problems.map((p) => (
        <p key={p} role="alert" className="text-bad">
          {p}
        </p>
      ))}
      <p className="text-muted">{plan.note}</p>
    </div>
  );
}

export function ProcedureDetail() {
  const id = Number(useParams().id);
  const nav = useNavigate();
  const { can } = useAuth();
  const [version, setVersion] = useState<number | null>(null);
  const [editing, setEditing] = useState(false);
  const [reason, setReason] = useState("");
  const [incident, setIncident] = useState("");
  const [plan, setPlan] = useState<Plan | null>(null);
  const q = useQuery({ queryKey: ["procedure", id, version], queryFn: () => get<Procedure>(`/procedures/${id}${version ? `?version=${version}` : ""}`) });
  const incidents = useQuery({ queryKey: ["incidents", "active"], queryFn: () => get<Page<Incident>>("/incidents?status=active"), enabled: can("operator") });
  const body = (extra: object) => ({ reason, incident_id: incident ? Number(incident) : undefined, ...extra });
  const preview = useMutation({ mutationFn: () => post<Plan>(`/procedures/${id}/runs`, body({ dry_run: true })), onSuccess: setPlan });
  const start = useMutation({
    mutationFn: (confirm?: string) => post<Run | { run: Run; approval: Approval }>(`/procedures/${id}/runs`, body({ confirm })),
    onSuccess: (r) => nav("approval" in r ? `/approvals?held=${r.approval.id}` : `/runs/${r.id}`),
  });
  if (q.isLoading) return <Loading rows={6} />;
  if (!q.data) return <ErrorNote error={q.error} />;
  const p = q.data;
  const old = p.shown_version !== p.version;
  return (
    <>
      <PageHeader
        title={p.name}
        description={p.description || undefined}
        actions={
          <>
            <Link to={`/runs?procedure_id=${p.id}`} className="btn">
              <ListChecks size={15} aria-hidden /> Runs
            </Link>
            {can("admin") && (
              <button type="button" className="btn" onClick={() => setEditing(true)}>
                <Pencil size={15} aria-hidden /> New version
              </button>
            )}
          </>
        }
      />
      <div className="grid gap-6 lg:grid-cols-[2fr_1fr]">
        <Card
          title={`Steps — version ${p.shown_version}${old ? ` (current is ${p.version})` : ""}`}
          actions={
            <select className="input w-auto" aria-label="Version" value={p.shown_version} onChange={(e) => setVersion(Number(e.target.value) === p.version ? null : Number(e.target.value))}>
              {p.versions.map((v) => (
                <option key={v.version} value={v.version}>
                  v{v.version} by {v.created_by}
                </option>
              ))}
            </select>
          }
        >
          <ol className="space-y-2">
            {p.steps.map((s, i) => (
              <li key={i} className="rounded-lg border border-border p-3 text-sm">
                <p className="font-medium">
                  {i + 1}. {s.name}
                </p>
                <p className="font-mono text-xs">
                  {s.wait_for_check ? `wait for check ${s.wait_for_check} to be up` : `${s.action} on ${s.server} ${JSON.stringify(s.params)}`}
                </p>
                <p className="text-xs text-muted">
                  Runs {WHEN[s.when ?? "success"]}
                  {s.retries ? `; ${s.retries} retr${s.retries === 1 ? "y" : "ies"} after ${s.retry_delay_secs ?? 10} s` : ""}
                  {s.timeout_secs ? `; gives up after ${s.timeout_secs} s` : ""}
                </p>
              </li>
            ))}
          </ol>
          {p.automations.length > 0 && (
            <p className="mt-4 text-sm text-muted">
              Automations: {p.automations.map((a) => `${a.name} (v${a.version}${a.enabled ? "" : ", disabled"})`).join(", ")}. They stay on their version until an admin moves them.
            </p>
          )}
        </Card>
        <Card title="Run">
          {old ? (
            <p className="text-sm text-muted">Runs always use the current version (v{p.version}).</p>
          ) : !can("operator") ? (
            <p className="text-sm text-muted">Viewers can read procedures; running them needs the operator role.</p>
          ) : (
            <form
              className="space-y-4"
              onSubmit={(e) => {
                e.preventDefault();
                preview.mutate();
              }}
            >
              <Field label="Reason (optional)" hint="Recorded with the run and each of its executions.">
                {(fid, d) => <input id={fid} aria-describedby={d} className="input" value={reason} onChange={(e) => setReason(e.target.value)} maxLength={500} />}
              </Field>
              <Field label="Incident (optional)">
                {(fid) => (
                  <select id={fid} className="input" value={incident} onChange={(e) => setIncident(e.target.value)}>
                    <option value="">None</option>
                    {incidents.data?.items.map((i) => (
                      <option key={i.id} value={i.id}>
                        #{i.id} {i.title}
                      </option>
                    ))}
                  </select>
                )}
              </Field>
              <ErrorNote error={plan ? null : preview.error} />
              <button type="submit" className="btn btn-primary" disabled={preview.isPending}>
                {preview.isPending ? <Loader2 size={15} className="animate-spin" aria-hidden /> : <Play size={15} aria-hidden />}
                Review run…
              </button>
            </form>
          )}
        </Card>
      </div>
      <Modal
        open={plan !== null && !plan.needs_confirmation}
        wide
        title={`Run ${p.name} v${p.version}`}
        onClose={() => setPlan(null)}
        footer={
          <>
            <button type="button" className="btn" onClick={() => setPlan(null)}>
              Cancel
            </button>
            <button type="button" className="btn btn-primary" disabled={!plan?.can_start || start.isPending} onClick={() => start.mutate(undefined)}>
              {start.isPending && <Loader2 size={15} className="animate-spin" aria-hidden />}
              {plan?.needs_approval ? "Request approval" : "Start run"}
            </button>
          </>
        }
      >
        {plan && <PlanView plan={plan} />}
        <ErrorNote error={start.error} />
      </Modal>
      <ConfirmDialog
        open={plan !== null && plan.needs_confirmation}
        title={`Run ${p.name} v${p.version} (disruptive steps)`}
        confirmText={p.name}
        actionLabel={plan?.needs_approval ? "Request approval" : "Start run"}
        danger
        busy={start.isPending}
        error={start.error}
        onConfirm={() => plan?.can_start && start.mutate(p.name)}
        onClose={() => setPlan(null)}
      >
        {plan && <PlanView plan={plan} />}
      </ConfirmDialog>
      {editing && <ProcedureEditor open onClose={() => setEditing(false)} current={p} />}
    </>
  );
}

const RUN_LABEL: Partial<Record<RunStatus, string>> = { rejected: "Rejected" };

export function RunsTable({ items }: { items: Run[] }) {
  if (!items.length) return <Empty icon={<ListChecks size={28} aria-hidden />} title="No runs" />;
  return (
    <div tabIndex={0} role="region" aria-label="Runs" className="overflow-x-auto">
      <table className="table">
        <thead>
          <tr>
            <th scope="col">Run</th>
            <th scope="col">Procedure</th>
            <th scope="col">Status</th>
            <th scope="col">Step</th>
            <th scope="col">Started by</th>
            <th scope="col">Created</th>
          </tr>
        </thead>
        <tbody>
          {items.map((r) => (
            <tr key={r.id}>
              <td>
                <Link to={`/runs/${r.id}`}>#{r.id}</Link>
              </td>
              <td>
                {r.procedure.name} v{r.procedure.version}
              </td>
              <td>
                <StatusBadge status={r.status} label={RUN_LABEL[r.status]} />
              </td>
              <td>
                {Math.min(r.current_step, r.step_count)} of {r.step_count}
              </td>
              <td>{r.requested_by}</td>
              <td className="whitespace-nowrap">
                <Time at={r.created_at} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function Runs() {
  const procedure = useSearchParams()[0].get("procedure_id");
  const filter = new URLSearchParams({ limit: "50", ...(procedure && { procedure_id: procedure }) }).toString();
  const q = useInfiniteQuery({
    queryKey: ["runs", filter],
    initialPageParam: null as number | null,
    queryFn: ({ pageParam }) => get<Page<Run>>(`/runs?${filter}${pageParam !== null ? `&cursor=${pageParam}` : ""}`),
    getNextPageParam: (last) => last.next_cursor,
    refetchInterval: 5_000,
  });
  return (
    <>
      <PageHeader title="Runs" description="Procedure runs, newest first." />
      <ErrorNote error={q.error} />
      <Card>
        {q.isLoading ? <Loading /> : <RunsTable items={q.data?.pages.flatMap((p) => p.items) ?? []} />}
        {q.hasNextPage && (
          <div className="mt-4 flex justify-center">
            <button type="button" className="btn" onClick={() => void q.fetchNextPage()} disabled={q.isFetchingNextPage}>
              Load older runs
            </button>
          </div>
        )}
      </Card>
    </>
  );
}

const ACTIVE: RunStatus[] = ["running", "pending_approval"];

export function RunDetail() {
  const id = Number(useParams().id);
  const { can } = useAuth();
  const qc = useQueryClient();
  const q = useQuery({
    queryKey: ["run", id],
    queryFn: () => get<Run>(`/runs/${id}`),
    refetchInterval: (query) => (query.state.data && !ACTIVE.includes(query.state.data.status) ? false : 2000),
  });
  const cancel = useMutation({ mutationFn: () => post<Run>(`/runs/${id}/cancel`), onSuccess: (r) => qc.setQueryData(["run", id], r) });
  if (q.isLoading) return <Loading rows={6} />;
  if (!q.data) return <ErrorNote error={q.error} />;
  const r = q.data;
  const last = (step: number) => [...(r.events ?? [])].reverse().find((e) => e.step === step);
  return (
    <>
      <PageHeader
        title={`Run #${r.id}`}
        description={
          <>
            {r.procedure.id ? <Link to={`/procedures/${r.procedure.id}`}>{r.procedure.name}</Link> : r.procedure.name} version {r.procedure.version}
          </>
        }
        actions={
          <>
            <StatusBadge status={r.status} label={RUN_LABEL[r.status]} />
            {ACTIVE.includes(r.status) && can("operator") && (
              <button type="button" className="btn" onClick={() => cancel.mutate()} disabled={cancel.isPending}>
                Cancel run
              </button>
            )}
          </>
        }
      />
      <ErrorNote error={cancel.error} />
      {r.status === "pending_approval" && (
        <p className="mb-4 rounded-lg bg-warn-soft px-3 py-2 text-sm">
          Nothing runs until another person approves it on the <Link to="/approvals">Approvals</Link> page.
        </p>
      )}
      <div className="grid gap-6 lg:grid-cols-2">
        <Card title="Steps">
          <ol className="space-y-2">
            {r.steps?.map((s, i) => {
              const e = last(i + 1);
              return (
                <li key={i} className="flex items-start justify-between gap-3 rounded-lg border border-border p-2 text-sm">
                  <div className="min-w-0">
                    <p className="font-medium">
                      {i + 1}. {s.name}
                    </p>
                    <p className="font-mono text-xs">
                      {s.wait_for_check ? `wait for check ${s.wait_for_check}` : `${s.action} on ${s.server}`}
                    </p>
                    {e && <p className="text-xs text-muted">{e.message}</p>}
                  </div>
                  <span className="shrink-0 text-xs font-medium">{e ? e.kind : "not reached"}</span>
                </li>
              );
            })}
          </ol>
        </Card>
        <Card title="Decision">
          <dl className="space-y-2 text-sm">
            <div>
              <dt className="text-muted">Started by</dt>
              <dd>
                {r.requested_by} ({r.trigger})
              </dd>
            </div>
            <div>
              <dt className="text-muted">Why it was allowed</dt>
              <dd>{r.decision}</dd>
            </div>
            <div>
              <dt className="text-muted">Reason</dt>
              <dd>{r.reason ?? "—"}</dd>
            </div>
            {r.incident_id && (
              <div>
                <dt className="text-muted">Incident</dt>
                <dd>
                  <Link to={`/incidents/${r.incident_id}`}>#{r.incident_id}</Link>
                </dd>
              </div>
            )}
            <div>
              <dt className="text-muted">Created / finished</dt>
              <dd>
                <Time at={r.created_at} /> / <Time at={r.finished_at} />
              </dd>
            </div>
          </dl>
        </Card>
      </div>
      <Card title="Events" className="mt-6">
        <ol className="space-y-1 text-sm">
          {r.events?.map((e, i) => (
            <li key={i} className="grid gap-2 sm:grid-cols-[12rem_6rem_1fr]">
              <Time at={e.at} />
              <span className="font-medium">{e.kind}</span>
              <span className="min-w-0 break-words">
                {e.message}
                {e.execution_id && (
                  <>
                    {" "}
                    (<Link to={`/executions/${e.execution_id}`}>execution #{e.execution_id}</Link>)
                  </>
                )}
              </span>
            </li>
          ))}
        </ol>
      </Card>
    </>
  );
}
