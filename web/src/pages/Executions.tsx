import { useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router";
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Loader2, Play, SquareTerminal } from "lucide-react";
import { FINISHED, get, post, type Action, type ActionParam, type Approval, type Class, type Execution, type ExecStatus, type Impact, type Page, type Server } from "../lib/api";
import { useAuth } from "../lib/auth";
import { Card, ClassBadge, ConfirmDialog, Empty, ErrorNote, Field, ImpactList, Loading, Modal, PageHeader, StatusBadge, Time } from "../components/ui";

export function ExecutionsTable({ items, showServer = true }: { items: Execution[]; showServer?: boolean }) {
  if (!items.length) return <Empty icon={<SquareTerminal size={28} aria-hidden />} title="No executions" />;
  return (
    <div tabIndex={0} role="region" aria-label="Executions" className="overflow-x-auto">
      <table className="table">
        <thead>
          <tr>
            <th scope="col">Action</th>
            {showServer && <th scope="col">Server</th>}
            <th scope="col">Class</th>
            <th scope="col">Status</th>
            <th scope="col">Requested by</th>
            <th scope="col">Requested</th>
          </tr>
        </thead>
        <tbody>
          {items.map((e) => (
            <tr key={e.id}>
              <td>
                <Link to={`/executions/${e.id}`} className="font-mono text-sm">
                  {e.summary}
                </Link>
              </td>
              {showServer && <td>{e.server.id ? <Link to={`/servers/${e.server.id}`}>{e.server.name}</Link> : e.server.name}</td>}
              <td>
                <ClassBadge value={e.class} />
              </td>
              <td>
                <StatusBadge status={e.status} />
              </td>
              <td>{e.requested_by}</td>
              <td className="whitespace-nowrap">
                <Time at={e.created_at} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

const STATUSES: ExecStatus[] = ["queued", "dispatched", "succeeded", "failed", "rejected", "timed_out", "lost", "cancelled", "expired"];

export function Executions() {
  const [params, setParams] = useSearchParams();
  const status = params.get("status") ?? "";
  const server = params.get("server_id") ?? "";
  const filter = new URLSearchParams({ limit: "50", ...(status && { status }), ...(server && { server_id: server }) }).toString();
  const q = useInfiniteQuery({
    queryKey: ["executions", filter],
    initialPageParam: null as number | null,
    queryFn: ({ pageParam }) => get<Page<Execution>>(`/executions?${filter}${pageParam !== null ? `&cursor=${pageParam}` : ""}`),
    getNextPageParam: (last) => last.next_cursor,
    refetchInterval: 10_000,
  });
  const items = q.data?.pages.flatMap((p) => p.items) ?? [];
  return (
    <>
      <PageHeader title="Executions" description="Every action requested on a server: who asked, why it was allowed, and what the agent reported. Newest first." />
      <ErrorNote error={q.error} />
      <Card>
        <div className="mb-4 flex flex-wrap items-end gap-3">
          <div className="w-56">
            <Field label="Status">
              {(id) => (
                <select
                  id={id}
                  className="input"
                  value={status}
                  onChange={(e) => {
                    const p = new URLSearchParams(params);
                    if (e.target.value) p.set("status", e.target.value);
                    else p.delete("status");
                    setParams(p);
                  }}
                >
                  <option value="">Any</option>
                  {STATUSES.map((s) => (
                    <option key={s} value={s}>
                      {s.replace("_", " ")}
                    </option>
                  ))}
                </select>
              )}
            </Field>
          </div>
          {server && (
            <button type="button" className="btn btn-sm" onClick={() => setParams(status ? { status } : {})}>
              Show all servers
            </button>
          )}
        </div>
        {q.isLoading ? <Loading /> : <ExecutionsTable items={items} />}
        {q.hasNextPage && (
          <div className="mt-4 flex justify-center">
            <button type="button" className="btn" onClick={() => void q.fetchNextPage()} disabled={q.isFetchingNextPage}>
              {q.isFetchingNextPage && <Loader2 size={15} className="animate-spin" aria-hidden />}
              Load older executions
            </button>
          </div>
        )}
      </Card>
    </>
  );
}

function Fact({ k, children }: { k: string; children: React.ReactNode }) {
  return (
    <div className="grid gap-1 border-b border-border py-2 last:border-0 sm:grid-cols-[11rem_1fr]">
      <dt className="text-sm text-muted">{k}</dt>
      <dd className="min-w-0 break-words text-sm">{children}</dd>
    </div>
  );
}

const EXPLAIN: Partial<Record<ExecStatus, string>> = {
  queued: "Waiting for the agent to take it. It expires if no agent takes it in time.",
  dispatched: "The agent has the signed job. It runs until it finishes or its timeout.",
  rejected: "The agent refused it: its local policy (agent.toml) does not allow this, or the job signature did not verify.",
  lost: "The agent took the job but never reported a result before the deadline. Whether it ran is unknown: check the server before retrying.",
  expired: "No agent took the job within its queue lifetime; it never ran.",
  timed_out: "The command ran longer than its timeout and was killed.",
};

export function ExecutionDetail() {
  const id = Number(useParams().id);
  const { can } = useAuth();
  const qc = useQueryClient();
  const q = useQuery({
    queryKey: ["execution", id],
    queryFn: () => get<Execution>(`/executions/${id}`),
    refetchInterval: (query) => (query.state.data && FINISHED.includes(query.state.data.status) ? false : 1500),
  });
  const cancel = useMutation({ mutationFn: () => post<Execution>(`/executions/${id}/cancel`), onSuccess: (e) => qc.setQueryData(["execution", id], e) });
  if (q.isLoading) return <Loading rows={6} />;
  if (!q.data) return <ErrorNote error={q.error} />;
  const e = q.data;
  return (
    <>
      <PageHeader
        title={`Execution #${e.id}`}
        description={<span className="font-mono">{e.summary}</span>}
        actions={
          <>
            <StatusBadge status={e.status} />
            {e.status === "queued" && can("operator") && (
              <button type="button" className="btn" onClick={() => cancel.mutate()} disabled={cancel.isPending}>
                Cancel
              </button>
            )}
          </>
        }
      />
      <ErrorNote error={cancel.error} />
      {EXPLAIN[e.status] && <p className="mb-4 rounded-lg bg-surface-2 px-3 py-2 text-sm">{EXPLAIN[e.status]}</p>}
      <div className="grid gap-6 lg:grid-cols-2">
        <Card title="Request">
          <dl>
            <Fact k="Server">{e.server.id ? <Link to={`/servers/${e.server.id}`}>{e.server.name}</Link> : `${e.server.name} (deleted)`}</Fact>
            <Fact k="Action">
              <span className="font-mono">{e.action}</span> <ClassBadge value={e.class} />
            </Fact>
            <Fact k="Parameters">
              <code className="text-xs">{JSON.stringify(e.params)}</code>
            </Fact>
            <Fact k="Requested by">{e.requested_by}</Fact>
            <Fact k="Reason">{e.reason ?? <span className="text-muted">none given</span>}</Fact>
            <Fact k="Control-plane decision">{e.decision}</Fact>
            {e.run_id && (
              <Fact k="Procedure run">
                <Link to={`/runs/${e.run_id}`}>Run #{e.run_id}</Link>
              </Fact>
            )}
            {e.incident_id && (
              <Fact k="Incident">
                <Link to={`/incidents/${e.incident_id}`}>Incident #{e.incident_id}</Link>
              </Fact>
            )}
            <Fact k="Job">
              <code className="text-xs">{e.job_id}</code>
            </Fact>
          </dl>
        </Card>
        <Card title="Outcome">
          <dl>
            <Fact k="Requested">
              <Time at={e.created_at} />
            </Fact>
            <Fact k="Taken by agent">
              <Time at={e.dispatched_at} />
            </Fact>
            <Fact k="Finished">
              <Time at={e.finished_at} />
            </Fact>
            <Fact k="Duration">{e.duration_ms !== null ? `${(e.duration_ms / 1000).toFixed(1)} s` : "—"}</Fact>
            <Fact k="Timeout">{e.timeout_secs} s</Fact>
            <Fact k="Exit code">{e.exit_code ?? "—"}</Fact>
            <Fact k="Error">{e.error ? <span className="text-bad">{e.error}</span> : "—"}</Fact>
            {e.cancelled_by && <Fact k="Cancelled by">{e.cancelled_by}</Fact>}
          </dl>
        </Card>
      </div>
      {e.truncated && <p className="mt-4 text-sm text-warn">Output was longer than 64 KiB per stream and was cut.</p>}
      {[
        ["Standard output", e.stdout],
        ["Standard error", e.stderr],
      ].map(([title, text]) =>
        text ? (
          <Card key={title} title={title} className="mt-6">
            <pre tabIndex={0} role="region" aria-label={title ?? ""} className="max-h-[32rem] overflow-auto whitespace-pre-wrap break-words rounded bg-surface-2 p-3 font-mono text-xs">
              {text}
            </pre>
          </Card>
        ) : null,
      )}
      {e.data !== null && e.data !== undefined && (
        <Card title="Result data" className="mt-6">
          <pre tabIndex={0} role="region" aria-label="Result data" className="max-h-[32rem] overflow-auto rounded bg-surface-2 p-3 font-mono text-xs">
            {JSON.stringify(e.data, null, 2)}
          </pre>
        </Card>
      )}
    </>
  );
}

/** Builds the request body's params from form values; integers become numbers, empty optionals are left out. */
export function buildParams(action: Action, values: Record<string, string>, args: Record<string, string>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const p of action.params) {
    if (p.kind.type === "args") {
      const set = Object.entries(args).filter(([, v]) => v !== "");
      if (set.length) out[p.name] = Object.fromEntries(set);
      continue;
    }
    const v = (values[p.name] ?? "").trim();
    if (v === "") continue;
    out[p.name] = p.kind.type === "integer" ? Number(v) : v;
  }
  return out;
}

/**
 * The request form. Only what the agent advertises is offered; the server and then the agent authorize again.
 * Observe actions run on submit; operate actions are reviewed first; disruptive actions need the server name typed.
 */
export function RunAction({ server }: { server: Server }) {
  const nav = useNavigate();
  const catalog = useQuery({ queryKey: ["actions"], queryFn: () => get<{ items: Action[] }>("/actions"), staleTime: Infinity });
  const caps = server.capabilities;
  const [name, setName] = useState("");
  const [values, setValues] = useState<Record<string, string>>({});
  const [args, setArgs] = useState<Record<string, string>>({});
  const [reason, setReason] = useState("");
  const [review, setReview] = useState<"operate" | "disruptive" | null>(null);
  const allowed = (catalog.data?.items ?? []).filter((a) => caps?.actions.includes(a.name));
  const action = allowed.find((a) => a.name === name);
  const command = action?.name === "command.run" ? caps?.commands.find((c) => c.name === values.name) : undefined;
  const cls: Class | undefined = command?.class ?? action?.class;
  const run = useMutation({
    mutationFn: (confirm?: string) =>
      post<Execution | { approval: Approval }>("/executions", { server_id: server.id, action: name, params: action ? buildParams(action, values, args) : {}, reason, confirm }),
    // A request the approval policy holds is not an execution yet: it waits on the Approvals page.
    onSuccess: (e) => nav("approval" in e ? `/approvals?held=${e.approval.id}` : `/executions/${e.id}`),
  });
  const unit = action?.name.startsWith("service.") ? values.unit : undefined;
  const impact = useQuery({
    queryKey: ["impact", server.id, name, unit],
    queryFn: () => get<{ items: Impact[] }>(`/impact?${new URLSearchParams({ server_id: String(server.id), action: name, ...(unit && { unit }) })}`),
    enabled: review !== null,
  });

  if (server.agent.status === "not_enrolled" || server.agent.status === "revoked") return <p className="text-sm text-muted">This server has no active agent.</p>;
  if (!caps) return <p className="text-sm text-muted">The agent has not reported what it allows yet.</p>;
  if (!caps.execution_enabled || !allowed.length) {
    return (
      <p className="text-sm text-muted">
        The agent on this server allows no actions. Enable them in its <code>agent.toml</code> (<code>[execution]</code>).
      </p>
    );
  }

  const choose = (p: ActionParam): string[] | null => {
    if (p.kind.type === "choice") return p.kind.options;
    if (p.kind.type === "unit") return caps.services;
    if (action?.name === "logs.tail" && p.name === "source") return caps.logs;
    if (action?.name === "command.run" && p.name === "name") return caps.commands.map((c) => c.name);
    return null;
  };
  const submit = () => {
    if (cls === "disruptive") setReview("disruptive");
    else if (cls === "operate") setReview("operate");
    else run.mutate(undefined);
  };

  return (
    <>
    <form
      className="space-y-4"
      onSubmit={(e) => {
        e.preventDefault();
        submit();
      }}
    >
      <Field label="Action" hint={action?.summary}>
        {(id, d) => (
          <select
            id={id}
            aria-describedby={d}
            className="input"
            value={name}
            onChange={(e) => {
              setName(e.target.value);
              setValues({});
              setArgs({});
            }}
            required
          >
            <option value="">Choose an action…</option>
            {allowed.map((a) => (
              <option key={a.name} value={a.name}>
                {a.name} ({a.class})
              </option>
            ))}
          </select>
        )}
      </Field>
      {action?.params
        .filter((p) => p.kind.type !== "args")
        .map((p) => {
          const options = choose(p);
          const set = (v: string) => setValues({ ...values, [p.name]: v });
          return (
            <Field key={p.name} label={`${p.name}${p.required ? "" : " (optional)"}`} hint={p.help}>
              {(id, d) =>
                options ? (
                  <select id={id} aria-describedby={d} className="input" value={values[p.name] ?? ""} onChange={(e) => set(e.target.value)} required={p.required}>
                    <option value="">{p.required ? "Choose…" : "Default"}</option>
                    {options.map((o) => (
                      <option key={o} value={o}>
                        {o}
                      </option>
                    ))}
                  </select>
                ) : (
                  <input
                    id={id}
                    aria-describedby={d}
                    className="input"
                    type={p.kind.type === "integer" ? "number" : "text"}
                    min={p.kind.type === "integer" ? p.kind.min : undefined}
                    max={p.kind.type === "integer" ? p.kind.max : undefined}
                    value={values[p.name] ?? ""}
                    onChange={(e) => set(e.target.value)}
                    required={p.required}
                    autoComplete="off"
                    spellCheck={false}
                  />
                )
              }
            </Field>
          );
        })}
      {command?.description && <p className="text-sm text-muted">{command.description}</p>}
      {command?.args.map((a) => (
        <Field key={a} label={`Argument ${a}`} hint="Checked against the pattern in the agent policy; passed as one argv element, never through a shell.">
          {(id, d) => <input id={id} aria-describedby={d} className="input font-mono" value={args[a] ?? ""} onChange={(e) => setArgs({ ...args, [a]: e.target.value })} autoComplete="off" spellCheck={false} />}
        </Field>
      ))}
      {action && (
        <Field label="Reason (optional)" hint="Recorded with the execution and in the audit log.">
          {(id, d) => <input id={id} aria-describedby={d} className="input" value={reason} onChange={(e) => setReason(e.target.value)} maxLength={500} />}
        </Field>
      )}
      {cls && (
        <p className="flex items-center gap-2 text-sm">
          Class: <ClassBadge value={cls} />
        </p>
      )}
      <ErrorNote error={review ? null : run.error} />
      <button type="submit" className="btn btn-primary" disabled={!action || run.isPending}>
        <Play size={15} aria-hidden /> {cls === "observe" ? "Run" : "Review…"}
      </button>
    </form>
      <Modal
        open={review === "operate"}
        title="Review the request"
        onClose={() => setReview(null)}
        footer={
          <>
            <button type="button" className="btn" onClick={() => setReview(null)}>
              Cancel
            </button>
            <button type="button" className="btn btn-primary" onClick={() => run.mutate(undefined)} disabled={run.isPending}>
              {run.isPending && <Loader2 size={15} className="animate-spin" aria-hidden />}
              Request execution
            </button>
          </>
        }
      >
        <ReviewText server={server.name} action={action} values={values} args={args} cls={cls} />
        <ImpactList items={impact.data?.items} />
        <ErrorNote error={run.error} />
      </Modal>
      <ConfirmDialog
        open={review === "disruptive"}
        title="Disruptive action"
        confirmText={server.name}
        actionLabel="Request execution"
        danger
        busy={run.isPending}
        error={run.error}
        onConfirm={() => run.mutate(server.name)}
        onClose={() => setReview(null)}
      >
        <ReviewText server={server.name} action={action} values={values} args={args} cls={cls} />
        <ImpactList items={impact.data?.items} />
        <p className="font-medium text-bad">This may interrupt service on {server.name}.</p>
      </ConfirmDialog>
    </>
  );
}

function ReviewText({ server, action, values, args, cls }: { server: string; action?: Action; values: Record<string, string>; args: Record<string, string>; cls?: Class }) {
  if (!action) return null;
  return (
    <div className="space-y-2 text-sm">
      <p>
        On <strong>{server}</strong>: <span className="font-mono">{action.name}</span> {cls && <ClassBadge value={cls} />}
      </p>
      <pre className="overflow-x-auto rounded bg-surface-2 p-2 font-mono text-xs">{JSON.stringify(buildParams(action, values, args), null, 2)}</pre>
      <p className="text-muted">The control plane checks your role and the emergency stop, signs the job, and the agent checks it against its own policy before running it.</p>
    </div>
  );
}
