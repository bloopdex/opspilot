import { useState } from "react";
import { Link } from "react-router";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Bell, Boxes, Loader2, Plus, Trash2, Zap } from "lucide-react";
import { del, get, post, put, type Alert, type AlertRule, type Automation, type Channel, type Check, type Class, type Page, type ProcedureSummary, type Resource, type Server, type Severity } from "../lib/api";
import { useAuth } from "../lib/auth";
import { Card, ConfirmDialog, Empty, ErrorNote, Field, Loading, Modal, PageHeader, SeverityBadge, StatusBadge, Time } from "../components/ui";

// ---------------------------------------------------------------------------------------------------------- alerts

type RuleForm = {
  name: string;
  kind: AlertRule["kind"];
  server_id: string;
  metric: string;
  op: string;
  threshold: string;
  for_secs: string;
  check_id: string;
  severity: Severity;
  open_incident: boolean;
  enabled: boolean;
  channels: number[];
};

const EMPTY: RuleForm = { name: "", kind: "metric", server_id: "", metric: "cpu", op: ">", threshold: "90", for_secs: "300", check_id: "", severity: "major", open_incident: false, enabled: true, channels: [] };

function toForm(r: AlertRule): RuleForm {
  return {
    name: r.name,
    kind: r.kind,
    server_id: r.server ? String(r.server.id) : "",
    metric: r.metric ?? "cpu",
    op: r.op ?? ">",
    threshold: String(r.threshold ?? ""),
    for_secs: String(r.for_secs),
    check_id: r.check ? String(r.check.id) : "",
    severity: r.severity,
    open_incident: r.open_incident,
    enabled: r.enabled,
    channels: r.channels ?? [],
  };
}

function describe(r: AlertRule): string {
  const where = r.server?.name ?? "every server";
  if (r.kind === "metric") return `${r.metric} ${r.op} ${r.threshold}${r.metric === "load1" ? "" : " %"}${r.for_secs ? ` for ${Math.round(r.for_secs / 60)} min` : ""} on ${where}`;
  if (r.kind === "check") return `check ${r.check?.name ?? "?"} is down`;
  return `the agent on ${where} is offline`;
}

export function RuleEditor({ rule, onClose }: { rule: AlertRule | "new"; onClose: () => void }) {
  const qc = useQueryClient();
  const [f, setF] = useState<RuleForm>(rule === "new" ? EMPTY : toForm(rule));
  const servers = useQuery({ queryKey: ["servers"], queryFn: () => get<{ items: Server[] }>("/servers") });
  const checks = useQuery({ queryKey: ["checks"], queryFn: () => get<{ items: Check[] }>("/checks") });
  const channels = useQuery({ queryKey: ["channels"], queryFn: () => get<{ items: Channel[] }>("/channels") });
  const save = useMutation({
    mutationFn: () => {
      const body = {
        name: f.name,
        kind: f.kind,
        server_id: f.server_id ? Number(f.server_id) : null,
        metric: f.kind === "metric" ? f.metric : null,
        op: f.kind === "metric" ? f.op : null,
        threshold: f.kind === "metric" ? Number(f.threshold) : null,
        for_secs: Number(f.for_secs) || 0,
        check_id: f.kind === "check" ? Number(f.check_id) : null,
        severity: f.severity,
        open_incident: f.open_incident,
        enabled: f.enabled,
        // Always sent: the server replaces the rule's channels with this list.
        channels: f.channels,
      };
      return rule === "new" ? post<AlertRule>("/alert-rules", body) : put<AlertRule>(`/alert-rules/${rule.id}`, body);
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["alert-rules"] });
      onClose();
    },
  });
  const set = (k: keyof RuleForm) => (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value });
  return (
    <Modal
      open
      title={rule === "new" ? "New alert rule" : `Edit ${rule.name}`}
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" form="rule-form" className="btn btn-primary" disabled={save.isPending}>
            {save.isPending && <Loader2 size={15} className="animate-spin" aria-hidden />}
            Save
          </button>
        </>
      }
    >
      <form
        id="rule-form"
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault();
          save.mutate();
        }}
      >
        <Field label="Name">{(id) => <input id={id} className="input font-mono" value={f.name} onChange={set("name")} required maxLength={64} />}</Field>
        <Field label="Condition">
          {(id) => (
            <select id={id} className="input" value={f.kind} onChange={set("kind")}>
              <option value="metric">A metric crosses a threshold</option>
              <option value="check">A check is down</option>
              <option value="agent_offline">An agent is offline</option>
            </select>
          )}
        </Field>
        {f.kind !== "check" && (
          <Field label="Server">
            {(id) => (
              <select id={id} className="input" value={f.server_id} onChange={set("server_id")}>
                <option value="">Every enrolled server</option>
                {servers.data?.items.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.name}
                  </option>
                ))}
              </select>
            )}
          </Field>
        )}
        {f.kind === "metric" && (
          <div className="grid gap-3 sm:grid-cols-3">
            <Field label="Metric">
              {(id) => (
                <select id={id} className="input" value={f.metric} onChange={set("metric")}>
                  {["cpu", "memory", "disk", "swap", "load1"].map((m) => (
                    <option key={m}>{m}</option>
                  ))}
                </select>
              )}
            </Field>
            <Field label="Operator">
              {(id) => (
                <select id={id} className="input" value={f.op} onChange={set("op")}>
                  <option value=">">above</option>
                  <option value="<">below</option>
                </select>
              )}
            </Field>
            <Field label="Threshold" hint="Percent, or the load average.">
              {(id, d) => <input id={id} aria-describedby={d} className="input" type="number" step="any" value={f.threshold} onChange={set("threshold")} required />}
            </Field>
          </div>
        )}
        {f.kind === "metric" && (
          <Field label="For (seconds)" hint="Every sample in this window must cross the threshold. 0 decides on the last minute.">
            {(id, d) => <input id={id} aria-describedby={d} className="input" type="number" min={0} max={86400} value={f.for_secs} onChange={set("for_secs")} />}
          </Field>
        )}
        {f.kind === "check" && (
          <Field label="Check">
            {(id) => (
              <select id={id} className="input" value={f.check_id} onChange={set("check_id")} required>
                <option value="">Choose…</option>
                {checks.data?.items.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.name}
                  </option>
                ))}
              </select>
            )}
          </Field>
        )}
        <Field label="Severity">
          {(id) => (
            <select id={id} className="input" value={f.severity} onChange={set("severity")}>
              <option>minor</option>
              <option>major</option>
              <option>critical</option>
            </select>
          )}
        </Field>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={f.open_incident} onChange={(e) => setF({ ...f, open_incident: e.target.checked })} /> Open an incident when it fires
        </label>
        <fieldset>
          <legend className="label">Notify</legend>
          {channels.data?.items.length ? (
            <div className="flex flex-wrap gap-4">
              {channels.data.items.map((c) => (
                <label key={c.id} className="flex items-center gap-2 text-sm">
                  <input
                    type="checkbox"
                    checked={f.channels.includes(c.id)}
                    onChange={(e) => setF({ ...f, channels: e.target.checked ? [...f.channels, c.id] : f.channels.filter((x) => x !== c.id) })}
                  />
                  {c.name} <span className="text-xs text-muted">({c.kind}, {c.min_severity} and above)</span>
                </label>
              ))}
            </div>
          ) : (
            <p className="text-sm text-muted">No notification channels. An administrator adds them under Channels.</p>
          )}
        </fieldset>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={f.enabled} onChange={(e) => setF({ ...f, enabled: e.target.checked })} /> Enabled
        </label>
        <ErrorNote error={save.error} />
      </form>
    </Modal>
  );
}

export function Alerts() {
  const { can } = useAuth();
  const qc = useQueryClient();
  const [all, setAll] = useState(false);
  const [editing, setEditing] = useState<AlertRule | "new" | null>(null);
  const alerts = useQuery({ queryKey: ["alerts", all], queryFn: () => get<Page<Alert>>(all ? "/alerts?limit=100" : "/alerts?status=firing&limit=100"), refetchInterval: 15_000 });
  const rules = useQuery({ queryKey: ["alert-rules"], queryFn: () => get<{ items: AlertRule[] }>("/alert-rules") });
  const remove = useMutation({ mutationFn: (id: number) => del(`/alert-rules/${id}`), onSuccess: () => void qc.invalidateQueries({ queryKey: ["alert-rules"] }) });
  return (
    <>
      <PageHeader title="Alerts" description="Rules are evaluated every 15 seconds. One alert fires per rule and subject until the condition clears; its start and end are its history." />
      <ErrorNote error={alerts.error ?? rules.error ?? remove.error} />
      <Card
        title={all ? "Alert history" : "Firing now"}
        actions={
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} /> Include resolved
          </label>
        }
      >
        {alerts.isLoading ? (
          <Loading />
        ) : !alerts.data?.items.length ? (
          <Empty icon={<Bell size={28} aria-hidden />} title={all ? "No alerts yet" : "Nothing is firing"} />
        ) : (
          <div tabIndex={0} role="region" aria-label="Alerts" className="overflow-x-auto">
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">Alert</th>
                  <th scope="col">Severity</th>
                  <th scope="col">Status</th>
                  <th scope="col">Since</th>
                  <th scope="col">Incident</th>
                </tr>
              </thead>
              <tbody>
                {alerts.data.items.map((a) => (
                  <tr key={a.id}>
                    <td>
                      {a.message}
                      <p className="text-xs text-muted">rule {a.rule.name}</p>
                    </td>
                    <td>
                      <SeverityBadge value={a.severity} />
                    </td>
                    <td>
                      <StatusBadge status={a.status} />
                    </td>
                    <td className="whitespace-nowrap">
                      <Time at={a.started_at} />
                      {a.resolved_at && (
                        <p className="text-xs text-muted">
                          to <Time at={a.resolved_at} />
                        </p>
                      )}
                    </td>
                    <td>{a.incident_id ? <Link to={`/incidents/${a.incident_id}`}>#{a.incident_id}</Link> : "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      <Card
        className="mt-6"
        title="Rules"
        actions={
          can("operator") && (
            <button type="button" className="btn btn-sm btn-primary" onClick={() => setEditing("new")}>
              <Plus size={15} aria-hidden /> New rule
            </button>
          )
        }
      >
        {rules.isLoading ? (
          <Loading />
        ) : !rules.data?.items.length ? (
          <Empty title="No alert rules" />
        ) : (
          <div tabIndex={0} role="region" aria-label="Alert rules" className="overflow-x-auto">
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">Rule</th>
                  <th scope="col">Condition</th>
                  <th scope="col">Severity</th>
                  <th scope="col">Incident</th>
                  <th scope="col">State</th>
                  <th scope="col">
                    <span className="sr-only">Edit</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {rules.data.items.map((r) => (
                  <tr key={r.id}>
                    <td className="font-mono">{r.name}</td>
                    <td>{describe(r)}</td>
                    <td>
                      <SeverityBadge value={r.severity} />
                    </td>
                    <td>{r.open_incident ? "Opens one" : "—"}</td>
                    <td>{!r.enabled ? "Disabled" : r.firing ? `${r.firing} firing` : "Quiet"}</td>
                    <td className="whitespace-nowrap">
                      {can("operator") && (
                        <div className="flex gap-1">
                          <button type="button" className="btn btn-sm" onClick={() => setEditing(r)}>
                            Edit
                          </button>
                          <button type="button" className="btn btn-sm btn-ghost" aria-label={`Delete rule ${r.name}`} onClick={() => remove.mutate(r.id)}>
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
      {editing && <RuleEditor rule={editing} onClose={() => setEditing(null)} />}
    </>
  );
}

// ------------------------------------------------------------------------------------------------------- resources

const KINDS: Resource["kind"][] = ["application", "database", "cache", "worker", "external", "service"];

export function Resources() {
  const { can } = useAuth();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["resources"], queryFn: () => get<{ items: Resource[] }>("/resources") });
  const servers = useQuery({ queryKey: ["servers"], queryFn: () => get<{ items: Server[] }>("/servers") });
  const [adding, setAdding] = useState(false);
  const [r, setR] = useState({ name: "", kind: "application" as Resource["kind"], server_id: "", unit: "", description: "" });
  const [edge, setEdge] = useState({ resource_id: "", depends_on: "" });
  const refresh = () => void qc.invalidateQueries({ queryKey: ["resources"] });
  const create = useMutation({
    mutationFn: () => post("/resources", { ...r, server_id: r.server_id ? Number(r.server_id) : null, unit: r.unit || null }),
    onSuccess: () => {
      setAdding(false);
      setR({ name: "", kind: "application", server_id: "", unit: "", description: "" });
      refresh();
    },
  });
  const link = useMutation({ mutationFn: () => post("/dependencies", { resource_id: Number(edge.resource_id), depends_on: Number(edge.depends_on) }), onSuccess: refresh });
  const unlink = useMutation({ mutationFn: (e: { resource_id: number; depends_on: number }) => del("/dependencies", e), onSuccess: refresh });
  const remove = useMutation({ mutationFn: (id: number) => del(`/resources/${id}`), onSuccess: refresh });
  const items = q.data?.items ?? [];
  return (
    <>
      <PageHeader
        title="Resources"
        description="Applications, databases and services, where they run and what they depend on. Before a disruptive action, OpsPilot lists the resources it may affect."
        actions={
          can("operator") && (
            <button type="button" className="btn btn-primary" onClick={() => setAdding(true)}>
              <Plus size={15} aria-hidden /> Add resource
            </button>
          )
        }
      />
      <ErrorNote error={q.error ?? link.error ?? unlink.error ?? remove.error} />
      <Card>
        {q.isLoading ? (
          <Loading />
        ) : !items.length ? (
          <Empty icon={<Boxes size={28} aria-hidden />} title="No resources yet">
            Add the applications on your servers and what they depend on, for impact warnings and an incident&apos;s blast radius.
          </Empty>
        ) : (
          <div tabIndex={0} role="region" aria-label="Resources" className="overflow-x-auto">
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">Resource</th>
                  <th scope="col">Kind</th>
                  <th scope="col">Health</th>
                  <th scope="col">Runs on</th>
                  <th scope="col">Depends on</th>
                  <th scope="col">Dependents</th>
                  <th scope="col">
                    <span className="sr-only">Delete</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {items.map((x) => (
                  <tr key={x.id}>
                    <td>
                      <span className="font-medium">{x.name}</span>
                      {x.description && <p className="text-xs text-muted">{x.description}</p>}
                    </td>
                    <td>{x.kind}</td>
                    <td>
                      <StatusBadge status={x.health?.status} />
                      {x.health && x.health.status !== "healthy" && <p className="text-xs text-muted">{x.health.reason}</p>}
                    </td>
                    <td>{x.server ? `${x.server.name}${x.unit ? ` as ${x.unit}` : ""}` : "—"}</td>
                    <td>
                      <ul>
                        {x.depends_on.map((d) => (
                          <li key={d.id} className="flex items-center gap-1">
                            {d.name}
                            {can("operator") && (
                              <button type="button" className="btn btn-ghost btn-sm" aria-label={`Remove: ${x.name} depends on ${d.name}`} onClick={() => unlink.mutate({ resource_id: x.id, depends_on: d.id })}>
                                <Trash2 size={13} aria-hidden />
                              </button>
                            )}
                          </li>
                        ))}
                      </ul>
                    </td>
                    <td>{x.dependents}</td>
                    <td>
                      {can("operator") && (
                        <button type="button" className="btn btn-ghost btn-sm" aria-label={`Delete resource ${x.name}`} onClick={() => remove.mutate(x.id)}>
                          <Trash2 size={15} aria-hidden />
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      {can("operator") && items.length > 1 && (
        <Card title="Add a dependency" className="mt-6">
          <form
            className="flex flex-wrap items-end gap-3"
            onSubmit={(e) => {
              e.preventDefault();
              link.mutate();
            }}
          >
            {(["resource_id", "depends_on"] as const).map((k) => (
              <div key={k} className="w-56">
                <Field label={k === "resource_id" ? "Resource" : "depends on"}>
                  {(id) => (
                    <select id={id} className="input" value={edge[k]} onChange={(e) => setEdge({ ...edge, [k]: e.target.value })} required>
                      <option value="">Choose…</option>
                      {items.map((x) => (
                        <option key={x.id} value={x.id}>
                          {x.name}
                        </option>
                      ))}
                    </select>
                  )}
                </Field>
              </div>
            ))}
            <button type="submit" className="btn" disabled={link.isPending}>
              Add dependency
            </button>
          </form>
        </Card>
      )}
      <Modal
        open={adding}
        title="Add a resource"
        onClose={() => setAdding(false)}
        footer={
          <>
            <button type="button" className="btn" onClick={() => setAdding(false)}>
              Cancel
            </button>
            <button type="submit" form="resource-form" className="btn btn-primary" disabled={create.isPending}>
              Add
            </button>
          </>
        }
      >
        <form
          id="resource-form"
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault();
            create.mutate();
          }}
        >
          <Field label="Name">{(id) => <input id={id} className="input font-mono" value={r.name} onChange={(e) => setR({ ...r, name: e.target.value })} required maxLength={64} />}</Field>
          <Field label="Kind">
            {(id) => (
              <select id={id} className="input" value={r.kind} onChange={(e) => setR({ ...r, kind: e.target.value as Resource["kind"] })}>
                {KINDS.map((k) => (
                  <option key={k}>{k}</option>
                ))}
              </select>
            )}
          </Field>
          <Field label="Runs on (optional)">
            {(id) => (
              <select id={id} className="input" value={r.server_id} onChange={(e) => setR({ ...r, server_id: e.target.value })}>
                <option value="">Not on a managed server</option>
                {servers.data?.items.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.name}
                  </option>
                ))}
              </select>
            )}
          </Field>
          <Field label="Unit (optional)" hint="The service that implements it, for example api.service: service actions on that unit then warn about it.">
            {(id, d) => <input id={id} aria-describedby={d} className="input font-mono" value={r.unit} onChange={(e) => setR({ ...r, unit: e.target.value })} disabled={!r.server_id} />}
          </Field>
          <Field label="Description (optional)">{(id) => <input id={id} className="input" value={r.description} onChange={(e) => setR({ ...r, description: e.target.value })} maxLength={1000} />}</Field>
          <ErrorNote error={create.error} />
        </form>
      </Modal>
    </>
  );
}

// ----------------------------------------------------------------------------------------------------- automations

const CLASSES: Class[] = ["observe", "operate", "disruptive"];

function when(a: Automation): string {
  if (a.trigger === "alert") return `each time alert rule #${a.alert_rule_id} fires`;
  return a.daily_at ? `daily at ${a.daily_at} UTC` : `every ${a.interval_minutes} min`;
}

export function Automations() {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["automations"], queryFn: () => get<{ items: Automation[] }>("/automations") });
  const procedures = useQuery({ queryKey: ["procedures"], queryFn: () => get<{ items: ProcedureSummary[] }>("/procedures") });
  const rules = useQuery({ queryKey: ["alert-rules"], queryFn: () => get<{ items: AlertRule[] }>("/alert-rules") });
  const [adding, setAdding] = useState(false);
  const [f, setF] = useState({ name: "", procedure_id: "", trigger: "schedule", every: "interval", interval_minutes: "60", daily_at: "03:00", cooldown: "0", alert_rule_id: "", allowed: ["observe"] as Class[], max: "4" });
  const [enabling, setEnabling] = useState<Automation | null>(null);
  const refresh = () => void qc.invalidateQueries({ queryKey: ["automations"] });
  const create = useMutation({
    mutationFn: () =>
      post("/automations", {
        name: f.name,
        procedure_id: Number(f.procedure_id),
        trigger: f.trigger,
        interval_minutes: f.trigger === "schedule" && f.every === "interval" ? Number(f.interval_minutes) : undefined,
        daily_at: f.trigger === "schedule" && f.every === "daily" ? f.daily_at : undefined,
        cooldown_minutes: Number(f.cooldown) || 0,
        alert_rule_id: f.trigger === "alert" ? Number(f.alert_rule_id) : undefined,
        allowed_classes: f.allowed,
        max_runs_per_hour: Number(f.max),
      }),
    onSuccess: () => {
      setAdding(false);
      refresh();
    },
  });
  const update = useMutation({
    mutationFn: ({ id, body }: { id: number; body: object }) => put(`/automations/${id}`, body),
    onSuccess: () => {
      setEnabling(null);
      refresh();
    },
  });
  const remove = useMutation({ mutationFn: (id: number) => del(`/automations/${id}`), onSuccess: refresh });
  const items = q.data?.items ?? [];
  return (
    <>
      <PageHeader
        title="Automations"
        description="The only way anything runs without a person: a schedule or an alert starts a pinned procedure version, only with the classes allowed here, at most so many runs per hour, never twice at once. New automations start disabled."
        actions={
          <button type="button" className="btn btn-primary" onClick={() => setAdding(true)}>
            <Plus size={15} aria-hidden /> New automation
          </button>
        }
      />
      <ErrorNote error={q.error ?? update.error ?? remove.error} />
      <Card>
        {q.isLoading ? (
          <Loading />
        ) : !items.length ? (
          <Empty icon={<Zap size={28} aria-hidden />} title="No automations">
            Nothing runs automatically.
          </Empty>
        ) : (
          <div tabIndex={0} role="region" aria-label="Automations" className="overflow-x-auto">
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">Automation</th>
                  <th scope="col">Procedure</th>
                  <th scope="col">Trigger</th>
                  <th scope="col">Allowed</th>
                  <th scope="col">Last result</th>
                  <th scope="col">State</th>
                </tr>
              </thead>
              <tbody>
                {items.map((a) => (
                  <tr key={a.id}>
                    <td className="font-mono">{a.name}</td>
                    <td>
                      <Link to={`/procedures/${a.procedure.id}`}>
                        {a.procedure.name} v{a.version}
                      </Link>
                      {a.version !== a.procedure.current_version && (
                        <p className="text-xs text-warn">
                          current is v{a.procedure.current_version}{" "}
                          <button type="button" className="underline" onClick={() => update.mutate({ id: a.id, body: { version: a.procedure.current_version } })}>
                            move to it
                          </button>
                        </p>
                      )}
                    </td>
                    <td>
                      {when(a)}
                      {a.cooldown_minutes > 0 && <p className="text-xs text-muted">{a.cooldown_minutes} min cooldown after a failure</p>}
                      {a.cooldown_until && (
                        <p className="text-xs text-warn">
                          cooling down until <Time at={a.cooldown_until} />
                        </p>
                      )}
                    </td>
                    <td>
                      {a.allowed_classes.join(", ")}; ≤ {a.max_runs_per_hour}/h
                    </td>
                    <td className="text-sm">
                      {a.last_result ?? "—"}
                      {a.last_run_at && (
                        <p className="text-xs text-muted">
                          <Time at={a.last_run_at} />
                        </p>
                      )}
                    </td>
                    <td className="whitespace-nowrap">
                      <div className="flex gap-1">
                        {a.enabled ? (
                          <button type="button" className="btn btn-sm" onClick={() => update.mutate({ id: a.id, body: { enabled: false } })}>
                            Disable
                          </button>
                        ) : (
                          <button type="button" className="btn btn-sm btn-primary" onClick={() => setEnabling(a)}>
                            Enable…
                          </button>
                        )}
                        <button type="button" className="btn btn-sm btn-ghost" aria-label={`Delete automation ${a.name}`} onClick={() => remove.mutate(a.id)}>
                          <Trash2 size={15} aria-hidden />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      <ConfirmDialog
        open={enabling !== null}
        title={`Enable ${enabling?.name ?? ""}`}
        confirmText={enabling?.name ?? ""}
        actionLabel="Enable"
        danger
        busy={update.isPending}
        error={update.error}
        onConfirm={() => enabling && update.mutate({ id: enabling.id, body: { enabled: true, confirm: enabling.name } })}
        onClose={() => setEnabling(null)}
      >
        {enabling && (
          <p>
            From now on, {when(enabling)}, OpsPilot starts{" "}
            <strong>
              {enabling.procedure.name} v{enabling.version}
            </strong>{" "}
            without asking anyone, if all its steps are {enabling.allowed_classes.join(" or ")}. Approval policies still apply.
          </p>
        )}
      </ConfirmDialog>
      <Modal
        open={adding}
        title="New automation"
        onClose={() => setAdding(false)}
        footer={
          <>
            <button type="button" className="btn" onClick={() => setAdding(false)}>
              Cancel
            </button>
            <button type="submit" form="automation-form" className="btn btn-primary" disabled={create.isPending}>
              Create (disabled)
            </button>
          </>
        }
      >
        <form
          id="automation-form"
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault();
            create.mutate();
          }}
        >
          <Field label="Name">{(id) => <input id={id} className="input font-mono" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} required maxLength={64} />}</Field>
          <Field label="Procedure" hint="Its current version is pinned; later versions need an explicit move.">
            {(id, d) => (
              <select id={id} aria-describedby={d} className="input" value={f.procedure_id} onChange={(e) => setF({ ...f, procedure_id: e.target.value })} required>
                <option value="">Choose…</option>
                {procedures.data?.items.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name} (v{p.version})
                  </option>
                ))}
              </select>
            )}
          </Field>
          <Field label="Trigger">
            {(id) => (
              <select id={id} className="input" value={f.trigger} onChange={(e) => setF({ ...f, trigger: e.target.value })}>
                <option value="schedule">A schedule</option>
                <option value="alert">An alert rule fires</option>
              </select>
            )}
          </Field>
          {f.trigger === "schedule" ? (
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="Schedule">
                {(id) => (
                  <select id={id} className="input" value={f.every} onChange={(e) => setF({ ...f, every: e.target.value })}>
                    <option value="interval">Every so many minutes</option>
                    <option value="daily">Daily at a time (UTC)</option>
                  </select>
                )}
              </Field>
              {f.every === "interval" ? (
                <Field label="Every (minutes)" hint="5 to 10080 (a week).">
                  {(id, d) => <input id={id} aria-describedby={d} className="input" type="number" min={5} max={10080} value={f.interval_minutes} onChange={(e) => setF({ ...f, interval_minutes: e.target.value })} />}
                </Field>
              ) : (
                <Field label="At (UTC)" hint="HH:MM, every day.">
                  {(id, d) => <input id={id} aria-describedby={d} className="input" type="time" value={f.daily_at} onChange={(e) => setF({ ...f, daily_at: e.target.value })} required />}
                </Field>
              )}
            </div>
          ) : (
            <Field label="Alert rule">
              {(id) => (
                <select id={id} className="input" value={f.alert_rule_id} onChange={(e) => setF({ ...f, alert_rule_id: e.target.value })} required>
                  <option value="">Choose…</option>
                  {rules.data?.items.map((r) => (
                    <option key={r.id} value={r.id}>
                      {r.name}
                    </option>
                  ))}
                </select>
              )}
            </Field>
          )}
          <fieldset>
            <legend className="label">Classes it may run</legend>
            <div className="flex gap-4">
              {CLASSES.map((c) => (
                <label key={c} className="flex items-center gap-2 text-sm">
                  <input type="checkbox" checked={f.allowed.includes(c)} onChange={(e) => setF({ ...f, allowed: e.target.checked ? [...f.allowed, c] : f.allowed.filter((x) => x !== c) })} />
                  {c}
                </label>
              ))}
            </div>
          </fieldset>
          <Field label="At most, runs per hour">{(id) => <input id={id} className="input" type="number" min={1} max={60} value={f.max} onChange={(e) => setF({ ...f, max: e.target.value })} />}</Field>
          <Field label="Cooldown after a failed run (minutes)" hint="0 to 1440. While cooling down, the automation skips its turns instead of retrying.">
            {(id, d) => <input id={id} aria-describedby={d} className="input" type="number" min={0} max={1440} value={f.cooldown} onChange={(e) => setF({ ...f, cooldown: e.target.value })} />}
          </Field>
          <ErrorNote error={create.error} />
        </form>
      </Modal>
    </>
  );
}
