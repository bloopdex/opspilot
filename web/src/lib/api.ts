// The only way the dashboard talks to the server: /api/v1 with the session cookie and the CSRF header.
// The dashboard decides nothing: every permission and policy decision is made (again) by the server and the agent.

export type Role = "viewer" | "operator" | "admin";

export interface User {
  id: number;
  username: string;
  role: Role;
  must_change_password: boolean;
  password_changed_at: string;
}

export interface Me {
  user: User;
  csrf_token: string;
}


export class ApiError extends Error {
  status: number;
  code: string;
  details: Record<string, unknown> | undefined;
  constructor(status: number, code: string, message: string, details?: Record<string, unknown>) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

let csrf: string | null = null;
export function setCsrf(token: string | null) {
  csrf = token;
}

type Listener = (e: ApiError) => void;
const authListeners = new Set<Listener>();
/** Called when the server says the session is gone or a password change is required. */
export function onAuthProblem(l: Listener) {
  authListeners.add(l);
  return () => {
    authListeners.delete(l);
  };
}

export async function api<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET" && csrf) headers["X-CSRF-Token"] = csrf;
  let res: Response;
  try {
    res = await fetch(`/api/v1${path}`, {
      method,
      headers,
      credentials: "same-origin",
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, "network", "The server cannot be reached. Check that opspilot-server is running.");
  }
  if (res.status === 204) return undefined as T;
  const text = await res.text();
  let data: unknown = undefined;
  try {
    data = text ? JSON.parse(text) : undefined;
  } catch {
    /* non-JSON bodies are handled below */
  }
  if (!res.ok) {
    const err = (data as { error?: { code: string; message: string; details?: Record<string, unknown> } })?.error;
    const e = new ApiError(res.status, err?.code ?? "http_" + res.status, err?.message ?? (text || res.statusText), err?.details);
    if ((res.status === 401 && path !== "/auth/login") || e.code === "password_change_required") {
      authListeners.forEach((l) => l(e));
    }
    throw e;
  }
  return data as T;
}

export const get = <T>(path: string) => api<T>("GET", path);
export const post = <T>(path: string, body: unknown = {}) => api<T>("POST", path, body);
export const put = <T>(path: string, body: unknown) => api<T>("PUT", path, body);
export const patch = <T>(path: string, body: unknown) => api<T>("PATCH", path, body);
export const del = <T>(path: string, body: unknown = {}) => api<T>("DELETE", path, body);

export interface Page<T> {
  items: T[];
  next_cursor: number | null;
}

export type Class = "observe" | "operate" | "disruptive";

/** GET /audit/verify (4.0; anchor_status and verified_at 4.1). */
export interface AuditVerification {
  intact: boolean;
  records: number;
  last_id: number;
  head: string;
  /** `<last_id>:<head>`: note it elsewhere to detect later removals. */
  anchor: string;
  anchor_matches: boolean | null;
  /** With an anchor: its record is there with that hash, with another hash, or gone. */
  anchor_status: "matches" | "differs" | "missing" | null;
  broken_at: number | null;
  reason: string | null;
  verified_at: string;
}
export type AgentStatus = "not_enrolled" | "enrolled" | "online" | "stale" | "offline" | "revoked";

export interface Disk {
  mount: string;
  used: number;
  total: number;
}

export interface MetricSample {
  cpu_pct: number;
  mem_used: number;
  mem_total: number;
  swap_used: number;
  swap_total: number;
  load1: number;
  load5: number;
  load15: number;
  uptime_secs: number;
  net_rx_bps: number;
  net_tx_bps: number;
  process_count: number;
  disks: Disk[];
}

export interface CommandCap {
  name: string;
  class: Class;
  args: string[];
  timeout_secs: number;
  description: string | null;
}

export interface Capabilities {
  execution_enabled: boolean;
  classes: Class[];
  actions: string[];
  services: string[];
  logs: string[];
  commands: CommandCap[];
}

export interface Server {
  id: number;
  name: string;
  description: string;
  group: { id: number; name: string | null } | null;
  labels: Record<string, string> | null;
  created_at: string;
  agent: {
    status: AgentStatus;
    id: string | null;
    last_seen: string | null;
    seconds_since_seen: number | null;
    hostname: string | null;
    os: string | null;
    kernel: string | null;
    arch: string | null;
    version: string | null;
    protocol: number | null;
    enrolled_at: string | null;
    revoked_at: string | null;
    /** Older than the minimum agent version in the execution policy (3.0). */
    outdated: boolean;
    key_rotation_requested_at: string | null;
    key_rotated_at: string | null;
  };
  metrics: MetricSample | null;
  failed_services: number;
  capabilities?: Capabilities | null;
  services?: { unit: string; state: string }[] | null;
}

export interface MetricPoint {
  t: number;
  cpu: number;
  cpu_max: number;
  mem_pct: number;
  load1: number;
  net_rx: number;
  net_tx: number;
  disk_pct: number;
}

export interface ActionParam {
  name: string;
  required: boolean;
  help: string;
  kind: { type: "unit" | "name" | "url" | "host" | "args" } | { type: "integer"; min: number; max: number } | { type: "choice"; options: string[] };
}

export interface Action {
  name: string;
  class: Class;
  summary: string;
  timeout_secs: number;
  params: ActionParam[];
}

export type ExecStatus = "queued" | "dispatched" | "succeeded" | "failed" | "rejected" | "timed_out" | "lost" | "cancelled" | "expired";

export interface Execution {
  id: number;
  job_id: string;
  server: { id: number | null; name: string };
  action: string;
  params: Record<string, unknown>;
  class: Class;
  summary: string;
  status: ExecStatus;
  requested_by: string;
  reason: string | null;
  decision: string;
  timeout_secs: number;
  created_at: string;
  dispatched_at: string | null;
  started_at: string | null;
  finished_at: string | null;
  exit_code: number | null;
  error: string | null;
  truncated: boolean;
  cancelled_by: string | null;
  expires_at: string;
  duration_ms: number | null;
  run_id: number | null;
  incident_id: number | null;
  stdout?: string | null;
  stderr?: string | null;
  data?: unknown;
}

export const FINISHED: ExecStatus[] = ["succeeded", "failed", "rejected", "timed_out", "lost", "cancelled", "expired"];

export interface Check {
  id: number;
  name: string;
  kind: "http" | "tcp";
  target: string;
  expect_status: number | null;
  body_contains: string | null;
  interval_secs: number;
  timeout_secs: number;
  enabled: boolean;
  server: { id: number; name: string | null } | null;
  status: "up" | "down" | "unknown";
  status_since: string | null;
  last_checked: string | null;
  last_latency_ms: number | null;
  last_error: string | null;
  consecutive_failures: number;
  created_at: string;
  cert_warn_days: number | null;
  cert_expires_at: string | null;
}

// ------------------------------------------------------------------------------------------------ 2.0

export interface Impact {
  id: number;
  name: string;
  kind: string;
  why: string;
  direct: boolean;
}

export type When = "success" | "failure" | "always";

export interface Step {
  name: string;
  server: string;
  action: string;
  /** Instead of an action: wait until this check is up (3.0). */
  wait_for_check?: string;
  params: Record<string, unknown>;
  when: When;
  retries: number;
  retry_delay_secs: number;
  timeout_secs: number | null;
}

export interface ProcedureSummary {
  id: number;
  name: string;
  description: string;
  version: number;
  requires_approval: boolean;
  updated_at: string;
  steps: number;
  last_run_at: string | null;
}

export interface Procedure {
  id: number;
  name: string;
  description: string;
  version: number;
  shown_version: number;
  requires_approval: boolean;
  created_by: string;
  created_at: string;
  updated_at: string;
  steps: Step[];
  versions: { version: number; created_by: string; created_at: string }[];
  automations: { id: number; name: string; version: number; enabled: boolean }[];
}

export interface PlanStep {
  step: number;
  name: string;
  server: string;
  action: string;
  when: When;
  would: string;
  retries: number;
  ok: boolean;
  summary?: string;
  class?: Class;
  impact?: Impact[];
  error?: string;
}

export interface Plan {
  procedure: { id: number; name: string; version: number };
  steps: PlanStep[];
  highest_class: Class;
  required_role: Role;
  needs_approval: boolean;
  needs_confirmation: boolean;
  can_start: boolean;
  problems: string[];
  note: string;
}

export type RunStatus = "pending_approval" | "running" | "succeeded" | "failed" | "cancelled" | "rejected";

export interface RunEvent {
  at: string;
  step: number | null;
  kind: string;
  message: string;
  execution_id: number | null;
}

export interface Run {
  id: number;
  procedure: { id: number | null; name: string; version: number };
  status: RunStatus;
  requested_by: string;
  trigger: string;
  reason: string | null;
  decision: string;
  incident_id: number | null;
  automation_id: number | null;
  current_step: number;
  step_count: number;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  cancelled_by: string | null;
  steps?: Step[];
  events?: RunEvent[];
  executions?: { id: number; server: string; summary: string; status: ExecStatus; class: Class }[];
}

export interface Approval {
  id: number;
  kind: "execution" | "run";
  run_id: number | null;
  request: { server_id: number; action: string; params: Record<string, unknown>; reason: string | null; decision: string } | null;
  class: Class;
  summary: string;
  requested_by: string;
  required_role: Role;
  status: "pending" | "approved" | "rejected" | "expired";
  created_at: string;
  expires_at: string;
  decided_by: string | null;
  decided_at: string | null;
  note: string | null;
  execution_id: number | null;
}

export interface Automation {
  id: number;
  name: string;
  procedure: { id: number; name: string; current_version: number };
  version: number;
  trigger: "schedule" | "alert";
  interval_minutes: number | null;
  daily_at: string | null;
  cooldown_minutes: number;
  /** Set only while a cooldown lasts. */
  cooldown_until: string | null;
  alert_rule_id: number | null;
  allowed_classes: Class[];
  max_runs_per_hour: number;
  enabled: boolean;
  next_run_at: string | null;
  last_run_at: string | null;
  last_result: string | null;
  created_by: string;
}

export type Severity = "minor" | "major" | "critical";

export interface AlertRule {
  id: number;
  name: string;
  kind: "metric" | "check" | "agent_offline";
  server: { id: number; name: string | null } | null;
  metric: "cpu" | "memory" | "disk" | "swap" | "load1" | null;
  op: ">" | "<" | null;
  threshold: number | null;
  for_secs: number;
  check: { id: number; name: string | null } | null;
  severity: Severity;
  open_incident: boolean;
  enabled: boolean;
  firing: number;
  channels: number[];
}

export interface Alert {
  id: number;
  rule: { id: number; name: string };
  subject: string;
  server_id: number | null;
  severity: Severity;
  status: "firing" | "resolved";
  message: string;
  value: number | null;
  started_at: string;
  resolved_at: string | null;
  incident_id: number | null;
}

export interface Incident {
  id: number;
  title: string;
  severity: Severity;
  status: "open" | "acknowledged" | "resolved";
  summary: string;
  opened_by: string;
  created_at: string;
  acknowledged_at: string | null;
  acknowledged_by: string | null;
  resolved_at: string | null;
  resolved_by: string | null;
  timeline?: { at: string; actor: string | null; kind: string; message: string; ref_id: number | null }[];
  resources?: { id: number; name: string; kind: string }[];
  alerts?: { id: number; rule: string; subject: string; status: string; message: string }[];
  executions?: { id: number; server: string; summary: string; status: ExecStatus }[];
  runs?: { id: number; procedure: string; version: number; status: RunStatus }[];
}

export interface Resource {
  id: number;
  name: string;
  kind: "application" | "database" | "cache" | "worker" | "external" | "service";
  server: { id: number; name: string | null } | null;
  unit: string | null;
  description: string;
  dependents: number;
  depends_on: { id: number; name: string; source: string; note: string }[];
  /** Its own health, or "degraded" because something it depends on is (3.0). */
  health: { status: "healthy" | "degraded" | "down" | "unknown"; reason: string } | null;
}

// ------------------------------------------------------------------------------------------------ 3.0

export type ChannelKind = "webhook" | "slack" | "discord" | "ntfy";

export interface Channel {
  id: number;
  name: string;
  kind: ChannelKind;
  /** scheme://host/… — the full URL is a secret and is never sent back. */
  url_hint: string;
  min_severity: Severity;
  enabled: boolean;
  created_by: string;
  created_at: string;
  rules: number;
  last_sent_at: string | null;
  failed_last_day: number;
}

export interface Notification {
  id: number;
  channel: string;
  alert_id: number | null;
  event: "firing" | "resolved" | "test";
  status: "pending" | "sent" | "failed";
  attempts: number;
  error: string | null;
  created_at: string;
  sent_at: string | null;
}

export interface Maintenance {
  id: number;
  name: string;
  server: { id: number; name: string | null } | null;
  group: { id: number; name: string | null } | null;
  starts_at: string;
  ends_at: string;
  block_automation: boolean;
  reason: string;
  created_by: string;
  state: "scheduled" | "active" | "ended";
}

export interface Report {
  from: string;
  to: string;
  days: number;
  availability: { check: { id: number; name: string }; samples: number; ok: number; percent: number | null }[];
  executions: { total: number; by_status: Record<string, number>; by_class: Record<string, number> };
  runs: { total: number; by_status: Record<string, number> };
  incidents: { opened: number; resolved: number; mtta_secs: number | null; mttr_secs: number | null };
}
