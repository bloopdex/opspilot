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
}
