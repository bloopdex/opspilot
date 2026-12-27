import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { Navigate, useNavigate, useSearchParams } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { Radar, Loader2 } from "lucide-react";
import { ApiError, get, post, type Me } from "../lib/api";
import { useAuth } from "../lib/auth";
import { ErrorNote, Field } from "../components/ui";

function Frame({ title, subtitle, children }: { title: string; subtitle: ReactNode; children: ReactNode }) {
  return (
    <main className="flex min-h-screen items-center justify-center px-4 py-10">
      <div className="w-full max-w-sm">
        <div className="mb-6 flex items-center justify-center gap-2">
          <Radar size={28} className="text-accent" aria-hidden />
          <span className="text-xl font-bold tracking-tight">OpsPilot</span>
        </div>
        <div className="card p-6">
          <h1 className="text-xl">{title}</h1>
          <p className="mb-5 mt-1 text-sm text-muted">{subtitle}</p>
          {children}
        </div>
      </div>
    </main>
  );
}

/** Only a same-site path: browsers read "//x" and "/\\x" as another host. */
export function nextPath(p: string | null): string {
  return p && /^\/(?![/\\])/.test(p) && !p.includes("\\") && ![...p].some((c) => c < " ") ? p : "/";
}

export function Login() {
  const { me, signedIn } = useAuth();
  const [params] = useSearchParams();
  const nav = useNavigate();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const setup = useQuery({ queryKey: ["setup"], queryFn: () => get<{ needed: boolean }>("/setup") });
  useEffect(() => {
    document.title = "Sign in · OpsPilot";
  }, []);

  if (setup.data?.needed) return <Navigate to="/setup" replace />;
  if (me) return <Navigate to={nextPath(params.get("next"))} replace />;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const m = await post<Me>("/auth/login", { username, password });
      signedIn(m);
      nav(m.user.must_change_password ? "/account?required=1" : nextPath(params.get("next")), { replace: true });
    } catch (err) {
      setError(err as ApiError);
      setPassword("");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Frame title="Sign in" subtitle="Safe, explainable server operations.">
      <form onSubmit={submit} className="space-y-4" noValidate>
        <Field label="Username">
          {(id) => <input id={id} className="input" value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" required />}
        </Field>
        <Field label="Password">
          {(id) => <input id={id} className="input" type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required />}
        </Field>
        <ErrorNote error={error} />
        <button type="submit" className="btn btn-primary w-full" disabled={busy || !username || !password}>
          {busy && <Loader2 size={15} className="animate-spin" aria-hidden />}
          Sign in
        </button>
        <p className="text-xs text-muted">
          Forgotten password? An administrator can reset it, or run <code>opspilot-server reset-password</code> on the server.
        </p>
      </form>
    </Frame>
  );
}

export function Setup() {
  const { signedIn } = useAuth();
  const nav = useNavigate();
  const [token, setToken] = useState("");
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const setup = useQuery({ queryKey: ["setup"], queryFn: () => get<{ needed: boolean }>("/setup") });
  useEffect(() => {
    document.title = "Set up · OpsPilot";
  }, []);

  if (setup.data && !setup.data.needed) return <Navigate to="/login" replace />;
  const mismatch = confirm.length > 0 && confirm !== password;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (mismatch) return;
    setBusy(true);
    setError(null);
    try {
      const m = await post<Me>("/setup", { token: token.trim(), username, password });
      signedIn(m);
      nav("/", { replace: true });
    } catch (err) {
      setError(err as ApiError);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Frame title="Set up OpsPilot" subtitle="Create the first administrator. The setup token is printed in the server's output when it starts.">
      <form onSubmit={submit} className="space-y-4">
        <Field label="Setup token">
          {(id) => <input id={id} className="input font-mono" value={token} onChange={(e) => setToken(e.target.value)} autoComplete="off" spellCheck={false} required />}
        </Field>
        <Field label="Administrator username">
          {(id) => <input id={id} className="input" value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" required />}
        </Field>
        <Field label="Password" hint="At least 12 characters.">
          {(id, d) => <input id={id} aria-describedby={d} className="input" type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" minLength={12} required />}
        </Field>
        <Field label="Repeat password" error={mismatch ? "The passwords differ." : null}>
          {(id, d) => <input id={id} aria-describedby={d} aria-invalid={mismatch} className="input" type="password" value={confirm} onChange={(e) => setConfirm(e.target.value)} autoComplete="new-password" required />}
        </Field>
        <ErrorNote error={error} />
        <button type="submit" className="btn btn-primary w-full" disabled={busy || !token || password.length < 12 || confirm !== password}>
          {busy && <Loader2 size={15} className="animate-spin" aria-hidden />}
          Create administrator
        </button>
      </form>
    </Frame>
  );
}
