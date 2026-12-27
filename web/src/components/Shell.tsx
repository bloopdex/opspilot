import { useState } from "react";
import { Navigate, NavLink, Outlet, useLocation } from "react-router";
import { Activity, Bell, Boxes, ChartColumn, Construction, LayoutDashboard, Megaphone, LogOut, Menu, Moon, Radar, ScrollText, Server, Settings, ShieldCheck, Siren, SquareTerminal, Sun, UserRound, Users, Workflow, X, Zap } from "lucide-react";
import { useAuth } from "../lib/auth";
import { currentTheme, setTheme, type Theme } from "../lib/theme";
import type { Role } from "../lib/api";

const NAV: { to: string; label: string; Icon: typeof Server; role: Role; end?: boolean }[] = [
  { to: "/", label: "Overview", Icon: LayoutDashboard, role: "viewer", end: true },
  { to: "/servers", label: "Servers", Icon: Server, role: "viewer" },
  { to: "/executions", label: "Executions", Icon: SquareTerminal, role: "viewer" },
  { to: "/procedures", label: "Procedures", Icon: Workflow, role: "viewer" },
  { to: "/approvals", label: "Approvals", Icon: ShieldCheck, role: "viewer" },
  { to: "/incidents", label: "Incidents", Icon: Siren, role: "viewer" },
  { to: "/alerts", label: "Alerts", Icon: Bell, role: "viewer" },
  { to: "/checks", label: "Checks", Icon: Activity, role: "viewer" },
  { to: "/resources", label: "Resources", Icon: Boxes, role: "viewer" },
  { to: "/maintenance", label: "Maintenance", Icon: Construction, role: "viewer" },
  { to: "/reports", label: "Reports", Icon: ChartColumn, role: "viewer" },
];
const ADMIN: typeof NAV = [
  { to: "/automations", label: "Automations", Icon: Zap, role: "admin" },
  { to: "/channels", label: "Channels", Icon: Megaphone, role: "admin" },
  { to: "/users", label: "Users", Icon: Users, role: "admin" },
  { to: "/audit", label: "Audit log", Icon: ScrollText, role: "admin" },
  { to: "/settings", label: "Settings", Icon: Settings, role: "admin" },
];

function NavItems({ items, onNavigate }: { items: typeof NAV; onNavigate: () => void }) {
  return (
    <ul className="space-y-0.5">
      {items.map(({ to, label, Icon, end }) => (
        <li key={to}>
          <NavLink
            to={to}
            end={end}
            onClick={onNavigate}
            className={({ isActive }) =>
              `flex items-center gap-2.5 rounded-md px-2.5 py-1.5 text-sm font-medium ${
                isActive ? "bg-accent-soft text-accent" : "text-fg hover:bg-surface-2"
              }`
            }
          >
            <Icon size={17} aria-hidden />
            {label}
          </NavLink>
        </li>
      ))}
    </ul>
  );
}

export function Shell() {
  const { me, loading, can, signOut } = useAuth();
  const loc = useLocation();
  const [open, setOpen] = useState(false);
  const [theme, setT] = useState<Theme>(currentTheme());
  // Close the mobile drawer when the page changes (state from the previous render, not an effect).
  const [path, setPath] = useState(loc.pathname);
  if (path !== loc.pathname) {
    setPath(loc.pathname);
    setOpen(false);
  }

  if (loading) return null;
  if (!me) return <Navigate to={`/login?next=${encodeURIComponent(loc.pathname)}`} replace />;
  if (me.user.must_change_password && loc.pathname !== "/account") return <Navigate to="/account?required=1" replace />;

  const toggleTheme = () => {
    const t = theme === "dark" ? "light" : "dark";
    setTheme(t);
    setT(t);
  };

  const sidebar = (
    <nav aria-label="Main" className="flex h-full flex-col gap-4 p-3">
      <div className="flex items-center gap-2 px-2 py-1">
        <Radar size={22} className="text-accent" aria-hidden />
        <span className="text-base font-bold tracking-tight">OpsPilot</span>
      </div>
      <NavItems items={NAV} onNavigate={() => setOpen(false)} />
      {can("admin") && (
        <div>
          <p className="mb-1 px-2.5 text-xs font-semibold uppercase tracking-wider text-muted">Administration</p>
          <NavItems items={ADMIN} onNavigate={() => setOpen(false)} />
        </div>
      )}
      <div className="mt-auto space-y-1 border-t border-border pt-3">
        <NavLink to="/account" className="flex items-center gap-2.5 rounded-md px-2.5 py-1.5 text-sm hover:bg-surface-2">
          <UserRound size={17} aria-hidden />
          <span className="min-w-0 truncate">
            {me.user.username} <span className="text-muted">· {me.user.role}</span>
          </span>
        </NavLink>
        <button type="button" onClick={toggleTheme} className="flex w-full items-center gap-2.5 rounded-md px-2.5 py-1.5 text-sm hover:bg-surface-2" aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}>
          {theme === "dark" ? <Sun size={17} aria-hidden /> : <Moon size={17} aria-hidden />}
          {theme === "dark" ? "Light theme" : "Dark theme"}
        </button>
        <button type="button" onClick={() => void signOut()} className="flex w-full items-center gap-2.5 rounded-md px-2.5 py-1.5 text-sm hover:bg-surface-2">
          <LogOut size={17} aria-hidden />
          Sign out
        </button>
      </div>
    </nav>
  );

  return (
    <div className="min-h-screen lg:grid lg:grid-cols-[15rem_1fr]">
      <a href="#main" className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-50 focus:rounded focus:bg-surface focus:px-3 focus:py-2">
        Skip to content
      </a>
      <aside className="sticky top-0 hidden h-screen border-r border-border bg-surface lg:block">{sidebar}</aside>
      <header className="sticky top-0 z-30 flex items-center gap-3 border-b border-border bg-surface px-4 py-2 lg:hidden">
        <button type="button" className="btn btn-ghost btn-sm" onClick={() => setOpen(true)} aria-label="Open navigation" aria-expanded={open}>
          <Menu size={20} aria-hidden />
        </button>
        <span className="font-bold">OpsPilot</span>
      </header>
      {open && (
        <div className="fixed inset-0 z-40 lg:hidden">
          <button type="button" className="absolute inset-0 bg-black/50" aria-label="Close navigation" onClick={() => setOpen(false)} />
          <aside className="absolute inset-y-0 left-0 w-72 max-w-[85vw] overflow-y-auto bg-surface shadow-xl">
            <button type="button" className="btn btn-ghost btn-sm absolute right-2 top-2" onClick={() => setOpen(false)} aria-label="Close navigation">
              <X size={18} aria-hidden />
            </button>
            {sidebar}
          </aside>
        </div>
      )}
      <main id="main" tabIndex={-1} className="min-w-0 px-4 py-6 sm:px-6 lg:px-8">
        <div className="mx-auto max-w-7xl">
          <Outlet />
        </div>
      </main>
    </div>
  );
}
