import { createContext, useCallback, useContext, useEffect, useMemo, type ReactNode } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "react-router";
import { ApiError, get, onAuthProblem, post, setCsrf, type Me, type Role } from "./api";

interface AuthState {
  me: Me | null;
  loading: boolean;
  /** UI convenience only: every action is authorized again by the server. */
  can: (r: Role) => boolean;
  signedIn: (m: Me) => void;
  signOut: () => Promise<void>;
}

const Ctx = createContext<AuthState | null>(null);
const rank: Record<Role, number> = { viewer: 0, operator: 1, admin: 2 };

export function AuthProvider({ children }: { children: ReactNode }) {
  const qc = useQueryClient();
  const nav = useNavigate();
  const q = useQuery({
    queryKey: ["me"],
    queryFn: async () => {
      try {
        return await get<Me>("/auth/me");
      } catch (e) {
        if (e instanceof ApiError && (e.status === 401 || e.code === "password_change_required")) return null;
        throw e;
      }
    },
    staleTime: 60_000,
    retry: false,
  });
  const me = q.data ?? null;
  useEffect(() => setCsrf(me?.csrf_token ?? null), [me]);

  useEffect(
    () =>
      onAuthProblem((e) => {
        if (e.code === "password_change_required") {
          nav("/account?required=1");
          return;
        }
        qc.setQueryData(["me"], null);
        if (!["/login", "/setup"].includes(window.location.pathname)) {
          nav(`/login?next=${encodeURIComponent(window.location.pathname)}`, { replace: true });
        }
      }),
    [nav, qc],
  );

  const signedIn = useCallback(
    (m: Me) => {
      setCsrf(m.csrf_token);
      qc.clear();
      qc.setQueryData(["me"], m);
    },
    [qc],
  );

  const signOut = useCallback(async () => {
    try {
      await post("/auth/logout");
    } finally {
      setCsrf(null);
      qc.clear();
      qc.setQueryData(["me"], null);
      nav("/login", { replace: true });
    }
  }, [nav, qc]);

  const value = useMemo<AuthState>(
    () => ({ me, loading: q.isLoading, can: (r) => !!me && rank[me.user.role] >= rank[r], signedIn, signOut }),
    [me, q.isLoading, signedIn, signOut],
  );
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useAuth(): AuthState {
  const c = useContext(Ctx);
  if (!c) throw new Error("useAuth outside AuthProvider");
  return c;
}
