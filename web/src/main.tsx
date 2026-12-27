import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Route, Routes } from "react-router";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import "./index.css";
import { ApiError } from "./lib/api";
import { AuthProvider } from "./lib/auth";
import { Shell } from "./components/Shell";
import { Login, Setup } from "./pages/Access";
import { Account } from "./pages/Account";
import { Overview } from "./pages/Overview";
import { ServerDetail, Servers } from "./pages/Servers";
import { ExecutionDetail, Executions } from "./pages/Executions";
import { CheckDetail, Checks } from "./pages/Checks";
import { Audit, Settings, Users } from "./pages/Admin";
import { NotFound } from "./pages/NotFound";

const qc = new QueryClient({
  defaultOptions: {
    queries: {
      // Client errors (4xx) are answers, not glitches: do not retry them.
      retry: (n, e) => !(e instanceof ApiError && e.status >= 400 && e.status < 500) && n < 2,
      staleTime: 5_000,
    },
  },
});

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <QueryClientProvider client={qc}>
      <BrowserRouter>
        <AuthProvider>
          <Routes>
            <Route path="/login" element={<Login />} />
            <Route path="/setup" element={<Setup />} />
            <Route element={<Shell />}>
              <Route index element={<Overview />} />
              <Route path="servers" element={<Servers />} />
              <Route path="servers/:id" element={<ServerDetail />} />
              <Route path="executions" element={<Executions />} />
              <Route path="executions/:id" element={<ExecutionDetail />} />
              <Route path="checks" element={<Checks />} />
              <Route path="checks/:id" element={<CheckDetail />} />
              <Route path="users" element={<Users />} />
              <Route path="audit" element={<Audit />} />
              <Route path="settings" element={<Settings />} />
              <Route path="account" element={<Account />} />
              <Route path="*" element={<NotFound />} />
            </Route>
          </Routes>
        </AuthProvider>
      </BrowserRouter>
    </QueryClientProvider>
  </StrictMode>,
);
