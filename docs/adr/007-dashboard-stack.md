# ADR-007: Dashboard — React, Vite, Tailwind, served by the control plane

- Status: accepted (2026-12-27)

**Decision.** A single-page app (React 19, TypeScript, Vite, Tailwind 4, TanStack Query, React Router), the same
stack as the Weftcheck dashboard, built to static files and served by `opspilot-server` with a strict CSP. Charts
are small hand-written SVG components (no chart library).

**Why.** The API is the product boundary; the CLI and dashboard use the same API. One process to deploy.
Server-rendered HTML was considered: simpler, but live status (executions, heartbeats) and dense operational views
are better served by a client that polls the JSON API.

**Revisit when** the bundle exceeds 500 KB gzip or accessibility checks show systematic problems.
