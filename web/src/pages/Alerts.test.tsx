import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router";
import { RuleEditor } from "./Alerts";
import { Reports } from "./Reports";
import type { AlertRule } from "../lib/api";

HTMLDialogElement.prototype.showModal = function () {
  this.open = true;
};
HTMLDialogElement.prototype.close = function () {
  this.open = false;
};

const rule: AlertRule = {
  id: 3,
  name: "cpu-high",
  kind: "metric",
  server: null,
  metric: "cpu",
  op: ">",
  threshold: 90,
  for_secs: 300,
  check: null,
  severity: "major",
  open_incident: false,
  enabled: true,
  firing: 0,
  channels: [2],
};

const LISTS: Record<string, unknown> = {
  "/api/v1/servers": { items: [] },
  "/api/v1/checks": { items: [] },
  "/api/v1/channels": {
    items: [
      { id: 1, name: "slack-ops", kind: "slack", url_hint: "https://hooks.slack.com/…", min_severity: "minor", enabled: true },
      { id: 2, name: "pager", kind: "ntfy", url_hint: "https://ntfy.sh/…", min_severity: "critical", enabled: true },
    ],
  },
};

function mock() {
  const calls: { method: string; url: string; body: unknown }[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: RequestInit) => {
      const method = init?.method ?? "GET";
      if (method === "GET") return new Response(JSON.stringify(LISTS[url] ?? {}), { status: 200 });
      calls.push({ method, url, body: JSON.parse(String(init?.body)) });
      return new Response(JSON.stringify(rule), { status: 200 });
    }),
  );
  return calls;
}

function wrap(ui: React.ReactNode) {
  render(
    <QueryClientProvider client={new QueryClient()}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

afterEach(() => vi.unstubAllGlobals());

describe("RuleEditor", () => {
  it("always sends the rule's channels, so saving never drops them", async () => {
    const calls = mock();
    wrap(<RuleEditor rule={rule} onClose={() => {}} />);
    const pager = await screen.findByRole("checkbox", { name: /pager/ });
    expect(pager).toBeChecked();
    expect(screen.getByRole("checkbox", { name: /slack-ops/ })).not.toBeChecked();
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(calls).toHaveLength(1));
    expect(calls[0]).toMatchObject({ method: "PUT", url: "/api/v1/alert-rules/3", body: { channels: [2] } });
  });

  it("sends a channel change", async () => {
    const calls = mock();
    wrap(<RuleEditor rule={rule} onClose={() => {}} />);
    fireEvent.click(await screen.findByRole("checkbox", { name: /pager/ }));
    fireEvent.click(screen.getByRole("checkbox", { name: /slack-ops/ }));
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(calls).toHaveLength(1));
    expect(calls[0]!.body).toMatchObject({ channels: [1] });
  });
});

describe("Reports", () => {
  it("shows the period's numbers and links the same period as CSV", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        new Response(
          JSON.stringify({
            from: "2026-12-20T00:00:00Z",
            to: "2026-12-27T00:00:00Z",
            days: 7,
            availability: [{ check: { id: 1, name: "web" }, samples: 0, ok: 0, percent: null }],
            executions: { total: 3, by_status: { succeeded: 2, failed: 1 }, by_class: { observe: 3 } },
            runs: { total: 0, by_status: {} },
            incidents: { opened: 1, resolved: 1, mtta_secs: 120, mttr_secs: 5400 },
          }),
          { status: 200 },
        ),
      ),
    );
    wrap(<Reports />);
    expect(await screen.findByText("no data")).toBeTruthy();
    expect(screen.getByText("1.5 h")).toBeTruthy();
    expect(screen.getByRole("link", { name: /CSV/ })).toHaveAttribute("href", "/api/v1/reports?days=7&format=csv");
  });
});
