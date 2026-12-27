import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, Route, Routes, useLocation } from "react-router";
import { buildParams, RunAction } from "./Executions";
import type { Action, Server } from "../lib/api";

HTMLDialogElement.prototype.showModal = function () {
  this.open = true;
};
HTMLDialogElement.prototype.close = function () {
  this.open = false;
};

const CATALOG: Action[] = [
  { name: "system.info", class: "observe", summary: "info", timeout_secs: 15, params: [] },
  { name: "service.restart", class: "disruptive", summary: "restart", timeout_secs: 90, params: [{ name: "unit", required: true, help: "", kind: { type: "unit" } }] },
  { name: "service.start", class: "operate", summary: "start", timeout_secs: 60, params: [{ name: "unit", required: true, help: "", kind: { type: "unit" } }] },
  {
    name: "logs.tail",
    class: "observe",
    summary: "tail",
    timeout_secs: 20,
    params: [
      { name: "source", required: true, help: "", kind: { type: "name" } },
      { name: "lines", required: false, help: "", kind: { type: "integer", min: 1, max: 2000 } },
    ],
  },
];

const server = {
  id: 7,
  name: "web-01",
  agent: { status: "online" },
  capabilities: { execution_enabled: true, classes: ["observe", "disruptive"], actions: ["system.info", "service.restart"], services: ["nginx.service"], logs: [], commands: [] },
} as unknown as Server;

function mount() {
  const calls: { url: string; body: unknown }[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: RequestInit) => {
      if (url.endsWith("/actions")) return new Response(JSON.stringify({ items: CATALOG }), { status: 200 });
      calls.push({ url, body: JSON.parse(String(init?.body)) });
      return new Response(JSON.stringify({ id: 99 }), { status: 201 });
    }),
  );
  render(
    <QueryClientProvider client={new QueryClient()}>
      <MemoryRouter>
        <RunAction server={server} />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  return calls;
}

afterEach(() => vi.unstubAllGlobals());

describe("RunAction", () => {
  it("offers only what the agent advertises", async () => {
    mount();
    const select = await screen.findByLabelText("Action");
    await waitFor(() => expect(select.querySelectorAll("option")).toHaveLength(3));
    expect(screen.queryByRole("option", { name: /service.start/ })).toBeNull();
    expect(screen.queryByRole("option", { name: /logs.tail/ })).toBeNull();
  });

  it("does not send a disruptive request until the server name is typed", async () => {
    const calls = mount();
    const select = await screen.findByLabelText("Action");
    await waitFor(() => expect(select.querySelectorAll("option")).toHaveLength(3));
    fireEvent.change(select, { target: { value: "service.restart" } });
    fireEvent.change(screen.getByLabelText("unit"), { target: { value: "nginx.service" } });
    fireEvent.click(screen.getByRole("button", { name: "Review…" }));
    const go = screen.getByRole("button", { name: "Request execution" });
    expect(go).toBeDisabled();
    expect(calls).toHaveLength(0);
    fireEvent.change(screen.getByLabelText("Type web-01 to confirm"), { target: { value: "web-01" } });
    fireEvent.click(go);
    await waitFor(() => expect(calls).toHaveLength(1));
    expect(calls[0]!.body).toMatchObject({ server_id: 7, action: "service.restart", params: { unit: "nginx.service" }, confirm: "web-01" });
  });
});

describe("RunAction with an approval policy", () => {
  it("sends the user to Approvals when the request is held, not to an execution", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        if (url.endsWith("/actions")) return new Response(JSON.stringify({ items: CATALOG }), { status: 200 });
        return new Response(JSON.stringify({ approval: { id: 5, status: "pending" } }), { status: 202 });
      }),
    );
    function Where() {
      const l = useLocation();
      return <p>at {l.pathname + l.search}</p>;
    }
    render(
      <QueryClientProvider client={new QueryClient()}>
        <MemoryRouter initialEntries={["/servers/7"]}>
          <Routes>
            <Route path="/servers/7" element={<RunAction server={server} />} />
            <Route path="*" element={<Where />} />
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );
    const select = await screen.findByLabelText("Action");
    await waitFor(() => expect(select.querySelectorAll("option")).toHaveLength(3));
    fireEvent.change(select, { target: { value: "system.info" } });
    fireEvent.click(screen.getByRole("button", { name: "Run" }));
    expect(await screen.findByText("at /approvals?held=5")).toBeTruthy();
  });
});

describe("buildParams", () => {
  it("sends integers as numbers and leaves out empty optionals", () => {
    const tail = CATALOG[3]!;
    expect(buildParams(tail, { source: "app", lines: "50" }, {})).toEqual({ source: "app", lines: 50 });
    expect(buildParams(tail, { source: "app", lines: "" }, {})).toEqual({ source: "app" });
  });
});
