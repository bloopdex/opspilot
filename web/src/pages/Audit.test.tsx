import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { AuditVerify } from "./Admin";
import type { AuditVerification } from "../lib/api";

const HEAD = "a".repeat(64);
const base: AuditVerification = {
  intact: true,
  records: 42,
  last_id: 42,
  head: HEAD,
  anchor: `42:${HEAD}`,
  anchor_matches: null,
  anchor_status: null,
  broken_at: null,
  reason: null,
  verified_at: "2026-12-27T12:00:00Z",
};
const record = { id: 7, at: "2026-12-26T10:00:00Z", actor: "mallory", action: "user_update", target: "user bob", outcome: "ok", ip: null, detail: null };

/** `verify`: the answer to GET /audit/verify (a status other than 200 is an error body). */
function mock(verify: { status: number; body: unknown }, lastVerify: unknown[] = []) {
  const urls: string[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string) => {
      urls.push(url);
      if (url.startsWith("/api/v1/audit/verify")) return new Response(JSON.stringify(verify.body), { status: verify.status });
      if (url.includes("action=audit_verify")) return new Response(JSON.stringify({ items: lastVerify, next_cursor: null }), { status: 200 });
      if (url.includes("cursor=8")) return new Response(JSON.stringify({ items: [record], next_cursor: null }), { status: 200 });
      return new Response(JSON.stringify({ items: [], next_cursor: null }), { status: 200 });
    }),
  );
  return urls;
}

function wrap() {
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <AuditVerify />
    </QueryClientProvider>,
  );
}

const verifyWith = (anchor?: string) => {
  if (anchor !== undefined) fireEvent.change(screen.getByLabelText("Anchor (optional)"), { target: { value: anchor } });
  fireEvent.click(screen.getByRole("button", { name: /Verify/ }));
};

afterEach(() => vi.unstubAllGlobals());

describe("AuditVerify", () => {
  it("reports an intact chain with its anchor and the last verification", async () => {
    mock({ status: 200, body: base }, [{ ...record, id: 43, actor: "admin", action: "audit_verify", detail: "42 record(s)" }]);
    wrap();
    expect(await screen.findByText(/Last verification/)).toHaveTextContent("by admin, intact");
    verifyWith();
    expect(await screen.findByText("Intact: 42 records verified")).toBeTruthy();
    expect(screen.getByText(`42:${HEAD}`)).toBeTruthy();
  });

  it("names the record the chain breaks at and shows it", async () => {
    mock({ status: 200, body: { ...base, intact: false, broken_at: 7, reason: "the record does not match its hash" } });
    wrap();
    verifyWith();
    expect(await screen.findByText("Broken at record #7")).toBeTruthy();
    expect(await screen.findByText("mallory")).toBeTruthy();
    expect(screen.queryByText(/Intact/)).toBeNull();
  });

  it("tells a missing anchor record from a rewritten one", async () => {
    const urls = mock({ status: 200, body: { ...base, intact: false, anchor_matches: false, anchor_status: "missing" } });
    wrap();
    verifyWith(`50:${HEAD}`);
    expect(await screen.findByText("The anchor's record #50 is gone")).toBeTruthy();
    expect(urls).toContain(`/api/v1/audit/verify?anchor=50%3A${HEAD}`);
    vi.unstubAllGlobals();
    mock({ status: 200, body: { ...base, intact: false, anchor_matches: false, anchor_status: "differs" } });
    verifyWith();
    expect(await screen.findByText("The anchor does not match record #50")).toBeTruthy();
  });

  it("never shows a result when the verification could not run", async () => {
    mock({ status: 409, body: { error: { code: "conflict", message: "a verification is already running" } } });
    wrap();
    verifyWith();
    expect(await screen.findByText("The verification could not be completed")).toBeTruthy();
    expect(screen.getByRole("alert")).toHaveTextContent("a verification is already running");
    expect(screen.queryByText(/Intact|Broken/)).toBeNull();
  });

  it("refuses a malformed anchor before asking the server", async () => {
    const urls = mock({ status: 200, body: base });
    wrap();
    fireEvent.change(screen.getByLabelText("Anchor (optional)"), { target: { value: "12:abc" } });
    expect(screen.getByRole("button", { name: /Verify/ })).toBeDisabled();
    expect(screen.getByText(/64 hex digits/)).toBeTruthy();
    await waitFor(() => expect(urls.some((u) => u.includes("action=audit_verify"))).toBe(true));
    expect(urls.some((u) => u.startsWith("/api/v1/audit/verify"))).toBe(false);
  });
});
