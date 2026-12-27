import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, get, onAuthProblem, post, setCsrf } from "./api";

function reply(status: number, body?: unknown) {
  return vi.fn(async () => new Response(body === undefined ? null : JSON.stringify(body), { status }));
}

afterEach(() => {
  vi.unstubAllGlobals();
  setCsrf(null);
});

describe("api", () => {
  it("sends the CSRF token on unsafe methods only", async () => {
    const f = reply(200, { ok: true });
    vi.stubGlobal("fetch", f);
    setCsrf("tok");
    await get("/x");
    await post("/y", { a: 1 });
    const headers = (i: number) => (f.mock.calls[i] as unknown as [string, RequestInit])[1].headers as Record<string, string>;
    expect(headers(0)["X-CSRF-Token"]).toBeUndefined();
    expect(headers(1)["X-CSRF-Token"]).toBe("tok");
    expect((f.mock.calls[1] as unknown as [string])[0]).toBe("/api/v1/y");
  });

  it("turns the error envelope into an ApiError", async () => {
    vi.stubGlobal("fetch", reply(412, { error: { code: "confirmation_required", message: "type the name" } }));
    const e = await get("/m").catch((x: unknown) => x);
    expect(e).toBeInstanceOf(ApiError);
    expect((e as ApiError).status).toBe(412);
    expect((e as ApiError).code).toBe("confirmation_required");
  });

  it("reports a lost session to listeners, but not a failed sign-in", async () => {
    const seen: string[] = [];
    const off = onAuthProblem((e) => seen.push(e.code));
    vi.stubGlobal("fetch", reply(401, { error: { code: "unauthorized", message: "sign in first" } }));
    await get("/servers").catch(() => {});
    await post("/auth/login", {}).catch(() => {});
    off();
    await get("/servers").catch(() => {});
    expect(seen).toEqual(["unauthorized"]);
  });

  it("maps a network failure to a readable error", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => Promise.reject(new TypeError("Failed to fetch"))));
    const e = (await get("/x").catch((x: unknown) => x)) as ApiError;
    expect(e.code).toBe("network");
  });
});
