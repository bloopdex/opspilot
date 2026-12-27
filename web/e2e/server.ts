// Starts a real opspilot-server (release or debug binary from cargo) on a fresh data directory and reads the
// one-time setup token from its output. Nothing is mocked; the spec starts a real agent too.
import { spawn, type ChildProcess } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

export const PORT = Number(process.env.OPSPILOT_E2E_PORT ?? 18080);
const root = resolve(import.meta.dirname, "..", "..");
const STATE = join(import.meta.dirname, ".state.json");

export function binary(name: string): string {
  const exe = process.platform === "win32" ? ".exe" : "";
  for (const profile of ["release", "debug"]) {
    const p = join(root, "target", profile, `${name}${exe}`);
    if (existsSync(p)) return p;
  }
  throw new Error(`build first: cargo build --workspace (${name} not found)`);
}

let child: ChildProcess | undefined;

export default async function globalSetup() {
  const data = mkdtempSync(join(tmpdir(), "opspilot-e2e-"));
  child = spawn(binary("opspilot-server"), ["serve", "--bind", `127.0.0.1:${PORT}`, "--data-dir", join(data, "cp"), "--web-dir", join(root, "web", "dist")], {
    stdio: ["ignore", "pipe", "pipe"],
  });
  const token = await new Promise<string>((ok, fail) => {
    let out = "";
    const timer = setTimeout(() => fail(new Error(`no setup token within 30 s:\n${out}`)), 30_000);
    const read = (b: Buffer) => {
      out += b.toString();
      const m = /^\s*([0-9a-f]{64})\s*$/m.exec(out);
      if (m?.[1] && out.includes("listening on")) {
        clearTimeout(timer);
        ok(m[1]);
      }
    };
    child!.stderr!.on("data", read);
    child!.stdout!.on("data", read);
    child!.on("exit", (code) => fail(new Error(`server exited with ${code}:\n${out}`)));
  });
  writeFileSync(STATE, JSON.stringify({ token, data }));
  return async () => {
    child?.kill();
    await new Promise((r) => setTimeout(r, 500));
    rmSync(data, { recursive: true, force: true });
    rmSync(STATE, { force: true });
  };
}

export function state(): { token: string; data: string } {
  return JSON.parse(readFileSync(STATE, "utf8")) as { token: string; data: string };
}
