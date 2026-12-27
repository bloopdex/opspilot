// The dashboard end to end, in a real browser against a real control plane and a real agent process: setup,
// adding a server, enrollment from the dashboard, live metrics, observe actions with their output, a refused
// action, the emergency stop, a check, a procedure run, an alert that opens an incident, an API token and revocation (the agent exits with code 3). Every page is
// scanned with axe (WCAG 2.1 AA) in the light and dark themes.
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { expect, test, type Page } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import { binary, PORT, state } from "./server";

const ADMIN = { user: "admin", pass: "correct-horse-battery-1" };
const BASE = `http://127.0.0.1:${PORT}`;

test.describe.configure({ mode: "serial" });

async function axe(page: Page, what: string) {
  // No colour transitions while the theme flips: axe must measure final colours, not a 120 ms blend.
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.waitForLoadState("networkidle");
  for (const theme of ["light", "dark"]) {
    await page.evaluate((t) => document.documentElement.setAttribute("data-theme", t), theme);
    const r = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
    const found = r.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(" ")).join(", ")}`);
    expect(found, `axe on ${what} (${theme})`).toEqual([]);
  }
}

let agent: ChildProcess | undefined;
test.afterAll(() => agent?.kill());

test("an administrator enrolls a server and operates it from the dashboard", async ({ page }) => {
  // ---- first start: the setup token from the server's output creates the administrator
  await page.goto("/");
  await expect(page).toHaveURL(/\/setup$/);
  await axe(page, "setup");
  await page.getByLabel("Setup token").fill(state().token);
  await page.getByLabel("Administrator username").fill(ADMIN.user);
  await page.getByLabel("Password", { exact: true }).fill(ADMIN.pass);
  await page.getByLabel("Repeat password").fill(ADMIN.pass);
  await page.getByRole("button", { name: "Create administrator" }).click();
  await expect(page.getByRole("heading", { name: "Overview", level: 1 })).toBeVisible();
  await expect(page.getByText("Nothing here yet")).toBeVisible();
  await axe(page, "empty overview");

  // ---- add a server and get its one-time enrollment command
  await page.goto("/servers");
  await page.getByRole("button", { name: "Add server" }).click();
  const dialog = page.getByRole("dialog", { name: "Add server" });
  await dialog.getByLabel("Name").fill("local-1");
  await dialog.getByRole("button", { name: "Add server" }).click();
  await expect(page.getByRole("heading", { name: "local-1", level: 1 })).toBeVisible();
  await expect(page.getByText("No agent", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Enroll agent" }).click();
  const command = await page.getByRole("dialog", { name: "Enroll the agent" }).locator("pre").innerText();
  const token = /--token (ope_[0-9a-f]+)/.exec(command)?.[1];
  expect(token, command).toBeTruthy();
  expect(command).toContain(`--url ${BASE}`);
  await page.getByRole("button", { name: "Close dialog" }).click();

  // ---- a real agent with a local policy: one log file, one named command, observe and operate only
  const dir = join(state().data, "agent");
  mkdirSync(dir, { recursive: true });
  const log = join(dir, "app.log");
  writeFileSync(log, "boot\nready\nrequest served\n");
  const policy = join(dir, "agent.toml");
  writeFileSync(policy, `[execution]\nallow = ["observe", "operate"]\n\n[[logs]]\nname = "app"\nfile = ${JSON.stringify(log)}\n\n[[commands]]\nname = "git-version"\nargv = ["git", "--version"]\nclass = "observe"\n`);
  const st = join(dir, "state");
  const enrolled = spawnSync(binary("opspilot-agent"), ["enroll", "--url", BASE, "--token", token!, "--policy", policy, "--state-dir", st], { encoding: "utf8" });
  expect(enrolled.status, enrolled.stderr).toBe(0);
  agent = spawn(binary("opspilot-agent"), ["run", "--policy", policy, "--state-dir", st], { stdio: "ignore" });
  const exited = new Promise<number | null>((ok) => agent!.on("exit", ok));

  await expect(async () => {
    await page.reload();
    await expect(page.getByText("Online", { exact: true }).first()).toBeVisible({ timeout: 1000 });
  }).toPass({ timeout: 45_000 });
  await expect(page.getByRole("img", { name: /^CPU: latest/ })).toBeVisible({ timeout: 30_000 });
  await axe(page, "server detail");

  // ---- an observe action: logs.tail of the agent's named source
  await page.getByLabel("Action").selectOption("logs.tail");
  await page.getByLabel("source").selectOption("app");
  await page.getByLabel("Reason (optional)").fill("e2e: read the app log");
  await page.getByRole("button", { name: "Run", exact: true }).click();
  await expect(page).toHaveURL(/\/executions\/\d+$/);
  await expect(page.getByText("Succeeded", { exact: true })).toBeVisible({ timeout: 30_000 });
  await expect(page.getByRole("region", { name: "Standard output" })).toContainText("request served");
  await expect(page.getByText("allowed: observe action; role admin ≥ required operator")).toBeVisible();
  await axe(page, "execution detail");

  // ---- an agent-declared command (argv, no shell)
  await page.goto("/servers");
  await page.getByRole("link", { name: "local-1" }).click();
  await page.getByLabel("Action").selectOption("command.run");
  await page.getByLabel("name").selectOption("git-version");
  await page.getByRole("button", { name: "Run", exact: true }).click();
  await expect(page.getByText("Succeeded", { exact: true })).toBeVisible({ timeout: 30_000 });
  await expect(page.getByRole("region", { name: "Standard output" })).toContainText("git version");

  // ---- service actions are not offered: the agent's policy allows no services
  await page.goBack();
  await expect(page.getByLabel("Action").locator("option", { hasText: "service.restart" })).toHaveCount(0);

  // ---- emergency stop: engaged from Settings, visible on the overview, refused requests, then resumed
  await page.goto("/settings");
  await axe(page, "settings");
  await page.getByLabel("Reason").fill("e2e drill");
  await page.getByRole("button", { name: "Engage emergency stop" }).click();
  await expect(page.getByText("Engaged.")).toBeVisible();
  await page.goto("/");
  await expect(page.getByText("Emergency stop engaged.")).toBeVisible();
  await axe(page, "overview");
  await page.goto("/servers");
  await page.getByRole("link", { name: "local-1" }).click();
  await page.getByLabel("Action").selectOption("system.info");
  await page.getByRole("button", { name: "Run", exact: true }).click();
  await expect(page.getByRole("alert").filter({ hasText: "emergency stop" })).toBeVisible();
  await page.goto("/settings");
  await page.getByRole("button", { name: "Resume execution…" }).click();
  await page.getByLabel("Type resume to confirm").fill("resume");
  await page.getByRole("button", { name: "Resume execution", exact: true }).click();
  await expect(page.getByRole("button", { name: "Engage emergency stop" })).toBeVisible();

  // ---- a TCP check against the control plane itself
  await page.goto("/checks");
  await page.getByRole("button", { name: "New check" }).click();
  const cd = page.getByRole("dialog", { name: "New check" });
  await cd.getByLabel("Name").fill("control-plane");
  await cd.getByLabel("Type").selectOption("tcp");
  await cd.getByLabel("Target").fill(`127.0.0.1:${PORT}`);
  await cd.getByLabel("Every (seconds)").fill("10");
  await cd.getByLabel("Timeout (seconds)").fill("2");
  await cd.getByRole("button", { name: "Create check" }).click();
  await expect(page.getByRole("heading", { name: "control-plane", level: 1 })).toBeVisible();
  await expect(async () => {
    await page.reload();
    await expect(page.getByText("Up", { exact: true })).toBeVisible({ timeout: 1000 });
  }).toPass({ timeout: 40_000 });
  await axe(page, "check detail");
  await page.goto("/checks");
  await axe(page, "checks");

  // ---- 2.0: a procedure, reviewed as a dry run, then run through the real agent
  await page.goto("/procedures");
  await axe(page, "empty procedures");
  await page.getByRole("button", { name: "New procedure" }).click();
  const pd = page.getByRole("dialog", { name: "New procedure" });
  await pd.getByLabel("Name").fill("read-app-log");
  await pd.getByLabel("Steps (JSON)").fill(
    JSON.stringify([
      { name: "Tail the log", server: "local-1", action: "logs.tail", params: { source: "app" } },
      { name: "Info if it failed", server: "local-1", action: "system.info", params: {}, when: "failure" },
    ]),
  );
  await pd.getByRole("button", { name: "Create", exact: true }).click();
  await expect(page.getByRole("heading", { name: "read-app-log", level: 1 })).toBeVisible();
  await axe(page, "procedure detail");
  await page.getByRole("button", { name: "Review run…" }).click();
  const rd = page.getByRole("dialog", { name: "Run read-app-log v1" });
  await expect(rd).toContainText("Tail the log");
  await axe(page, "run review");
  await rd.getByRole("button", { name: "Start run" }).click();
  await expect(page).toHaveURL(/\/runs\/\d+$/);
  await expect(page.getByText("Succeeded", { exact: true }).first()).toBeVisible({ timeout: 45_000 });
  await expect(page.getByText(/skipped/).first()).toBeVisible();
  await axe(page, "run detail");
  await page.goto("/runs");
  await axe(page, "runs");
  await page.goto("/approvals");
  await expect(page.getByText("Nothing waits for approval")).toBeVisible();
  await axe(page, "approvals");

  // ---- 2.0: a resource on the server, an alert rule that always fires, and the incident it opens
  await page.goto("/resources");
  await page.getByRole("button", { name: "Add resource" }).click();
  const resd = page.getByRole("dialog", { name: "Add a resource" });
  await resd.getByLabel("Name").fill("app");
  await resd.getByLabel("Runs on (optional)").selectOption({ label: "local-1" });
  await resd.getByRole("button", { name: "Add", exact: true }).click();
  await expect(page.getByRole("region", { name: "Resources" })).toContainText("app");
  await axe(page, "resources");
  await page.goto("/alerts");
  await page.getByRole("button", { name: "New rule" }).click();
  const ad = page.getByRole("dialog", { name: "New alert rule" });
  await ad.getByLabel("Name").fill("cpu-always");
  await ad.getByLabel("Threshold").fill("-1");
  await ad.getByLabel("For (seconds)").fill("0");
  await ad.getByLabel("Open an incident when it fires").check();
  await ad.getByRole("button", { name: "Save", exact: true }).click();
  await expect(page.getByRole("region", { name: "Alert rules" })).toContainText("cpu-always");
  await expect(async () => {
    await page.reload();
    await expect(page.getByRole("region", { name: "Alerts" })).toContainText("cpu-always", { timeout: 1000 });
  }).toPass({ timeout: 45_000 });
  await axe(page, "alerts");
  await page.goto("/incidents");
  await page.getByRole("region", { name: "Incidents" }).getByRole("link").first().click();
  await expect(page.getByRole("heading", { name: /^Incident #\d+: / })).toBeVisible();
  await expect(page.getByRole("listitem").filter({ hasText: "app (application)" })).toBeVisible();
  await page.getByRole("button", { name: "Acknowledge" }).click();
  await expect(page.getByText("Acknowledged", { exact: true }).first()).toBeVisible();
  await axe(page, "incident detail");
  await page.goto("/alerts");
  await page.getByRole("button", { name: "Delete rule cpu-always" }).click();
  await expect(page.getByRole("region", { name: "Alert rules" })).toHaveCount(0);
  await page.goto("/automations");
  await axe(page, "automations");

  // ---- 3.0: a notification channel (its URL never shown again), a maintenance window, reports, agent key rotation
  await page.goto("/channels");
  await page.getByRole("button", { name: "New channel" }).click();
  await page.getByLabel("Name").fill("ops-hook");
  await page.getByLabel("URL").fill("http://127.0.0.1:9/hook?token=never-shown");
  await page.getByRole("button", { name: "Create", exact: true }).click();
  await expect(page.getByText("http://127.0.0.1:9/…")).toBeVisible();
  await expect(page.getByText(/never-shown/)).toHaveCount(0);
  await page.getByRole("button", { name: "Test ops-hook" }).click();
  await expect(page.getByRole("region", { name: "Delivery log" })).toBeVisible();
  await axe(page, "channels");
  await page.goto("/maintenance");
  await page.getByRole("button", { name: "New window" }).click();
  await page.getByLabel("Name").fill("patching");
  await page.getByRole("button", { name: "Create", exact: true }).click();
  await expect(page.getByText("Active", { exact: true })).toBeVisible();
  await axe(page, "maintenance");
  await page.goto("/");
  await expect(page.getByText("Maintenance patching")).toBeVisible();
  await axe(page, "overview during maintenance");
  await page.goto("/maintenance");
  await page.getByRole("button", { name: "End now patching" }).click();
  await expect(page.getByText("Ended", { exact: true })).toBeVisible();
  await page.goto("/reports");
  await expect(page.getByRole("heading", { name: "Availability" })).toBeVisible();
  await axe(page, "reports");
  await page.goto("/servers");
  await page.getByRole("link", { name: "local-1" }).click();
  await page.getByRole("button", { name: "Rotate agent key" }).click();
  // The real agent picks the request up at its next heartbeat (15 s) and proves it holds the new key.
  await expect(page.getByText("Agent key rotated")).toBeVisible({ timeout: 45_000 });

  // ---- executions history, audit, account with an API token
  await page.goto("/executions");
  await expect(page.getByRole("link", { name: /logs.tail source=app/ }).first()).toBeVisible();
  await axe(page, "executions");
  await page.goto("/audit");
  await expect(page.getByText("emergency_stop_on")).toBeVisible();
  await expect(page.getByText("Not verified from the dashboard or API yet.")).toBeVisible();
  // Audit verification (4.1): the real chain, then against the anchor it printed, then a malformed anchor.
  await page.getByRole("button", { name: "Verify now" }).click();
  await expect(page.getByText(/^Intact: [\d,]+ records verified$/)).toBeVisible();
  const anchor = (await page.locator("p", { hasText: "Current anchor:" }).locator("code").textContent())!;
  expect(anchor).toMatch(/^\d+:[0-9a-f]{64}$/);
  await expect(page.getByText(/Last verification: .* by admin, intact/)).toBeVisible();
  await axe(page, "audit verified");
  await page.getByLabel("Anchor (optional)").fill(anchor);
  await page.getByRole("button", { name: "Verify again" }).click();
  await expect(page.getByText(`, and the anchor matches record #${anchor.split(":")[0]}`, { exact: false })).toBeVisible();
  await page.getByLabel("Anchor (optional)").fill("1:abc");
  await expect(page.getByRole("button", { name: "Verify again" })).toBeDisabled();
  await axe(page, "audit");
  await page.goto("/users");
  await axe(page, "users");
  await page.goto("/account");
  await page.getByLabel("Token name").fill("ci");
  await page.getByRole("button", { name: "Create token" }).click();
  await expect(page.getByText(/^opk_[0-9a-f]+$/)).toBeVisible();
  await axe(page, "account");
  await page.goto("/servers");
  await axe(page, "servers");

  // ---- revocation: typed confirmation, then the agent's key stops working and it exits with code 3
  await page.getByRole("link", { name: "local-1" }).click();
  await page.getByRole("button", { name: "Revoke agent…" }).click();
  await page.getByLabel("Type local-1 to confirm").fill("local-1");
  await page.getByRole("button", { name: "Revoke agent", exact: true }).click();
  await expect(page.getByText("Revoked", { exact: true })).toBeVisible();
  expect(await Promise.race([exited, new Promise((r) => setTimeout(() => r("still running"), 45_000))])).toBe(3);
});
