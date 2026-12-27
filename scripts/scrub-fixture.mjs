// Replaces what the real agent reported about the machine that made an upgrade fixture (hostname, OS, disks, CPU,
// memory, the system.info result, the CLI token's host name) with neutral sample values, so fixtures can be public.
// Every table and column stays as the released binary wrote it. Node 22.5+ (node:sqlite).
//   node scripts/scrub-fixture.mjs crates/opspilot-server/tests/fixtures/state-1.0.0.db
import { DatabaseSync } from "node:sqlite";

const db = new DatabaseSync(process.argv[2]);
// The machine's names: as the agent reported it, in enrollment audit entries, and after "@" in the CLI token's name.
const names = new Set();
for (const r of db.prepare("SELECT hostname FROM servers WHERE hostname IS NOT NULL").all()) names.add(r.hostname);
for (const r of db.prepare("SELECT target, detail FROM audit").all()) {
  for (const m of `${r.target} ${r.detail}`.matchAll(/on host (\S+) \(|cli@(\S+)/g)) names.add(m[1] ?? m[2]);
}
for (const r of db.prepare("SELECT name FROM api_tokens").all()) names.add(r.name.split("@")[1]);
names.delete(undefined);
names.delete("web-1");
names.delete("fixture");
const scrub = (v) => {
  if (typeof v !== "string") return v;
  for (const n of names) v = v.replace(new RegExp(n.replace(/[.*+?^${}()|[\]\\]/g, "\\const db = new DatabaseSync(process.argv[2]);"), "gi"), "web-1");
  return v;
};
const upd = db.prepare("UPDATE audit SET target = ?, detail = ? WHERE id = ?");
for (const r of db.prepare("SELECT id, target, detail FROM audit").all()) upd.run(scrub(r.target), scrub(r.detail), r.id);
const metrics = JSON.stringify({
  cpu_pct: 12.5, mem_used: 2147483648, mem_total: 8589934592, swap_used: 0, swap_total: 0, load1: 0.5, load5: 0.4,
  load15: 0.3, uptime_secs: 86400, net_rx_bps: 1000, net_tx_bps: 500, process_count: 120,
  disks: [{ mount: "/", used: 40000000000, total: 100000000000 }],
});
db.exec(`
  UPDATE servers SET hostname = 'web-1', os = 'Linux', kernel = '6.8', arch = 'x86_64', last_metrics = '${metrics}';
  UPDATE metrics SET cpu = 12.5, mem_used = 2147483648, mem_total = 8589934592, swap_used = 0, swap_total = 0,
    load1 = 0.5, net_rx = 1000, net_tx = 500, disk_used = 40000000000, disk_total = 100000000000;
  UPDATE executions SET data = '{"hostname": "web-1", "os": "Linux"}', stdout = '' WHERE action = 'system.info';
  UPDATE api_tokens SET name = 'cli@web-1';
  VACUUM;
`);
db.close();
console.log(`scrubbed ${process.argv[2]}`);
