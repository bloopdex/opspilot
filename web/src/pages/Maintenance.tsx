import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Construction, Plus } from "lucide-react";
import { del, get, post, type Maintenance as Window, type Server } from "../lib/api";
import { useAuth } from "../lib/auth";
import { Card, Empty, ErrorNote, Field, Loading, Modal, PageHeader, StatusBadge, Time } from "../components/ui";

interface Group {
  id: number;
  name: string;
}

function NewWindow({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  const { can } = useAuth();
  const admin = can("admin");
  const servers = useQuery({ queryKey: ["servers"], queryFn: () => get<{ items: Server[] }>("/servers") });
  const groups = useQuery({ queryKey: ["groups"], queryFn: () => get<{ items: Group[] }>("/groups") });
  const [f, setF] = useState({ name: "", covers: "", start: "", minutes: "60", block: admin, reason: "" });
  const create = useMutation({
    mutationFn: () => {
      const [kind, id] = f.covers.split(":");
      return post("/maintenance", {
        name: f.name,
        server_id: kind === "s" ? Number(id) : undefined,
        group_id: kind === "g" ? Number(id) : undefined,
        starts_at: f.start ? Math.floor(new Date(f.start).getTime() / 1000) : undefined,
        duration_minutes: Number(f.minutes),
        block_automation: f.block,
        reason: f.reason,
      });
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["maintenance"] });
      void qc.invalidateQueries({ queryKey: ["overview"] });
      onClose();
    },
  });
  return (
    <Modal
      open
      title="New maintenance window"
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" form="maintenance-form" className="btn btn-primary" disabled={create.isPending}>
            Create
          </button>
        </>
      }
    >
      <form
        id="maintenance-form"
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault();
          create.mutate();
        }}
      >
        <Field label="Name">{(id) => <input id={id} className="input" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} required maxLength={200} />}</Field>
        <Field label="Covers">
          {(id) => (
            <select id={id} className="input" required={!admin} value={f.covers} onChange={(e) => setF({ ...f, covers: e.target.value })}>
              {admin ? <option value="">Every server</option> : <option value="">Choose a server or group</option>}
              <optgroup label="Server">
                {servers.data?.items.map((s) => (
                  <option key={s.id} value={`s:${s.id}`}>
                    {s.name}
                  </option>
                ))}
              </optgroup>
              <optgroup label="Group">
                {groups.data?.items.map((g) => (
                  <option key={g.id} value={`g:${g.id}`}>
                    {g.name}
                  </option>
                ))}
              </optgroup>
            </select>
          )}
        </Field>
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Starts (optional)" hint="Default: now. Up to 90 days ahead.">
            {(id, d) => <input id={id} aria-describedby={d} className="input" type="datetime-local" value={f.start} onChange={(e) => setF({ ...f, start: e.target.value })} />}
          </Field>
          <Field label="Duration (minutes)" hint="5 to 10080 (a week).">
            {(id, d) => <input id={id} aria-describedby={d} className="input" type="number" min={5} max={10080} value={f.minutes} onChange={(e) => setF({ ...f, minutes: e.target.value })} required />}
          </Field>
        </div>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={f.block} disabled={!admin} onChange={(e) => setF({ ...f, block: e.target.checked })} /> Automations do not run on what it covers
          {!admin && <span className="text-muted">(administrators only)</span>}
        </label>
        <Field label="Reason (optional)">{(id) => <input id={id} className="input" value={f.reason} onChange={(e) => setF({ ...f, reason: e.target.value })} maxLength={1000} />}</Field>
        <ErrorNote error={create.error} />
      </form>
    </Modal>
  );
}

export function Maintenance() {
  const { can } = useAuth();
  const qc = useQueryClient();
  const [adding, setAdding] = useState(false);
  const q = useQuery({ queryKey: ["maintenance"], queryFn: () => get<{ items: Window[] }>("/maintenance"), refetchInterval: 30_000 });
  const end = useMutation({
    mutationFn: (id: number) => del(`/maintenance/${id}`),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["maintenance"] });
      void qc.invalidateQueries({ queryKey: ["overview"] });
    },
  });
  const items = q.data?.items ?? [];
  return (
    <>
      <PageHeader
        title="Maintenance"
        description="During a window, new alerts on what it covers are held back (alerts already firing continue), and automations do not run unless the window allows them. Manual actions are not blocked."
        actions={
          can("operator") && (
            <button type="button" className="btn btn-primary" onClick={() => setAdding(true)}>
              <Plus size={15} aria-hidden /> New window
            </button>
          )
        }
      />
      <ErrorNote error={q.error ?? end.error} />
      <Card>
        {q.isLoading ? (
          <Loading />
        ) : !items.length ? (
          <Empty icon={<Construction size={28} aria-hidden />} title="No maintenance windows">
            Nothing is planned.
          </Empty>
        ) : (
          <div tabIndex={0} role="region" aria-label="Maintenance windows" className="overflow-x-auto">
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">Window</th>
                  <th scope="col">Covers</th>
                  <th scope="col">From</th>
                  <th scope="col">Until</th>
                  <th scope="col">Automations</th>
                  <th scope="col">State</th>
                </tr>
              </thead>
              <tbody>
                {items.map((m) => (
                  <tr key={m.id}>
                    <td>
                      {m.name}
                      <p className="text-xs text-muted">
                        {m.created_by}
                        {m.reason && ` · ${m.reason}`}
                      </p>
                    </td>
                    <td>{m.server ? m.server.name : m.group ? `group ${m.group.name}` : "every server"}</td>
                    <td>
                      <Time at={m.starts_at} />
                    </td>
                    <td>
                      <Time at={m.ends_at} />
                    </td>
                    <td>{m.block_automation ? "blocked" : "allowed"}</td>
                    <td className="whitespace-nowrap">
                      <StatusBadge status={m.state} />
                      {can("operator") && m.state !== "ended" && (
                        <button type="button" className="btn btn-sm ml-2" onClick={() => end.mutate(m.id)} disabled={end.isPending}>
                          {m.state === "active" ? "End now" : "Cancel"}
                          <span className="sr-only"> {m.name}</span>
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      {adding && <NewWindow onClose={() => setAdding(false)} />}
    </>
  );
}
