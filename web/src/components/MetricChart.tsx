import { useEffect, useRef, useState } from "react";

const H = 120;
const PAD = { l: 44, r: 8, t: 8, b: 20 };

export interface Series {
  t: number[];
  v: number[];
}

/**
 * One metric over time as a line. Gaps longer than three buckets break the line (the agent was not reporting),
 * so missing data never looks like a flat value. The summary in the label is the text alternative.
 */
export function MetricChart({ title, data, bucket, format, max: fixedMax }: { title: string; data: Series; bucket: number; format: (n: number) => string; max?: number }) {
  const box = useRef<HTMLDivElement>(null);
  const [W, setW] = useState(360);
  const [hover, setHover] = useState<number | null>(null);
  useEffect(() => {
    const el = box.current;
    if (!el) return;
    const ro = new ResizeObserver(([e]) => e && setW(Math.max(200, Math.round(e.contentRect.width))));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  const { t, v } = data;
  const n = v.length;
  const last = n ? v[n - 1]! : null;
  const max = fixedMax ?? Math.max(1e-9, ...v) * 1.1;
  const t0 = n ? t[0]! : 0;
  const t1 = n ? Math.max(t[n - 1]!, t0 + bucket) : 1;
  const x = (s: number) => PAD.l + ((W - PAD.l - PAD.r) * (s - t0)) / (t1 - t0);
  const y = (val: number) => PAD.t + (H - PAD.t - PAD.b) * (1 - Math.min(val, max) / max);
  const segments: string[] = [];
  let cur = "";
  for (let i = 0; i < n; i++) {
    const gap = i > 0 && t[i]! - t[i - 1]! > bucket * 3;
    if (gap && cur) {
      segments.push(cur);
      cur = "";
    }
    cur += `${cur ? "L" : "M"}${x(t[i]!).toFixed(1)},${y(v[i]!).toFixed(1)}`;
  }
  if (cur) segments.push(cur);
  const avg = n ? v.reduce((a, b) => a + b, 0) / n : 0;
  const summary = n ? `${title}: latest ${format(last!)}, average ${format(avg)}, peak ${format(Math.max(...v))}` : `${title}: no data in this range`;
  const time = (s: number) => new Date(s * 1000).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
  const h = hover !== null && hover < n ? hover : null;

  return (
    <figure className="card p-3">
      <figcaption className="mb-1 flex items-baseline justify-between gap-2 text-sm">
        <span className="font-medium">{title}</span>
        <span className="tabular-nums text-muted">{h !== null ? `${format(v[h]!)} at ${time(t[h]!)}` : last !== null ? format(last) : "—"}</span>
      </figcaption>
      <div ref={box}>
        <svg
          width={W}
          height={H}
          role="img"
          aria-label={summary}
          onMouseLeave={() => setHover(null)}
          onMouseMove={(e) => {
            if (!n) return;
            const px = e.clientX - e.currentTarget.getBoundingClientRect().left;
            const s = t0 + ((px - PAD.l) / (W - PAD.l - PAD.r)) * (t1 - t0);
            let best = 0;
            for (let i = 1; i < n; i++) if (Math.abs(t[i]! - s) < Math.abs(t[best]! - s)) best = i;
            setHover(best);
          }}
        >
          {[0, 0.5, 1].map((f) => (
            <g key={f}>
              <line x1={PAD.l} x2={W - PAD.r} y1={y(max * f)} y2={y(max * f)} stroke="var(--border)" />
              <text x={PAD.l - 4} y={y(max * f) + 4} textAnchor="end" fontSize="10" fill="var(--muted)">
                {format(max * f)}
              </text>
            </g>
          ))}
          {segments.map((d, i) => (
            <path key={i} d={d} fill="none" stroke="var(--accent)" strokeWidth="1.75" strokeLinejoin="round" />
          ))}
          {n > 0 && (
            <>
              <text x={PAD.l} y={H - 4} fontSize="10" fill="var(--muted)">
                {time(t0)}
              </text>
              <text x={W - PAD.r} y={H - 4} fontSize="10" fill="var(--muted)" textAnchor="end">
                {time(t1)}
              </text>
            </>
          )}
          {h !== null && <circle cx={x(t[h]!)} cy={y(v[h]!)} r="3.5" fill="var(--accent)" />}
          {!n && (
            <text x={W / 2} y={H / 2} textAnchor="middle" fontSize="12" fill="var(--muted)">
              No data in this range
            </text>
          )}
        </svg>
      </div>
    </figure>
  );
}
