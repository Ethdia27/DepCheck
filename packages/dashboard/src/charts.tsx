import type { ReportSummary } from '@depcheck/core';
import { type ReactNode, useEffect, useRef, useState } from 'react';
import { SEVERITY, SEVERITY_ORDER, SeverityBadge } from './ui.js';

/** Width of an element, following layout changes. */
function useWidth() {
  const ref = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(0);
  useEffect(() => {
    const element = ref.current;
    if (!element) return;
    const observer = new ResizeObserver(([entry]) => setWidth(entry!.contentRect.width));
    observer.observe(element);
    return () => observer.disconnect();
  }, []);
  return [ref, width] as const;
}

/** Round tick values from zero to at least `max`. */
export function ticks(max: number, count = 4): number[] {
  if (max <= 0) return [0, 1];
  const raw = max / count;
  const power = 10 ** Math.floor(Math.log10(raw));
  const step = Math.max(1, [1, 2, 5, 10].map((m) => m * power).find((s) => s >= raw)!);
  return Array.from({ length: Math.ceil(max / step) + 1 }, (_, i) => i * step);
}

export interface Point {
  at: string;
  value: number | null;
  note?: ReactNode;
}

/** One series over time with a crosshair. Gaps stay gaps. */
export function LineChart({
  points,
  label,
  max,
  height = 180,
}: {
  points: readonly Point[];
  label: string;
  max?: number;
  height?: number;
}) {
  const [ref, width] = useWidth();
  const [active, setActive] = useState<number | null>(null);
  const known = points.flatMap((p) => p.value ?? []);
  const axis = max === undefined ? ticks(Math.max(0, ...known)) : [0, max / 2, max];
  const top = axis.at(-1)!;
  const [left, right, up, down] = [34, 12, 8, 22];
  const times = points.map((p) => Date.parse(p.at));
  const [first = 0, last = 0] = [times[0], times.at(-1)];
  const x = (i: number) =>
    last === first
      ? (left + width - right) / 2
      : left + ((times[i]! - first) / (last - first)) * (width - left - right);
  const y = (v: number) => up + (1 - v / top) * (height - up - down);

  let line = '';
  let pen = false;
  points.forEach((p, i) => {
    if (p.value !== null) line += `${pen ? 'L' : 'M'}${x(i).toFixed(1)} ${y(p.value).toFixed(1)}`;
    pen = p.value !== null;
  });
  const nearest = (clientX: number) => {
    const at = clientX - ref.current!.getBoundingClientRect().left;
    let best = 0;
    for (let i = 1; i < points.length; i++)
      if (Math.abs(x(i) - at) < Math.abs(x(best) - at)) best = i;
    return best;
  };
  const current = active === null ? undefined : points[active];
  const day = (t: number) =>
    new Date(t).toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
  return (
    <div className="chart" ref={ref}>
      {width > 0 && (
        <svg
          height={height}
          role="img"
          aria-label={`${label}: ${points.length} scans, latest ${known.at(-1) ?? 'unknown'}`}
          // biome-ignore lint/a11y/noNoninteractiveTabindex: arrow keys move the crosshair
          tabIndex={0}
          onPointerMove={(e) => setActive(nearest(e.clientX))}
          onPointerLeave={() => setActive(null)}
          onBlur={() => setActive(null)}
          onKeyDown={(e) => {
            const step = { ArrowLeft: -1, ArrowRight: 1 }[e.key];
            if (step)
              setActive(
                Math.min(points.length - 1, Math.max(0, (active ?? points.length - 1) + step)),
              );
          }}
        >
          <rect width={width} height={height} fill="transparent" />
          {axis.map((v) => (
            <g key={v}>
              <line
                x1={left}
                x2={width - right}
                y1={y(v)}
                y2={y(v)}
                stroke={v === 0 ? 'var(--axis)' : 'var(--line)'}
              />
              <text x={left - 8} y={y(v) + 4} textAnchor="end">
                {v.toLocaleString()}
              </text>
            </g>
          ))}
          <text x={left} y={height - 4}>
            {day(first)}
          </text>
          {last - first > 86_400_000 && (
            <text x={width - right} y={height - 4} textAnchor="end">
              {day(last)}
            </text>
          )}
          <path
            d={line}
            fill="none"
            stroke="var(--mark)"
            strokeWidth="2"
            strokeLinejoin="round"
            strokeLinecap="round"
          />
          {active !== null && (
            <line x1={x(active)} x2={x(active)} y1={up} y2={height - down} stroke="var(--axis)" />
          )}
          {points.map((p, i) =>
            p.value !== null && (points.length === 1 || i === points.length - 1 || i === active) ? (
              <circle
                key={p.at}
                cx={x(i)}
                cy={y(p.value)}
                r="4.5"
                fill="var(--mark)"
                stroke="var(--surface)"
                strokeWidth="2"
              />
            ) : null,
          )}
        </svg>
      )}
      {current && (
        <div
          className="tooltip"
          style={{
            top: 4,
            ...(x(active!) > width / 2
              ? { right: width - x(active!) + 12 }
              : { left: x(active!) + 12 }),
          }}
        >
          <div className="muted">
            {new Date(current.at).toLocaleString(undefined, {
              dateStyle: 'medium',
              timeStyle: 'short',
            })}
          </div>
          <strong>{current.value === null ? 'No data' : current.value.toLocaleString()}</strong>{' '}
          {label.toLowerCase()}
          {current.note}
        </div>
      )}
    </div>
  );
}

/** Horizontal bars of one measure. The value stands next to each bar. */
export function Bars({
  items,
}: {
  items: readonly { label: ReactNode; key: string; value: number; note?: string }[];
}) {
  const max = Math.max(1, ...items.map((i) => i.value));
  return (
    <div className="bars">
      {items.map((i) => [
        <span key={`${i.key}-label`}>{i.label}</span>,
        <span key={i.key} className="value" title={i.note}>
          <span className="bar" style={{ width: `calc((100% - 56px) * ${i.value / max})` }} />
          <span className="num">{i.value.toLocaleString()}</span>
        </span>,
      ])}
    </div>
  );
}

/** Share of each severity. The legend carries the numbers. */
export function SeverityMix({ counts }: { counts: ReportSummary['vulnerabilities'] }) {
  const present = SEVERITY_ORDER.filter((s) => counts[s] > 0);
  if (present.length === 0) return <p className="muted">No known advisories.</p>;
  return (
    <div>
      <div className="segments" aria-hidden="true">
        {present.map((s) => (
          <i
            key={s}
            title={`${SEVERITY[s].label}: ${counts[s]}`}
            style={{
              flexGrow: counts[s],
              background: SEVERITY[s].color,
              opacity: s === 'unknown' ? 0.5 : 1,
            }}
          />
        ))}
      </div>
      <div className="legend">
        {present.map((s) => (
          <SeverityBadge key={s} severity={s}>
            {SEVERITY[s].label} <strong className="num">{counts[s]}</strong>
          </SeverityBadge>
        ))}
      </div>
    </div>
  );
}
