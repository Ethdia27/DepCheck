import type { Evidence, Severity } from '@depcheck/core';
import { useWindowVirtualizer } from '@tanstack/react-virtual';
import { type ReactNode, useEffect, useMemo, useRef, useState } from 'react';
import { messageOf, safeUrl } from './api.js';

export const SEVERITY: Record<Severity, { label: string; color: string; bars: number }> = {
  critical: { label: 'Critical', color: 'var(--critical)', bars: 4 },
  high: { label: 'High', color: 'var(--serious)', bars: 3 },
  medium: { label: 'Medium', color: 'var(--warning)', bars: 2 },
  low: { label: 'Low', color: 'var(--neutral)', bars: 1 },
  unknown: { label: 'Unrated', color: 'var(--neutral)', bars: 0 },
};
export const SEVERITY_ORDER = Object.keys(SEVERITY) as Severity[];

/** Level meter: readable without colour. */
export function SeverityBadge({
  severity,
  children,
}: {
  severity: Severity;
  children?: ReactNode;
}) {
  const { label, color, bars } = SEVERITY[severity];
  return (
    <span className="badge">
      <svg width="14" height="12" aria-hidden="true">
        {[0, 1, 2, 3].map((i) => (
          <rect
            key={i}
            x={i * 3.5}
            y={9 - i * 3}
            width="2.5"
            height={3 + i * 3}
            rx=".5"
            fill={i < bars ? color : 'var(--line)'}
          />
        ))}
      </svg>
      {children ?? label}
    </span>
  );
}

const VERDICTS = {
  pass: { label: 'Passed', color: 'var(--good)', d: 'M4.5 8.2l2.3 2.3 4.7-5' },
  warn: { label: 'Warnings', color: 'var(--warning)', d: 'M8 4.2v4.6M8 11.2v.3' },
  fail: { label: 'Failed', color: 'var(--critical)', d: 'M5.2 5.2l5.6 5.6M10.8 5.2l-5.6 5.6' },
};
export function PolicyBadge({ status }: { status: keyof typeof VERDICTS | null | undefined }) {
  if (!status) return <span className="muted">–</span>;
  const { label, color, d } = VERDICTS[status];
  return (
    <span className="badge">
      <svg width="16" height="16" aria-hidden="true">
        <circle cx="8" cy="8" r="8" fill={color} />
        <path
          d={d}
          fill="none"
          stroke={status === 'warn' ? '#191919' : '#fff'}
          strokeWidth="1.8"
          strokeLinecap="round"
        />
      </svg>
      {label}
    </span>
  );
}

export const scoreColor = (score: number): string =>
  score >= 70 ? 'var(--good)' : score >= 40 ? 'var(--warning)' : 'var(--critical)';
export function Score({ value, confidence }: { value: number | null; confidence?: number }) {
  if (value === null) return <span className="muted">no data</span>;
  const note =
    confidence === undefined
      ? undefined
      : `${Math.round(confidence * 100)}% of the evidence was available`;
  return (
    <span className="score" title={note}>
      <b>{value}</b>
      <span className="track">
        <i style={{ width: `${value}%`, background: scoreColor(value) }} />
      </span>
      {confidence !== undefined && confidence < 0.5 && <span className="tag">low confidence</span>}
    </span>
  );
}

export function Panel({
  title,
  actions,
  children,
  flush,
}: {
  title?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  flush?: boolean;
}) {
  return (
    <section className="panel">
      {(title || actions) && (
        <header>
          {title && <h2>{title}</h2>}
          {actions}
        </header>
      )}
      {flush ? <div className="scroll">{children}</div> : <div className="content">{children}</div>}
    </section>
  );
}

export const Failure = ({ error }: { error: unknown }) => (
  <div className="notice error" role="alert">
    {messageOf(error)}
  </div>
);

interface Pending<T> {
  data: T | undefined;
  error: unknown;
}
/** Shows progress, failure, or the data. */
export function Load<T>({
  query,
  children,
}: {
  query: Pending<T>;
  children: (data: T) => ReactNode;
}) {
  if (query.data !== undefined) return children(query.data);
  if (query.error) return <Failure error={query.error} />;
  return (
    <p className="empty" role="status">
      Loading…
    </p>
  );
}

export interface Column<T> {
  title: string;
  render: (row: T) => ReactNode;
  /** Makes the column sortable. */
  sort?: (row: T) => string | number | null;
  descending?: boolean;
  fit?: boolean;
}
const VIRTUAL_FROM = 100;

/** Sortable table that only renders the visible part of long lists. */
export function DataTable<T>({
  rows,
  columns,
  rowKey,
  initialSort,
  empty = 'Nothing to show.',
}: {
  rows: readonly T[];
  columns: readonly Column<T>[];
  rowKey: (row: T) => string;
  initialSort?: string;
  empty?: ReactNode;
}) {
  const [sort, setSort] = useState(() => {
    const column = columns.find((c) => c.title === initialSort);
    return column ? { title: column.title, dir: column.descending ? -1 : 1 } : null;
  });
  const sorted = useMemo(() => {
    const by = columns.find((c) => c.title === sort?.title)?.sort;
    if (!by || !sort) return rows;
    return [...rows].sort((a, b) => {
      const [x, y] = [by(a), by(b)];
      // Missing values stay at the end in both directions.
      if (x === null || y === null) return x === y ? 0 : x === null ? 1 : -1;
      return (
        sort.dir *
        (typeof x === 'number' && typeof y === 'number'
          ? x - y
          : String(x).localeCompare(String(y)))
      );
    });
    // Columns are rebuilt on each render but describe the same data.
  }, [rows, sort]);

  const body = useRef<HTMLTableSectionElement>(null);
  const [offset, setOffset] = useState(0);
  useEffect(() => {
    setOffset((body.current?.getBoundingClientRect().top ?? 0) + window.scrollY);
  }, []);
  const virtual = useWindowVirtualizer({
    count: sorted.length,
    estimateSize: () => 38,
    overscan: 12,
    scrollMargin: offset,
    enabled: sorted.length > VIRTUAL_FROM,
  });
  const items = virtual.getVirtualItems();
  const windowed = sorted.length > VIRTUAL_FROM;
  const visible = windowed ? items.map((i) => i.index) : sorted.map((_, i) => i);
  const before = windowed ? (items[0]?.start ?? offset) - offset : 0;
  const after = windowed ? virtual.getTotalSize() - ((items.at(-1)?.end ?? offset) - offset) : 0;
  const spacer = (height: number) =>
    height > 0 && (
      <tr className="spacer">
        <td colSpan={columns.length} style={{ height }} />
      </tr>
    );

  if (rows.length === 0) return <div className="empty">{empty}</div>;
  return (
    <table aria-rowcount={rows.length + 1}>
      <thead>
        <tr>
          {columns.map((c) => (
            <th
              key={c.title}
              aria-sort={
                sort?.title === c.title ? (sort.dir > 0 ? 'ascending' : 'descending') : undefined
              }
            >
              {c.sort ? (
                <button
                  type="button"
                  onClick={() =>
                    setSort({
                      title: c.title,
                      dir: sort?.title === c.title ? -sort.dir : c.descending ? -1 : 1,
                    })
                  }
                >
                  {c.title}
                </button>
              ) : (
                c.title
              )}
            </th>
          ))}
        </tr>
      </thead>
      <tbody ref={body}>
        {spacer(before)}
        {visible.map((index) => {
          const row = sorted[index];
          return (
            row !== undefined && (
              <tr
                key={rowKey(row)}
                data-index={index}
                ref={windowed ? virtual.measureElement : undefined}
              >
                {columns.map((c) => (
                  <td key={c.title} className={c.fit ? 'fit' : undefined}>
                    {c.render(row)}
                  </td>
                ))}
              </tr>
            )
          );
        })}
        {spacer(after)}
      </tbody>
    </table>
  );
}

/** Slides in from the side; Escape and the backdrop close it. */
export function Drawer({
  onClose,
  children,
  label,
}: {
  onClose: () => void;
  children: ReactNode;
  label: string;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  useEffect(() => dialog.current?.showModal(), []);
  return (
    // biome-ignore lint/a11y/useKeyWithClickEvents: Escape closes a modal dialog natively
    <dialog
      ref={dialog}
      aria-label={label}
      onClose={onClose}
      onClick={(e) => e.target === e.currentTarget && dialog.current?.close()}
    >
      <form method="dialog" style={{ float: 'right' }}>
        <button type="submit" className="button" aria-label="Close">
          ✕
        </button>
      </form>
      {children}
    </dialog>
  );
}

export function External({
  href,
  children,
}: {
  href: string | null | undefined;
  children: ReactNode;
}) {
  const url = safeUrl(href);
  return url ? (
    <a href={url} target="_blank" rel="noreferrer noopener">
      {children}
    </a>
  ) : (
    <>{children}</>
  );
}

/** Statements with where and when each was obtained. */
export function EvidenceList({ items }: { items: readonly Evidence[] }) {
  if (items.length === 0) return null;
  return (
    <ul className="evidence">
      {items.map((e) => (
        <li key={`${e.statement}${e.provenance?.source}`}>
          {e.statement}
          {e.value !== undefined &&
            e.value !== null &&
            typeof e.value !== 'boolean' &&
            !e.statement.includes(String(e.value)) &&
            `: ${e.value}`}{' '}
          {e.provenance && (
            <span className="muted small">
              <External href={e.provenance.url}>{e.provenance.source}</External>,{' '}
              {e.provenance.fetchedAt.slice(0, 10)}
            </span>
          )}
        </li>
      ))}
    </ul>
  );
}

/** Remembers which button was pressed and reports failures next to it. */
export function useAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const run = async (action: () => Promise<unknown>) => {
    setBusy(true);
    setError(null);
    try {
      await action();
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };
  return { busy, error, run, failure: error ? <Failure error={error} /> : null };
}
