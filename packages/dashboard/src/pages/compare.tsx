import type { HealthCategory } from '@depcheck/core';
import type { Comparison } from '@depcheck/sdk/client';
import { useQuery } from '@tanstack/react-query';
import type { ReactNode } from 'react';
import { Link, useSearchParams } from 'wouter';
import { api, useProjects } from '../api.js';
import { DataTable, Load, Panel, PolicyBadge, Score } from '../ui.js';
import { CATEGORY_LABELS, LICENSE_LABELS } from './labels.js';

const MAX = 6;

export function ComparePage() {
  const [params, setParams] = useSearchParams();
  const ids = (params.get('ids') ?? '').split(',').filter(Boolean);
  const projects = useProjects();
  const comparison = useQuery({
    queryKey: ['compare', [...ids].sort()],
    queryFn: () => api.projects.compare(ids),
    enabled: ids.length >= 2,
    placeholderData: (previous) => previous,
  });
  const toggle = (id: string) => {
    const next = ids.includes(id) ? ids.filter((i) => i !== id) : [...ids, id];
    setParams(next.length > 0 ? { ids: next.join(',') } : {}, { replace: true });
  };
  return (
    <>
      <div className="heading">
        <h1>Compare projects</h1>
      </div>
      <div className="stack">
        <Load query={projects}>
          {(all) => {
            const scanned = all.filter((p) => p.latestScan?.summary);
            return (
              <Panel title="Choose two to six projects">
                <div className="legend">
                  {scanned.map((p) => (
                    <label key={p.id} className="check">
                      <input
                        type="checkbox"
                        checked={ids.includes(p.id)}
                        disabled={!ids.includes(p.id) && ids.length >= MAX}
                        onChange={() => toggle(p.id)}
                      />{' '}
                      {p.name}
                    </label>
                  ))}
                  {scanned.length === 0 && (
                    <span className="muted">No project has been scanned yet.</span>
                  )}
                </div>
              </Panel>
            );
          }}
        </Load>
        {ids.length >= 2 && <Load query={comparison}>{(c) => <Result comparison={c} />}</Load>}
      </div>
    </>
  );
}

function Result({ comparison: { projects, shared } }: { comparison: Comparison }) {
  type Side = Comparison['projects'][number];
  const line = (label: string, value: (p: Side) => ReactNode) => (
    <tr key={label}>
      <td className="muted nowrap">{label}</td>
      {projects.map((p) => (
        <td key={p.project.id}>{value(p)}</td>
      ))}
    </tr>
  );
  const licenses = [
    ...new Set(projects.flatMap((p) => Object.keys(p.licenses))),
  ] as (keyof typeof LICENSE_LABELS)[];
  const summary = (p: Side) => p.scan.summary!;
  return (
    <>
      <Panel title="Side by side" flush>
        <table>
          <thead>
            <tr>
              <th>Measure</th>
              {projects.map((p) => (
                <th key={p.project.id}>
                  <Link href={`/projects/${p.project.id}`}>{p.project.name}</Link>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {line('Policy', (p) => (
              <PolicyBadge status={p.scan.policyStatus} />
            ))}
            {line('Health', (p) => (
              <Score value={summary(p).healthScore} confidence={summary(p).healthConfidence} />
            ))}
            {(Object.keys(CATEGORY_LABELS) as HealthCategory[]).map((c) =>
              line(`  ${CATEGORY_LABELS[c]}`, (p) => <Score value={p.categories[c] ?? null} />),
            )}
            {line('Critical and high advisories', (p) => (
              <span className="num">
                {summary(p).vulnerabilities.critical + summary(p).vulnerabilities.high}
              </span>
            ))}
            {line('Other advisories', (p) => (
              <span className="num">
                {summary(p).vulnerabilities.medium +
                  summary(p).vulnerabilities.low +
                  summary(p).vulnerabilities.unknown}
              </span>
            ))}
            {line('Direct dependencies', (p) => (
              <span className="num">{summary(p).direct}</span>
            ))}
            {line('Transitive dependencies', (p) => (
              <span className="num">{summary(p).transitive.toLocaleString()}</span>
            ))}
            {line('Outdated', (p) => (
              <span className="num">{summary(p).outdated}</span>
            ))}
            {line('Unmaintained', (p) => (
              <span className="num">{summary(p).unmaintained}</span>
            ))}
            {licenses.map((l) =>
              line(`${LICENSE_LABELS[l]} licences`, (p) => (
                <span className="num">{p.licenses[l] ?? 0}</span>
              )),
            )}
          </tbody>
        </table>
      </Panel>
      <Panel
        title="Shared packages"
        actions={
          <span className="muted">
            {shared.filter((s) => !s.aligned).length} with different versions
          </span>
        }
        flush
      >
        <DataTable
          rows={shared}
          rowKey={(s) => `${s.ecosystem}:${s.name}`}
          empty="These projects have no package in common."
          columns={[
            {
              title: 'Package',
              sort: (s) => s.name,
              render: (s) => <span className="name">{s.name}</span>,
            },
            {
              title: 'Versions',
              fit: true,
              sort: (s) => Number(s.aligned),
              render: (s) => (s.aligned ? <span className="muted">same</span> : 'differ'),
            },
            ...projects.map((p) => ({
              title: p.project.name,
              render: (s: Comparison['shared'][number]) => (
                <span className="num">
                  {s.versions[p.project.id]?.join(', ') ?? <span className="muted">–</span>}
                </span>
              ),
            })),
          ]}
        />
      </Panel>
    </>
  );
}
