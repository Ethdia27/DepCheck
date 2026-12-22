import type { Finding, FindingType, Severity } from '@depcheck/core';
import { HEALTH_CATEGORIES } from '@depcheck/core';
import type { Project } from '@depcheck/sdk/client';
import { useQuery } from '@tanstack/react-query';
import { useMemo, useState } from 'react';
import { Link, useLocation, useSearchParams } from 'wouter';
import {
  ago,
  api,
  date,
  dateTime,
  type Loaded,
  plural,
  queries,
  shortName,
  useProject,
  useReport,
  useRole,
} from '../api.js';
import { Bars, LineChart, SeverityMix } from '../charts.js';
import {
  DataTable,
  EvidenceList,
  External,
  Load,
  Panel,
  PolicyBadge,
  Score,
  SEVERITY,
  SEVERITY_ORDER,
  SeverityBadge,
  useAction,
} from '../ui.js';
import { DependencyDrawer } from './dependency.js';
import { GraphTab } from './graph.js';
import {
  CATEGORY_LABELS,
  FINDING_LABELS,
  LICENSE_LABELS,
  RECOMMENDATION_LABELS,
} from './labels.js';
import { PolicyEditor } from './policy.js';
import { ManifestPicker } from './projects.js';

const TABS = {
  overview: 'Overview',
  dependencies: 'Dependencies',
  findings: 'Findings',
  upgrades: 'Recommendations',
  licenses: 'Licences',
  graph: 'Graph',
  history: 'History',
  policy: 'Policy',
  settings: 'Settings',
} as const;
type Tab = keyof typeof TABS;

export default function ProjectPage({ id, tab }: { id: string; tab: string }) {
  const project = useProject(id);
  return (
    <Load query={project}>
      {(p) => (
        <>
          <div className="heading">
            <div>
              <h1>{p.name}</h1>
              <span className="muted">
                {p.latestScan ? (
                  <>
                    Scanned {ago(p.latestScan.createdAt)}
                    {p.latestScan.branch && <> on {p.latestScan.branch}</>}
                    {p.latestScan.commit && (
                      <>
                        {' '}
                        at <code>{p.latestScan.commit.slice(0, 10)}</code>
                      </>
                    )}
                  </>
                ) : (
                  'Not scanned yet'
                )}
              </span>
            </div>
            <PolicyBadge status={p.latestScan?.policyStatus} />
          </div>
          <nav className="tabs" aria-label="Project">
            {(Object.keys(TABS) as Tab[]).map((t) => (
              <Link
                key={t}
                href={`/projects/${id}${t === 'overview' ? '' : `/${t}`}`}
                aria-current={t === tab ? 'page' : undefined}
              >
                {TABS[t]}
              </Link>
            ))}
          </nav>
          <Content project={p} tab={tab} />
        </>
      )}
    </Load>
  );
}

function Content({ project, tab }: { project: Project; tab: string }) {
  if (tab === 'history') return <History project={project} />;
  if (tab === 'policy') return <PolicyEditor projectId={project.id} />;
  if (tab === 'settings') return <ProjectSettings project={project} />;
  if (!project.latestScan) return <FirstScan project={project} />;
  if (tab === 'graph') return <GraphTab project={project} />;
  return <ReportTab project={project} tab={tab} />;
}

function ReportTab({ project, tab }: { project: Project; tab: string }) {
  const scan = project.latestScan!;
  const report = useReport(scan.id, scan.policyStatus);
  const [params, setParams] = useSearchParams();
  const open = params.get('dep');
  const close = () =>
    setParams((p) => {
      p.delete('dep');
      return p;
    });
  return (
    <Load query={report}>
      {(loaded) => {
        const Section = {
          overview: Overview,
          dependencies: Dependencies,
          findings: Findings,
          upgrades: Recommendations,
          licenses: Licenses,
        }[tab];
        return (
          <>
            {Section ? (
              <Section project={project} loaded={loaded} />
            ) : (
              <p className="empty">This page does not exist.</p>
            )}
            {open && loaded.byKey.has(open) && (
              <DependencyDrawer
                key={open}
                loaded={loaded}
                id={open}
                projectId={project.id}
                onClose={close}
              />
            )}
          </>
        );
      }}
    </Load>
  );
}

/** Opens the detail drawer on whichever report page is showing. */
export function DependencyLink({ id, children }: { id: string; children?: React.ReactNode }) {
  const [, setParams] = useSearchParams();
  return (
    <button
      type="button"
      className="link name"
      onClick={() =>
        setParams((p) => {
          p.set('dep', id);
          return p;
        })
      }
    >
      {children ?? shortName(id)}
    </button>
  );
}

interface SectionProps {
  project: Project;
  loaded: Loaded;
}

function Overview({ project, loaded: { report } }: SectionProps) {
  const { summary, policy } = report;
  const base = `/projects/${project.id}`;
  const [allViolations, setAllViolations] = useState(false);
  const violations = policy.violations.filter((v) => v.level !== 'info');
  const direct = useMemo(
    () => report.dependencies.filter((d) => d.direct && d.source.type === 'registry'),
    [report],
  );
  const categories = HEALTH_CATEGORIES.map((category) => {
    const scores = direct.flatMap(
      (d) => d.health.categories.find((c) => c.category === category)?.score ?? [],
    );
    return {
      category,
      score:
        scores.length === 0 ? null : Math.round(scores.reduce((a, b) => a + b, 0) / scores.length),
    };
  });
  const incomplete = report.sources.filter((s) => s.status === 'failed' || s.status === 'partial');
  const warnings = report.snapshots.flatMap((s) => s.warnings);
  const urgent = report.recommendations.filter(
    (r) => r.priority === 'urgent' || r.priority === 'high',
  );
  const advisories = Object.values(summary.vulnerabilities).reduce((a, b) => a + b, 0);
  return (
    <div className="stack">
      {incomplete.length > 0 && (
        <div className="notice">
          <strong>Some sources did not answer completely.</strong> A missing finding may only mean
          that it could not be checked:{' '}
          {incomplete.map((s) => `${s.source} (${s.detail ?? s.status})`).join('; ')}.
        </div>
      )}
      <div className="tiles">
        <div>
          <span>Health</span>
          <strong>{summary.healthScore ?? '–'}</strong>
          <small>{Math.round(summary.healthConfidence * 100)}% of evidence available</small>
        </div>
        <Link href={`${base}/findings`}>
          <span>Known advisories</span>
          <strong>{advisories}</strong>
          <small>
            in {plural(summary.vulnerableDependencies, 'package')}
            {summary.malicious > 0 && `, ${summary.malicious} malicious`}
          </small>
        </Link>
        <Link href={`${base}/dependencies`}>
          <span>Dependencies</span>
          <strong>{summary.dependencies.toLocaleString()}</strong>
          <small>
            {summary.direct} direct, {summary.transitive.toLocaleString()} transitive
          </small>
        </Link>
        <Link href={`${base}/dependencies?show=outdated`}>
          <span>Outdated</span>
          <strong>{summary.outdated}</strong>
          <small>direct dependencies</small>
        </Link>
        <Link href={`${base}/licenses`}>
          <span>Licence findings</span>
          <strong>{summary.licenseIssues}</strong>
          <small>{summary.unmaintained + summary.deprecated} unmaintained or deprecated</small>
        </Link>
      </div>
      <div className="columns">
        <Panel title="Advisories by severity">
          <SeverityMix counts={summary.vulnerabilities} />
        </Panel>
        <Panel title="Health of direct dependencies">
          <div className="bars" style={{ gridTemplateColumns: 'max-content 1fr' }}>
            {categories.map((c) => [
              <span key={c.category}>{CATEGORY_LABELS[c.category]}</span>,
              <Score key={`${c.category}-score`} value={c.score} />,
            ])}
          </div>
        </Panel>
      </div>
      <Panel
        title="Do first"
        actions={
          <Link href={`${base}/upgrades`}>All {report.recommendations.length} recommendations</Link>
        }
        flush
      >
        {urgent.length === 0 ? (
          <p className="empty">Nothing urgent.</p>
        ) : (
          <DataTable
            rows={urgent.slice(0, 6)}
            rowKey={(r) => r.id}
            columns={[
              {
                title: 'Recommendation',
                render: (r) => <DependencyLink id={r.dependency}>{r.title}</DependencyLink>,
              },
              { title: 'Resolves', fit: true, render: (r) => plural(r.resolves.length, 'finding') },
              { title: 'Breaking', fit: true, render: (r) => r.breaking },
            ]}
          />
        )}
      </Panel>
      <div className="columns">
        <Panel title="Policy" actions={<PolicyBadge status={policy.status} />} flush>
          <DataTable
            rows={allViolations ? violations : violations.slice(0, 8)}
            rowKey={(v) => `${v.rule}${v.message}${v.dependency}${v.findingId}`}
            empty="No violations."
            columns={[
              { title: 'Level', fit: true, render: (v) => <PolicyLevel level={v.level} /> },
              { title: 'Violation', render: (v) => v.message },
            ]}
          />
          {!allViolations && violations.length > 8 && (
            <p className="empty">
              <button type="button" className="link" onClick={() => setAllViolations(true)}>
                Show all {violations.length} violations
              </button>
            </p>
          )}
        </Panel>
        <Panel title="Lowest health" flush>
          <DataTable
            rows={direct
              .filter((d) => d.health.overall !== null)
              .sort((a, b) => a.health.overall! - b.health.overall!)
              .slice(0, 12)}
            rowKey={(d) => d.key}
            empty="No direct dependency could be scored."
            columns={[
              { title: 'Package', render: (d) => <DependencyLink id={d.key} /> },
              {
                title: 'Health',
                fit: true,
                render: (d) => <Score value={d.health.overall} confidence={d.health.confidence} />,
              },
            ]}
          />
        </Panel>
      </div>
      {(policy.suppressed.length > 0 || policy.notices.length > 0) && (
        <Panel title="Approved exceptions">
          <ul className="plain">
            {policy.notices.map((n) => (
              <li key={n}>{n}</li>
            ))}
            {policy.suppressed.map((s) => (
              <li key={`${s.rule}${s.message}`}>
                {s.message}{' '}
                <span className="muted">
                  – {s.reason}
                  {s.expires && `, until ${s.expires}`}
                </span>
              </li>
            ))}
          </ul>
        </Panel>
      )}
      <Panel title="Sources" flush>
        <DataTable
          rows={report.sources}
          rowKey={(s) => s.source}
          columns={[
            { title: 'Source', render: (s) => s.source },
            {
              title: 'Status',
              fit: true,
              render: (s) =>
                ({ ok: 'complete', partial: 'partial', failed: 'failed', disabled: 'off' })[
                  s.status
                ],
            },
            {
              title: 'Requests',
              fit: true,
              render: (s) => <span className="num">{s.requests}</span>,
            },
            {
              title: 'From cache',
              fit: true,
              render: (s) => <span className="num">{s.cacheHits}</span>,
            },
            { title: 'Detail', render: (s) => <span className="muted">{s.detail}</span> },
          ]}
        />
      </Panel>
      {warnings.length > 0 && (
        <Panel title="Notes from reading the project">
          <ul className="evidence">
            {warnings.map((w) => (
              <li key={`${w.file}${w.message}`}>
                {w.file && <code>{w.file}</code>} {w.message}
              </li>
            ))}
          </ul>
        </Panel>
      )}
      <p className="muted small">
        Data:{' '}
        {report.attributions.map((a, i) => (
          <span key={a.source}>
            {i > 0 && ', '}
            <External href={a.url}>{a.source}</External> ({a.license})
          </span>
        ))}
      </p>
    </div>
  );
}

const PolicyLevel = ({ level }: { level: 'error' | 'warn' | 'info' }) => (
  <SeverityBadge severity={level === 'error' ? 'critical' : level === 'warn' ? 'medium' : 'low'}>
    {{ error: 'Error', warn: 'Warning', info: 'Note' }[level]}
  </SeverityBadge>
);

const UPDATE_RANK = { none: 0, unknown: 1, prerelease: 2, patch: 3, minor: 4, major: 5 };

function Dependencies({ loaded: { report } }: SectionProps) {
  const [params, setParams] = useSearchParams();
  const [search, setSearch] = useState('');
  const show = params.get('show') ?? 'direct';
  const [ecosystem, setEcosystem] = useState('');
  const counts = useMemo(() => Map.groupBy(report.vulnerabilities, (v) => v.dependency), [report]);
  const outdated = (type: string) => !['none', 'unknown'].includes(type);
  const rows = useMemo(() => {
    const text = search.trim().toLowerCase();
    return report.dependencies.filter(
      (d) =>
        (show === 'all' ||
          (show === 'direct' && d.direct) ||
          (show === 'outdated' && d.direct && outdated(d.updateType)) ||
          (show === 'vulnerable' && counts.has(d.key))) &&
        (!ecosystem || d.ecosystem === ecosystem) &&
        (!text || d.name.toLowerCase().includes(text)),
    );
  }, [report, counts, search, show, ecosystem]);
  const ecosystems = [...new Set(report.dependencies.map((d) => d.ecosystem))];
  return (
    <div className="stack">
      <div className="filters">
        <input
          type="search"
          placeholder="Package name"
          aria-label="Package name"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <select
          aria-label="Show"
          value={show}
          onChange={(e) => setParams({ show: e.target.value }, { replace: true })}
        >
          <option value="direct">Direct dependencies</option>
          <option value="all">All dependencies</option>
          <option value="outdated">Outdated direct dependencies</option>
          <option value="vulnerable">With advisories</option>
        </select>
        {ecosystems.length > 1 && (
          <select
            aria-label="Ecosystem"
            value={ecosystem}
            onChange={(e) => setEcosystem(e.target.value)}
          >
            <option value="">All ecosystems</option>
            {ecosystems.map((e) => (
              <option key={e}>{e}</option>
            ))}
          </select>
        )}
        <output>
          {rows.length.toLocaleString()} of {report.dependencies.length.toLocaleString()}
        </output>
      </div>
      <Panel flush>
        <DataTable
          rows={rows}
          rowKey={(d) => d.key}
          initialSort="Package"
          empty="No dependency matches."
          columns={[
            {
              title: 'Package',
              sort: (d) => d.name,
              render: (d) => (
                <>
                  <DependencyLink id={d.key}>{d.name}</DependencyLink>{' '}
                  <span className="muted">{d.version}</span>
                  {d.devOnly && (
                    <>
                      {' '}
                      <span className="tag">dev</span>
                    </>
                  )}
                  {!d.direct && (
                    <>
                      {' '}
                      <span className="tag">transitive</span>
                    </>
                  )}
                </>
              ),
            },
            {
              title: 'Latest',
              fit: true,
              sort: (d) => UPDATE_RANK[d.updateType],
              descending: true,
              render: (d) =>
                d.latest === null ? (
                  <span className="muted">unknown</span>
                ) : outdated(d.updateType) ? (
                  <>
                    {d.latest} <span className="tag">{d.updateType}</span>
                  </>
                ) : (
                  <span className="muted">up to date</span>
                ),
            },
            {
              title: 'Released',
              fit: true,
              sort: (d) => d.publishedAt,
              render: (d) => <span className="muted">{date(d.publishedAt)}</span>,
            },
            {
              title: 'Health',
              fit: true,
              sort: (d) => d.health.overall,
              render: (d) => <Score value={d.health.overall} confidence={d.health.confidence} />,
            },
            {
              title: 'Advisories',
              fit: true,
              descending: true,
              sort: (d) => worst(counts.get(d.key))?.rank ?? 0,
              render: (d) => {
                const w = worst(counts.get(d.key));
                return w ? (
                  <SeverityBadge severity={w.severity}>
                    <span className="num">{counts.get(d.key)!.length}</span>
                  </SeverityBadge>
                ) : (
                  <span className="muted">none known</span>
                );
              },
            },
            {
              title: 'Licence',
              sort: (d) => d.license.expression ?? d.license.declared,
              render: (d) =>
                d.license.expression ??
                d.license.declared ?? <span className="muted">unknown</span>,
            },
          ]}
        />
      </Panel>
    </div>
  );
}
const worst = (list: readonly { severity: Severity }[] | undefined) => {
  if (!list || list.length === 0) return null;
  const severity = SEVERITY_ORDER.find((s) => list.some((v) => v.severity === s))!;
  return { severity, rank: SEVERITY_ORDER.length - SEVERITY_ORDER.indexOf(severity) };
};

function Findings({ loaded: { report, describe } }: SectionProps) {
  const [type, setType] = useState<FindingType | ''>('');
  const [severity, setSeverity] = useState<Severity | ''>('');
  const [limit, setLimit] = useState(100);
  const advisories = useMemo(
    () => new Map(report.vulnerabilities.map((v) => [`${v.dependency}|${v.id}`, v])),
    [report],
  );
  const counts = Map.groupBy(report.findings, (f) => f.type);
  const rows = report.findings
    .filter((f) => (!type || f.type === type) && (!severity || f.severity === severity))
    .sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity));
  return (
    <div className="stack">
      <div className="filters">
        <select
          aria-label="Type"
          value={type}
          onChange={(e) => setType(e.target.value as FindingType | '')}
        >
          <option value="">All types ({report.findings.length})</option>
          {[...counts].map(([t, list]) => (
            <option key={t} value={t}>
              {FINDING_LABELS[t]} ({list.length})
            </option>
          ))}
        </select>
        <select
          aria-label="Severity"
          value={severity}
          onChange={(e) => setSeverity(e.target.value as Severity | '')}
        >
          <option value="">Any severity</option>
          {SEVERITY_ORDER.map((s) => (
            <option key={s} value={s}>
              {SEVERITY[s].label}
            </option>
          ))}
        </select>
        <output>{plural(rows.length, 'finding')}</output>
      </div>
      <Panel>
        <div style={{ margin: '0 -16px -16px' }}>
          {rows.length === 0 && <p className="empty">No finding matches.</p>}
          {rows.slice(0, limit).map((f) => (
            <FindingItem
              key={f.id}
              finding={f}
              advisory={advisories.get(`${f.dependency}|${f.subject}`)}
              describe={describe}
            />
          ))}
        </div>
      </Panel>
      {rows.length > limit && (
        <div>
          <button type="button" className="button" onClick={() => setLimit(limit + 200)}>
            Show more
          </button>
        </div>
      )}
    </div>
  );
}

export function FindingItem({
  finding: f,
  advisory,
  describe,
}: {
  finding: Finding;
  advisory: Loaded['report']['vulnerabilities'][number] | undefined;
  describe: Loaded['describe'];
}) {
  return (
    <details className="item">
      <summary>
        <SeverityBadge severity={f.severity} />
        <span className="grow">
          {f.title}
          {advisory && <span className="muted"> {advisory.summary}</span>}
        </span>
        {f.basis === 'heuristic' && (
          <span className="tag" title="A pattern worth reviewing, not proof of a problem">
            needs review
          </span>
        )}
        <span className="muted">{FINDING_LABELS[f.type]}</span>
      </summary>
      <div className="body">
        <p>{f.description}</p>
        <dl>
          <dt>Package</dt>
          <dd>
            <DependencyLink id={f.dependency} />
          </dd>
          {advisory && (
            <>
              <dt>Advisory</dt>
              <dd>{[advisory.id, ...advisory.aliases].join(', ')}</dd>
              {advisory.cvss && (
                <>
                  <dt>CVSS</dt>
                  <dd>
                    {advisory.cvss.score} <code className="muted">{advisory.cvss.vector}</code>
                  </dd>
                </>
              )}
              <dt>Affected</dt>
              <dd>{advisory.affectedRanges.join(' or ') || 'not stated'}</dd>
              <dt>Fixed in</dt>
              <dd>
                {advisory.recommendedVersion ? (
                  <>
                    {advisory.recommendedVersion}
                    {advisory.fixedVersions.length > 1 && (
                      <span className="muted"> (all: {advisory.fixedVersions.join(', ')})</span>
                    )}
                  </>
                ) : (
                  'no fixed release is known'
                )}
              </dd>
              <dt>Reached through</dt>
              <dd>
                {advisory.paths.slice(0, 5).map((p) => (
                  <div key={p.join()} className="path">
                    {describe(p)}
                  </div>
                ))}
                {advisory.paths.length > 5 && (
                  <span className="muted">and {advisory.paths.length - 5} more</span>
                )}
              </dd>
              <dt>Published</dt>
              <dd>{date(advisory.publishedAt)}</dd>
              <dt>Sources</dt>
              <dd>
                {advisory.sources.map((s, i) => (
                  <span key={`${s.source}${s.url}`}>
                    {i > 0 && ', '}
                    <External href={s.url}>{s.source}</External>
                  </span>
                ))}
              </dd>
            </>
          )}
        </dl>
        {!advisory && <EvidenceList items={f.evidence} />}
      </div>
    </details>
  );
}

function Recommendations({ loaded: { report } }: SectionProps) {
  const [type, setType] = useState('');
  const types = Map.groupBy(report.recommendations, (r) => r.type);
  const findings = useMemo(() => new Map(report.findings.map((f) => [f.id, f])), [report]);
  const rows = report.recommendations.filter((r) => !type || r.type === type);
  return (
    <div className="stack">
      <div className="filters">
        <select aria-label="Type" value={type} onChange={(e) => setType(e.target.value)}>
          <option value="">All kinds ({report.recommendations.length})</option>
          {[...types].map(([t, list]) => (
            <option key={t} value={t}>
              {RECOMMENDATION_LABELS[t]} ({list.length})
            </option>
          ))}
        </select>
        <span className="muted">
          DepCheck never changes dependencies itself. Review each step before applying it.
        </span>
      </div>
      <Panel>
        <div style={{ margin: '0 -16px -16px' }}>
          {rows.length === 0 && <p className="empty">No recommendations.</p>}
          {rows.map((r) => (
            <details key={r.id} className="item">
              <summary>
                <SeverityBadge
                  severity={
                    ({ urgent: 'critical', high: 'high', medium: 'medium', low: 'low' } as const)[
                      r.priority
                    ]
                  }
                >
                  {{ urgent: 'Urgent', high: 'High', medium: 'Medium', low: 'Low' }[r.priority]}
                </SeverityBadge>
                <span className="grow">{r.title}</span>
                {r.breaking === 'likely' && <span className="tag">may break</span>}
                <span className="muted">
                  {r.resolves.length > 0
                    ? `resolves ${r.resolves.length}`
                    : RECOMMENDATION_LABELS[r.type]}
                </span>
              </summary>
              <div className="body">
                <p>{r.rationale}</p>
                {r.steps.length > 0 && (
                  <>
                    <h3>Steps</h3>
                    <ol>
                      {r.steps.map((s) => (
                        <li key={s}>{s}</li>
                      ))}
                    </ol>
                  </>
                )}
                {r.alternatives.length > 0 && (
                  <>
                    <h3>Alternatives</h3>
                    <ul className="evidence">
                      {r.alternatives.map((a) => (
                        <li key={a.name}>
                          <External href={a.url}>{a.name}</External>
                          {a.note && <span className="muted"> – {a.note}</span>}
                        </li>
                      ))}
                    </ul>
                  </>
                )}
                <dl>
                  <dt>Package</dt>
                  <dd>
                    <DependencyLink id={r.dependency} />
                  </dd>
                  <dt>Breaking change</dt>
                  <dd>{r.breaking}, judged by version conventions</dd>
                  <dt>Confidence</dt>
                  <dd>{r.confidence}</dd>
                  {r.resolves.length > 0 && (
                    <>
                      <dt>Resolves</dt>
                      <dd>
                        {r.resolves.map((id) => (
                          <div key={id}>{findings.get(id)?.title ?? id}</div>
                        ))}
                      </dd>
                    </>
                  )}
                </dl>
                <h3>Evidence</h3>
                <EvidenceList items={r.evidence} />
              </div>
            </details>
          ))}
        </div>
      </Panel>
    </div>
  );
}

function Licenses({ loaded: { report } }: SectionProps) {
  const [category, setCategory] = useState('');
  const groups = Map.groupBy(report.dependencies, (d) => d.license.category);
  const licenses = [
    ...Map.groupBy(
      report.dependencies.filter((d) => !category || d.license.category === category),
      (d) => d.license.expression ?? d.license.declared ?? 'Unknown',
    ),
  ];
  const flagged = report.findings.filter((f) => f.type === 'license');
  return (
    <div className="stack">
      <div className="columns">
        <Panel title="Packages by category">
          <Bars
            items={(Object.keys(LICENSE_LABELS) as (keyof typeof LICENSE_LABELS)[])
              .filter((c) => groups.has(c))
              .map((c) => ({
                key: c,
                label: (
                  <button
                    type="button"
                    className="link"
                    aria-pressed={c === category}
                    onClick={() => setCategory(c === category ? '' : c)}
                  >
                    {LICENSE_LABELS[c]}
                  </button>
                ),
                value: groups.get(c)!.length,
              }))}
          />
          <p className="muted small">Declared by package authors. This is not legal advice.</p>
        </Panel>
        <Panel title="Needs attention" flush>
          <DataTable
            rows={flagged}
            rowKey={(f) => f.id}
            empty="No licence findings."
            columns={[
              { title: 'Package', render: (f) => <DependencyLink id={f.dependency} /> },
              { title: 'Finding', render: (f) => f.title },
            ]}
          />
        </Panel>
      </div>
      <Panel
        title={
          category
            ? `Licences: ${LICENSE_LABELS[category as keyof typeof LICENSE_LABELS]}`
            : 'Licences'
        }
        flush
      >
        <DataTable
          rows={licenses}
          rowKey={([name]) => name}
          initialSort="Packages"
          columns={[
            {
              title: 'Licence',
              sort: ([name]) => name,
              render: ([name]) => <span className="name">{name}</span>,
            },
            {
              title: 'Category',
              fit: true,
              sort: ([, list]) => list[0]!.license.category,
              render: ([, list]) => LICENSE_LABELS[list[0]!.license.category],
            },
            {
              title: 'Packages',
              fit: true,
              descending: true,
              sort: ([, list]) => list.length,
              render: ([, list]) => <span className="num">{list.length}</span>,
            },
            {
              title: 'Used by',
              render: ([, list]) => (
                <>
                  {list.slice(0, 4).map((d, i) => (
                    <span key={d.key}>
                      {i > 0 && ', '}
                      <DependencyLink id={d.key} />
                    </span>
                  ))}
                  {list.length > 4 && <span className="muted"> and {list.length - 4} more</span>}
                </>
              ),
            },
          ]}
        />
      </Panel>
    </div>
  );
}

const RANGES = { 30: 'Last 30 days', 90: 'Last 90 days', 365: 'Last year', 3650: 'All time' };

function History({ project }: { project: Project }) {
  const [days, setDays] = useState(90);
  const latest = project.latestScan?.id;
  const trends = useQuery({
    queryKey: ['trends', project.id, days, latest],
    queryFn: () => api.projects.trends(project.id, days),
    placeholderData: (p) => p,
  });
  const scans = useQuery({
    queryKey: ['scans', project.id, latest],
    queryFn: () => api.projects.scans(project.id, { limit: 50 }),
  });
  const [chosen, setChosen] = useState<string[]>([]);
  return (
    <div className="stack">
      <div className="filters">
        <select aria-label="Period" value={days} onChange={(e) => setDays(Number(e.target.value))}>
          {Object.entries(RANGES).map(([value, label]) => (
            <option key={value} value={value}>
              {label}
            </option>
          ))}
        </select>
        {project.defaultBranch && <span className="muted">Branch {project.defaultBranch}</span>}
      </div>
      <Load query={trends}>
        {({ points }) => {
          const total = (v: Record<Severity, number>) =>
            SEVERITY_ORDER.reduce((n, s) => n + v[s], 0);
          return points.length === 0 ? (
            <Panel>
              <p className="empty">No scans in this period.</p>
            </Panel>
          ) : (
            <div className="columns">
              <Panel title="Health score">
                <LineChart
                  label="Health score"
                  max={100}
                  points={points.map((p) => ({
                    at: p.at,
                    value: p.healthScore,
                    note: (
                      <div className="muted">
                        {Math.round(p.healthConfidence * 100)}% of evidence available
                      </div>
                    ),
                  }))}
                />
              </Panel>
              <Panel title="Known advisories">
                <LineChart
                  label="Advisories"
                  points={points.map((p) => ({
                    at: p.at,
                    value: total(p.vulnerabilities),
                    note: SEVERITY_ORDER.filter((s) => p.vulnerabilities[s] > 0).map((s) => (
                      <div key={s}>
                        <SeverityBadge severity={s}>
                          {SEVERITY[s].label} {p.vulnerabilities[s]}
                        </SeverityBadge>
                      </div>
                    )),
                  }))}
                />
              </Panel>
              <Panel title="Dependencies">
                <LineChart
                  label="Dependencies"
                  points={points.map((p) => ({ at: p.at, value: p.dependencies }))}
                />
              </Panel>
              <Panel title="Outdated direct dependencies">
                <LineChart
                  label="Outdated"
                  points={points.map((p) => ({ at: p.at, value: p.outdated }))}
                />
              </Panel>
            </div>
          );
        }}
      </Load>
      {chosen.length === 2 && scans.data && (
        <Difference
          scans={scans.data.items.filter((s) => chosen.includes(s.id)).map((s) => s.id)}
        />
      )}
      <Panel
        title="Scans"
        actions={<span className="muted">Select two to see what changed</span>}
        flush
      >
        <Load query={scans}>
          {({ items }) => (
            <DataTable
              rows={items}
              rowKey={(s) => s.id}
              empty="No scans yet."
              columns={[
                {
                  title: '',
                  fit: true,
                  render: (s) => (
                    <input
                      type="checkbox"
                      aria-label={`Select scan of ${dateTime(s.createdAt)}`}
                      disabled={
                        s.status !== 'completed' || (chosen.length === 2 && !chosen.includes(s.id))
                      }
                      checked={chosen.includes(s.id)}
                      onChange={(e) =>
                        setChosen(
                          e.target.checked ? [...chosen, s.id] : chosen.filter((c) => c !== s.id),
                        )
                      }
                    />
                  ),
                },
                { title: 'Time', fit: true, render: (s) => dateTime(s.createdAt) },
                {
                  title: 'Result',
                  render: (s) =>
                    s.status === 'completed' ? (
                      <PolicyBadge status={s.policyStatus} />
                    ) : s.status === 'failed' ? (
                      <span>Failed: {s.error}</span>
                    ) : (
                      <span className="muted">{s.status}…</span>
                    ),
                },
                {
                  title: 'Health',
                  fit: true,
                  render: (s) => (s.summary ? <Score value={s.summary.healthScore} /> : '–'),
                },
                {
                  title: 'Advisories',
                  fit: true,
                  render: (s) => (
                    <span className="num">
                      {s.summary ? total(s.summary.vulnerabilities) : '–'}
                    </span>
                  ),
                },
                {
                  title: 'Trigger',
                  fit: true,
                  render: (s) =>
                    ({ upload: 'report upload', api: 'on request', schedule: 'schedule' })[
                      s.trigger
                    ],
                },
                {
                  title: 'Branch',
                  render: (s) => (
                    <>
                      {s.branch ?? <span className="muted">–</span>}{' '}
                      {s.commit && <code className="muted">{s.commit.slice(0, 10)}</code>}
                    </>
                  ),
                },
              ]}
            />
          )}
        </Load>
      </Panel>
    </div>
  );
}
const total = (v: Record<Severity, number>) => SEVERITY_ORDER.reduce((n, s) => n + v[s], 0);

/** `scans` holds the newer scan first, as the history does. */
function Difference({ scans: [after, before] }: { scans: string[] }) {
  const diff = useQuery({
    queryKey: ['diff', before, after],
    queryFn: () => api.scans.diff(before!, after!),
  });
  return (
    <Panel title="Changes between the selected scans" flush>
      <Load query={diff}>
        {(d) => (
          <>
            <div className="content row" style={{ padding: '0 16px 12px', gap: 24 }}>
              <span>
                <strong>{d.newVulnerabilities.length}</strong> new advisories
              </span>
              <span>
                <strong>{d.fixedVulnerabilities.length}</strong> resolved
              </span>
              <span>
                <strong>{d.newViolations.length}</strong> new policy violations
              </span>
              {d.healthDelta !== null && (
                <span>
                  Health{' '}
                  <strong>
                    {d.healthDelta > 0 ? '+' : ''}
                    {d.healthDelta}
                  </strong>
                </span>
              )}
            </div>
            {d.newVulnerabilities.length > 0 && (
              <DataTable
                rows={d.newVulnerabilities}
                rowKey={(v) => v.id + v.dependency}
                columns={[
                  {
                    title: 'New advisory',
                    fit: true,
                    render: (v) => <SeverityBadge severity={v.severity} />,
                  },
                  { title: 'Package', fit: true, render: (v) => shortName(v.dependency) },
                  { title: 'Summary', render: (v) => v.summary },
                ]}
              />
            )}
            <DataTable
              rows={d.changes}
              rowKey={(c) => `${c.ecosystem}:${c.name}`}
              empty="No dependency changed."
              columns={[
                {
                  title: 'Package',
                  render: (c) => (
                    <>
                      {c.name} {c.direct && <span className="tag">direct</span>}
                    </>
                  ),
                },
                { title: 'Change', fit: true, render: (c) => c.kind },
                { title: 'Before', fit: true, render: (c) => c.from.join(', ') || '–' },
                { title: 'After', fit: true, render: (c) => c.to.join(', ') || '–' },
              ]}
            />
          </>
        )}
      </Load>
    </Panel>
  );
}

function FirstScan({ project }: { project: Project }) {
  const scans = useQuery({
    queryKey: ['scans', project.id],
    queryFn: () => api.projects.scans(project.id, { limit: 1 }),
    refetchInterval: 2000,
  });
  const last = scans.data?.items[0];
  if (last?.status === 'completed')
    queries.invalidateQueries({ queryKey: ['project', project.id] });
  if (last && (last.status === 'queued' || last.status === 'running')) {
    return (
      <Panel>
        <p className="empty" role="status">
          The first scan is {last.status === 'queued' ? 'waiting to start' : 'running'}. This page
          updates by itself.
        </p>
      </Panel>
    );
  }
  return (
    <div className="stack">
      {last?.status === 'failed' && (
        <div className="notice error">The last scan failed: {last.error}</div>
      )}
      <ScanForm project={project} title="Scan this project" />
    </div>
  );
}

function ScanForm({ project, title }: { project: Project; title: string }) {
  const [files, setFiles] = useState<Record<string, string>>({});
  const [started, setStarted] = useState(false);
  const { busy, failure, run } = useAction();
  if (!useRole('writer'))
    return (
      <Panel>
        <p className="empty">
          Your token may only read. Ask for one with the writer role to start scans.
        </p>
      </Panel>
    );
  return (
    <Panel title={title}>
      <div className="stack">
        <ManifestPicker onChange={setFiles} />
        {failure}
        <div className="row">
          <button
            type="button"
            className="button primary"
            disabled={busy || Object.keys(files).length === 0}
            onClick={() =>
              run(async () => {
                await api.projects.scan(project.id, {
                  files,
                  ...(project.defaultBranch ? { branch: project.defaultBranch } : {}),
                });
                setStarted(true);
                await queries.invalidateQueries({ queryKey: ['scans', project.id] });
              })
            }
          >
            Scan
          </button>
          {started && (
            <span className="muted" role="status">
              Queued. Results appear here when the scan has finished.
            </span>
          )}
        </div>
      </div>
    </Panel>
  );
}

function ProjectSettings({ project }: { project: Project }) {
  const [name, setName] = useState(project.name);
  const [branch, setBranch] = useState(project.defaultBranch ?? '');
  const [scheduled, setScheduled] = useState(project.scheduled);
  const [confirmation, setConfirmation] = useState('');
  const [saved, setSaved] = useState(false);
  const canWrite = useRole('writer');
  const canDelete = useRole('admin');
  const [, navigate] = useLocation();
  const save = useAction();
  const remove = useAction();
  return (
    <div className="stack">
      <Panel title="Project">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            setSaved(false);
            save.run(async () => {
              queries.setQueryData(
                ['project', project.id],
                await api.projects.update(project.id, {
                  name,
                  scheduled,
                  defaultBranch: branch.trim() || null,
                }),
              );
              queries.invalidateQueries({ queryKey: ['projects'] });
              setSaved(true);
            });
          }}
        >
          <fieldset disabled={!canWrite} className="stack">
            <label className="field" style={{ maxWidth: 420 }}>
              <span>Name</span>
              <input
                required
                maxLength={200}
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </label>
            <label className="field" style={{ maxWidth: 420 }}>
              <span>
                Default branch: scans of other branches are kept but do not count as current
              </span>
              <input
                value={branch}
                placeholder="Any branch"
                onChange={(e) => setBranch(e.target.value)}
              />
            </label>
            <label className="check">
              <input
                type="checkbox"
                checked={scheduled}
                onChange={(e) => setScheduled(e.target.checked)}
              />{' '}
              Check again on a schedule
            </label>
            <p className="muted small">
              Scheduled scans use the files last submitted to the server. Projects that only receive
              reports from CI have none.
            </p>
            {save.failure}
            <div className="row">
              <button type="submit" className="button primary" disabled={save.busy}>
                Save
              </button>
              {saved && (
                <span className="muted" role="status">
                  Saved
                </span>
              )}
            </div>
          </fieldset>
        </form>
      </Panel>
      <ScanForm project={project} title="Scan new files" />
      {canDelete && (
        <Panel title="Delete project">
          <p>This removes the project with its whole scan history. It cannot be undone.</p>
          <div className="row">
            <input
              aria-label="Type the project name to confirm"
              placeholder={`Type “${project.name}” to confirm`}
              value={confirmation}
              onChange={(e) => setConfirmation(e.target.value)}
              style={{ width: 320 }}
            />
            <button
              type="button"
              className="button danger"
              disabled={confirmation !== project.name || remove.busy}
              onClick={() =>
                remove.run(async () => {
                  await api.projects.delete(project.id);
                  navigate('/projects');
                  queries.removeQueries({ queryKey: ['project', project.id] });
                  queries.invalidateQueries();
                })
              }
            >
              Delete
            </button>
          </div>
          {remove.failure}
        </Panel>
      )}
    </div>
  );
}
