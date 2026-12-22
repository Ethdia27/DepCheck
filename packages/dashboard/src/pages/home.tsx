import type { FindingType } from '@depcheck/core';
import { useQuery } from '@tanstack/react-query';
import { Link } from 'wouter';
import { api, shortName } from '../api.js';
import { Bars, SeverityMix } from '../charts.js';
import { DataTable, Load, Panel, Score, SeverityBadge } from '../ui.js';
import { FINDING_LABELS, LICENSE_LABELS } from './labels.js';
import { ProjectTable } from './projects.js';

export function HomePage() {
  const overview = useQuery({ queryKey: ['overview'], queryFn: () => api.organization.overview() });
  return (
    <Load query={overview}>
      {(o) =>
        o.projects === 0 ? (
          <Welcome />
        ) : (
          <div className="stack">
            <h1>Organisation overview</h1>
            <div className="tiles">
              <Link href="/projects">
                <span>Projects</span>
                <strong>{o.projects}</strong>
                <small>
                  {o.scannedProjects === o.projects
                    ? 'all scanned'
                    : `${o.projects - o.scannedProjects} not scanned yet`}
                </small>
              </Link>
              <Link href="/inventory">
                <span>Package versions</span>
                <strong>{o.dependencies.toLocaleString()}</strong>
                <small>in use across projects</small>
              </Link>
              <div>
                <span>Mean health</span>
                <strong>{o.healthScore ?? '–'}</strong>
                <small>of direct dependencies</small>
              </div>
              <Link href="/inventory?vulnerable=true">
                <span>Critical and high advisories</span>
                <strong>{o.vulnerabilities.critical + o.vulnerabilities.high}</strong>
                <small>counted per project</small>
              </Link>
              <div>
                <span>Policy</span>
                <strong>{o.policy.fail}</strong>
                <small>
                  {o.policy.fail === 1 ? 'project fails' : 'projects fail'}, {o.policy.warn} with
                  warnings, {o.policy.pass} pass
                </small>
              </div>
            </div>

            <div className="columns">
              <Panel title="Advisories by severity">
                <SeverityMix counts={o.vulnerabilities} />
              </Panel>
              <Panel title="Licences by category">
                <Bars
                  items={Object.entries(o.licenses)
                    .sort((a, b) => b[1] - a[1])
                    .map(([key, value]) => ({
                      key,
                      label: LICENSE_LABELS[key as keyof typeof LICENSE_LABELS],
                      value,
                    }))}
                />
              </Panel>
            </div>

            <Panel title="Projects" flush>
              <ProjectTable />
            </Panel>

            <Panel title="Advisories that affect the most projects" flush>
              <DataTable
                rows={o.sharedVulnerabilities.slice(0, 10)}
                rowKey={(v) => v.id}
                empty="No known advisories in any project."
                columns={[
                  {
                    title: 'Severity',
                    fit: true,
                    render: (v) => <SeverityBadge severity={v.severity} />,
                  },
                  {
                    title: 'Advisory',
                    render: (v) => (
                      <>
                        <span className="name">{v.summary}</span>
                        <br />
                        <code className="muted">{v.id}</code>
                      </>
                    ),
                  },
                  {
                    title: 'Package',
                    render: (v) => (
                      <>
                        {v.dependencies.slice(0, 3).map(shortName).join(', ')}
                        {v.dependencies.length > 3 && ` and ${v.dependencies.length - 3} more`}
                      </>
                    ),
                  },
                  { title: 'Projects', render: (v) => <ProjectLinks projects={v.projects} /> },
                ]}
              />
            </Panel>
            <div className="columns">
              <Panel title="Packages shared by several projects" flush>
                <DataTable
                  rows={o.sharedDependencies.slice(0, 10)}
                  rowKey={(d) => `${d.ecosystem}:${d.name}`}
                  empty="No package is used by more than one project."
                  columns={[
                    {
                      title: 'Package',
                      render: (d) => (
                        <Link href={`/inventory?q=${encodeURIComponent(d.name)}`}>{d.name}</Link>
                      ),
                    },
                    {
                      title: 'Projects',
                      fit: true,
                      render: (d) => <span className="num">{d.projects}</span>,
                    },
                    {
                      title: 'Versions',
                      fit: true,
                      render: (d) => (
                        <span className="num" title={d.versions.join(', ')}>
                          {d.versions.length}
                        </span>
                      ),
                    },
                    {
                      title: 'Lowest health',
                      fit: true,
                      render: (d) => <Score value={d.health} />,
                    },
                  ]}
                />
              </Panel>
              <Panel title="Findings by type">
                <Bars
                  items={Object.entries(o.findings)
                    .sort((a, b) => b[1] - a[1])
                    .map(([key, value]) => ({
                      key,
                      label: FINDING_LABELS[key as FindingType],
                      value,
                    }))}
                />
              </Panel>
            </div>
          </div>
        )
      }
    </Load>
  );
}

export const ProjectLinks = ({ projects }: { projects: { id: string; name: string }[] }) => (
  <span title={projects.map((p) => p.name).join(', ')}>
    {projects.slice(0, 3).map((p, i) => (
      <span key={p.id} className="nowrap">
        <Link href={`/projects/${p.id}`}>{p.name}</Link>
        {i < Math.min(3, projects.length) - 1 && ', '}
      </span>
    ))}
    {projects.length > 3 && ` and ${projects.length - 3} more`}
  </span>
);

const Welcome = () => (
  <div className="stack">
    <h1>Welcome to DepCheck</h1>
    <Panel title="Add your first project">
      <p>
        <Link href="/projects">Create a project</Link> and upload its manifests, or push a report
        from a checkout:
      </p>
      <pre>
        <code>{`export DEPCHECK_SERVER_URL=${window.location.origin}\nexport DEPCHECK_TOKEN=<a token with the writer role>\ndepcheck scan . --push`}</code>
      </pre>
    </Panel>
  </div>
);
