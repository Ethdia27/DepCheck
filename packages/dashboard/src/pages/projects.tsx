import type { Project } from '@depcheck/sdk/client';
import { useState } from 'react';
import { Link, useLocation } from 'wouter';
import { ago, api, plural, queries, useProjects, useRole } from '../api.js';
import { readManifests } from '../manifests.js';
import { DataTable, Load, Panel, PolicyBadge, Score, useAction } from '../ui.js';

export function ProjectsPage() {
  const [search, setSearch] = useState('');
  const [adding, setAdding] = useState(false);
  const canWrite = useRole('writer');
  return (
    <>
      <div className="heading">
        <h1>Projects</h1>
        <div className="row">
          <input
            type="search"
            aria-label="Filter by name"
            placeholder="Filter by name"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
          {canWrite && (
            <button type="button" className="button primary" onClick={() => setAdding(!adding)}>
              New project
            </button>
          )}
        </div>
      </div>
      <div className="stack">
        {adding && <NewProject />}
        <Panel flush>
          <ProjectTable search={search} />
        </Panel>
      </div>
    </>
  );
}

const advisories = (p: Project) => {
  const counts = p.latestScan?.summary?.vulnerabilities;
  return counts ? Object.values(counts).reduce((a, b) => a + b, 0) : null;
};

export function ProjectTable({ search = '' }: { search?: string }) {
  const projects = useProjects();
  return (
    <Load query={projects}>
      {(all) => (
        <DataTable
          rows={all.filter((p) => p.name.toLowerCase().includes(search.trim().toLowerCase()))}
          rowKey={(p) => p.id}
          empty={all.length === 0 ? 'No projects yet.' : 'No project matches.'}
          initialSort="Name"
          columns={[
            {
              title: 'Name',
              sort: (p) => p.name,
              render: (p) => (
                <Link className="name" href={`/projects/${p.id}`}>
                  {p.name}
                </Link>
              ),
            },
            {
              title: 'Policy',
              fit: true,
              sort: (p) => ['fail', 'warn', 'pass'].indexOf(p.latestScan?.policyStatus ?? ''),
              render: (p) => <PolicyBadge status={p.latestScan?.policyStatus} />,
            },
            {
              title: 'Health',
              fit: true,
              sort: (p) => p.latestScan?.summary?.healthScore ?? null,
              render: (p) =>
                p.latestScan?.summary ? (
                  <Score
                    value={p.latestScan.summary.healthScore}
                    confidence={p.latestScan.summary.healthConfidence}
                  />
                ) : (
                  <span className="muted">–</span>
                ),
            },
            {
              title: 'Advisories',
              fit: true,
              descending: true,
              sort: advisories,
              render: (p) => {
                const v = p.latestScan?.summary?.vulnerabilities;
                return v ? (
                  <span className="num">
                    {advisories(p)}
                    {v.critical + v.high > 0 && (
                      <span className="muted"> ({v.critical + v.high} high or worse)</span>
                    )}
                  </span>
                ) : (
                  '–'
                );
              },
            },
            {
              title: 'Dependencies',
              fit: true,
              descending: true,
              sort: (p) => p.latestScan?.summary?.dependencies ?? null,
              render: (p) => (
                <span className="num">
                  {p.latestScan?.summary?.dependencies.toLocaleString() ?? '–'}
                </span>
              ),
            },
            {
              title: 'Outdated',
              fit: true,
              descending: true,
              sort: (p) => p.latestScan?.summary?.outdated ?? null,
              render: (p) => <span className="num">{p.latestScan?.summary?.outdated ?? '–'}</span>,
            },
            {
              title: 'Last scan',
              fit: true,
              descending: true,
              sort: (p) => p.latestScan?.createdAt ?? null,
              render: (p) => (
                <span className="muted">
                  {p.latestScan ? ago(p.latestScan.createdAt) : 'never'}
                </span>
              ),
            },
          ]}
        />
      )}
    </Load>
  );
}

export function ManifestPicker({
  onChange,
}: {
  onChange: (files: Record<string, string>) => void;
}) {
  const [names, setNames] = useState<string[] | null>(null);
  const pick = async (list: FileList | null) => {
    if (!list || list.length === 0) return;
    const files = await readManifests(list);
    setNames(Object.keys(files));
    onChange(files);
  };
  return (
    <div className="stack" style={{ gap: 10 }}>
      <div className="row">
        <label className="field">
          <span>Choose manifests and lockfiles</span>
          <input type="file" multiple onChange={(e) => pick(e.target.files)} />
        </label>
        <label className="field">
          <span>or a whole folder</span>
          <input
            type="file"
            ref={(e) => e?.setAttribute('webkitdirectory', '')}
            onChange={(e) => pick(e.target.files)}
          />
        </label>
      </div>
      {names && (
        <p className={names.length === 0 ? undefined : 'muted'}>
          {names.length === 0 ? (
            'None of these files is a supported manifest or lockfile.'
          ) : (
            <>
              {plural(names.length, 'file')} will be sent: {names.slice(0, 8).join(', ')}
              {names.length > 8 && ' …'}
            </>
          )}
        </p>
      )}
    </div>
  );
}

function NewProject() {
  const [name, setName] = useState('');
  const [files, setFiles] = useState<Record<string, string>>({});
  const [, navigate] = useLocation();
  const { busy, failure, run } = useAction();
  return (
    <Panel title="New project">
      <form
        className="stack"
        onSubmit={(e) => {
          e.preventDefault();
          run(async () => {
            const project = await api.projects.create(name);
            queries.invalidateQueries({ queryKey: ['projects'] });
            queries.invalidateQueries({ queryKey: ['overview'] });
            if (Object.keys(files).length > 0) await api.projects.scan(project.id, { files });
            navigate(`/projects/${project.id}`);
          });
        }}
      >
        <label className="field" style={{ maxWidth: 420 }}>
          <span>Name</span>
          <input required maxLength={200} value={name} onChange={(e) => setName(e.target.value)} />
        </label>
        <ManifestPicker onChange={setFiles} />
        <p className="muted small">
          Only manifests and lockfiles leave your computer. The server keeps them to check the
          project again on a schedule.
        </p>
        {failure}
        <div>
          <button type="submit" className="button primary" disabled={busy}>
            {Object.keys(files).length > 0 ? 'Create and scan' : 'Create'}
          </button>
        </div>
      </form>
    </Panel>
  );
}
