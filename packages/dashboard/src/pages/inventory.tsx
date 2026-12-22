import { useInfiniteQuery } from '@tanstack/react-query';
import { useDeferredValue } from 'react';
import { useSearchParams } from 'wouter';
import { api } from '../api.js';
import { DataTable, Load, Panel, Score, SeverityBadge } from '../ui.js';
import { ProjectLinks } from './home.js';

const SORTS = { projects: 'Most used', health: 'Lowest health', name: 'Name' } as const;

export function InventoryPage() {
  const [params, setParams] = useSearchParams();
  const search = params.get('q') ?? '';
  const ecosystem = params.get('ecosystem') ?? '';
  const vulnerable = params.get('vulnerable') === 'true';
  const sort = (params.get('sort') ?? 'projects') as keyof typeof SORTS;
  const change = (name: string, value: string) =>
    setParams(
      (p) => {
        value ? p.set(name, value) : p.delete(name);
        return p;
      },
      { replace: true },
    );
  const query = { search: useDeferredValue(search), ecosystem, vulnerable, sort };
  const inventory = useInfiniteQuery({
    queryKey: ['inventory', query],
    initialPageParam: '',
    queryFn: ({ pageParam }) =>
      api.organization.inventory({
        limit: 100,
        sort,
        ...(query.search ? { search: query.search } : {}),
        ...(ecosystem ? { ecosystem } : {}),
        ...(vulnerable ? { vulnerable } : {}),
        ...(pageParam ? { cursor: pageParam } : {}),
      }),
    getNextPageParam: (last) => last.nextCursor,
    placeholderData: (previous) => previous,
  });
  return (
    <>
      <div className="heading">
        <h1>Dependency inventory</h1>
      </div>
      <div className="stack">
        <div className="filters">
          <input
            type="search"
            placeholder="Package name"
            aria-label="Package name"
            value={search}
            onChange={(e) => change('q', e.target.value)}
          />
          <select
            aria-label="Ecosystem"
            value={ecosystem}
            onChange={(e) => change('ecosystem', e.target.value)}
          >
            <option value="">All ecosystems</option>
            {['npm', 'pypi', 'cargo', 'maven', 'nuget'].map((e) => (
              <option key={e}>{e}</option>
            ))}
          </select>
          <select aria-label="Order" value={sort} onChange={(e) => change('sort', e.target.value)}>
            {Object.entries(SORTS).map(([value, label]) => (
              <option key={value} value={value}>
                {label}
              </option>
            ))}
          </select>
          <label className="check">
            <input
              type="checkbox"
              checked={vulnerable}
              onChange={(e) => change('vulnerable', e.target.checked ? 'true' : '')}
            />{' '}
            With advisories
          </label>
        </div>
        <Panel flush>
          <Load query={inventory}>
            {({ pages }) => (
              <DataTable
                rows={pages.flatMap((p) => p.items)}
                rowKey={(i) => i.key}
                empty="No dependency matches."
                columns={[
                  {
                    title: 'Package',
                    render: (i) => (
                      <>
                        <span className="name">{i.name}</span>{' '}
                        <span className="muted">{i.version}</span>
                      </>
                    ),
                  },
                  { title: 'Ecosystem', fit: true, render: (i) => i.ecosystem },
                  { title: 'Health', fit: true, render: (i) => <Score value={i.health} /> },
                  {
                    title: 'Advisories',
                    fit: true,
                    render: (i) =>
                      i.worstSeverity ? (
                        <SeverityBadge severity={i.worstSeverity}>
                          <span className="num">{i.vulnerabilities}</span>
                        </SeverityBadge>
                      ) : (
                        <span className="muted">none known</span>
                      ),
                  },
                  {
                    title: 'Licence',
                    render: (i) => i.license ?? <span className="muted">unknown</span>,
                  },
                  { title: 'Used by', render: (i) => <ProjectLinks projects={i.projects} /> },
                ]}
              />
            )}
          </Load>
        </Panel>
        {inventory.hasNextPage && (
          <div>
            <button
              type="button"
              className="button"
              disabled={inventory.isFetchingNextPage}
              onClick={() => inventory.fetchNextPage()}
            >
              Show more
            </button>
          </div>
        )}
      </div>
    </>
  );
}
