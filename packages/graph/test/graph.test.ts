import type { DependencyEdge, DependencyScope } from '@depcheck/core';
import { DependencyGraph, findConflicts, planUpgrade, riskyPaths } from '@depcheck/graph';
import { describe, expect, it } from 'vitest';

const key = (name: string) =>
  name.startsWith('p:')
    ? `project:${name.slice(2)}`
    : `npm:${name.includes('@') ? name : `${name}@1.0.0`}`;

/** `"a > b > c"` adds edges; a trailing `|scope` or `|scope|range` applies to all of them. */
function build(
  lines: string[],
  extra: Partial<ConstructorParameters<typeof DependencyGraph>[0]> = {},
) {
  const edges: DependencyEdge[] = [];
  const names = new Set<string>();
  for (const line of lines) {
    const [chain, scope = 'production', range] = line.split('|');
    const stops = chain!.split('>').map((s) => s.trim());
    for (const s of stops) names.add(s);
    for (let i = 1; i < stops.length; i++) {
      edges.push({
        from: key(stops[i - 1]!),
        to: key(stops[i]!),
        scope: scope as DependencyScope,
        ...(range ? { range } : {}),
      });
    }
  }
  const importers = [...names]
    .filter((n) => n.startsWith('p:'))
    .map((n) => ({ id: key(n), name: n.slice(2) }));
  const dependencies = [...names]
    .filter((n) => !n.startsWith('p:'))
    .map((n) => {
      const [name, version = '1.0.0'] = n.split('@');
      return { key: key(n), ecosystem: 'npm', name: name!, version };
    });
  return {
    graph: new DependencyGraph({ importers, dependencies, edges, ...extra }),
    dependencies,
    edges,
  };
}

describe('structure', () => {
  const { graph } = build([
    'p:app > a > b > c',
    'p:app > c',
    'a > d',
    'd > a',
    'p:app > t > u|development',
    't > c',
  ]);

  it('knows neighbours, depth and scope', () => {
    expect(graph.dependenciesOf('npm:a@1.0.0').map((e) => e.to)).toEqual([
      'npm:b@1.0.0',
      'npm:d@1.0.0',
    ]);
    expect(graph.dependentsOf('npm:c@1.0.0')).toHaveLength(3);
    expect(['a', 'b', 'c', 'u'].map((n) => graph.depth(key(n)))).toEqual([1, 2, 1, 2]);
    expect(graph.isProduction(key('c'))).toBe(true);
    expect(graph.isProduction(key('u'))).toBe(false);
  });

  it('counts reachable packages in the presence of cycles', () => {
    expect(['a', 'b', 'c', 'd'].map((n) => graph.dependencyCount(key(n)))).toEqual([3, 1, 0, 3]);
    expect(['a', 'c', 'u'].map((n) => graph.dependentCount(key(n)))).toEqual([1, 4, 1]);
    expect(graph.cycles().map((c) => c.sort())).toEqual([['npm:a@1.0.0', 'npm:d@1.0.0']]);
  });

  it('lists routes shortest first and terminates on cycles', () => {
    expect(
      graph.paths(key('c')).map((p) => p.map((n) => n.replace(/^npm:|@.*/g, '')).join('>')),
    ).toEqual(['project:app>c', 'project:app>t>c', 'project:app>a>b>c']);
    expect(graph.paths(key('c'), 1)).toHaveLength(1);
  });

  it('rejects unknown nodes', () => {
    expect(() => graph.depth('npm:nope@1')).toThrow(RangeError);
  });
});

it('agrees with a naive reachability count on random graphs', () => {
  let seed = 7;
  const random = (n: number) => {
    seed = (seed * 48271) % 2147483647;
    return seed % n;
  };
  for (let round = 0; round < 20; round++) {
    const lines = ['p:x > n0'];
    for (let i = 0; i < 60; i++) lines.push(`n${random(30)} > n${random(30)}`);
    const { graph, dependencies } = build(lines);
    for (const d of dependencies) {
      const seen = new Set([d.key]);
      for (const id of seen) for (const e of graph.dependenciesOf(id)) seen.add(e.to);
      expect(graph.dependencyCount(d.key)).toBe(seen.size - 1);
    }
  }
});

describe('several projects', () => {
  const { graph } = build(['p:web > ui > shared', 'p:api > db > shared', 'p:api > only > x > y'], {
    vulnerabilities: new Map([
      ['npm:shared@1.0.0', ['GHSA-1']],
      ['npm:x@1.0.0', ['GHSA-2']],
    ]),
    maintainers: new Map([
      ['npm:ui@1.0.0', ['ann']],
      ['npm:db@1.0.0', ['ann', 'bob']],
    ]),
  });

  it('finds shared vulnerabilities, packages and maintainers', () => {
    expect(graph.sharedAttributes('vulnerability')).toEqual([
      {
        id: 'vulnerability:GHSA-1',
        label: 'GHSA-1',
        dependencies: ['npm:shared@1.0.0'],
        projects: ['project:web', 'project:api'],
      },
    ]);
    expect(graph.sharedDependencies()).toEqual([
      { id: 'npm:shared@1.0.0', projects: ['project:web', 'project:api'] },
    ]);
    expect(graph.sharedAttributes('maintainer').map((m) => m.label)).toEqual(['ann']);
    expect(graph.projectsAffectedBy(key('x'))).toEqual(['project:api']);
  });

  it('finds single points of failure through dominators', () => {
    const points = new Map(graph.singlePointsOfFailure().map((p) => [p.id, p]));
    // "only" is the sole way to x and y; "shared" is reached independently twice.
    expect(points.get('npm:only@1.0.0')).toMatchObject({
      exclusiveDependencies: 2,
      projects: ['project:api'],
    });
    expect(points.get('npm:ui@1.0.0')).toBeUndefined();
    expect(points.get('npm:shared@1.0.0')).toMatchObject({
      exclusiveDependencies: 0,
      dependents: 2,
    });
  });

  it('extracts bounded subgraphs', () => {
    const near = graph.neighbourhood(key('shared'), { depth: 1, attributes: true });
    expect(near.nodes.map((n) => n.kind).sort()).toEqual([
      'maintainer',
      'maintainer',
      'package',
      'package',
      'package',
      'version',
      'version',
      'version',
      'vulnerability',
    ]);
    const small = graph.neighbourhood('project:api', { maxNodes: 2 });
    expect(small.nodes).toHaveLength(2);
    expect(small.truncated).toBe(true);
    const from = graph.neighbourhood('vulnerability:GHSA-1');
    expect(from.links).toContainEqual({
      from: 'npm:shared@1.0.0',
      to: 'vulnerability:GHSA-1',
      kind: 'affected-by',
    });
    const overview = graph.overview((id) => (id.includes(':y@') ? 1 : 0), 6);
    expect(overview.nodes.map((n) => n.id)).toEqual(
      expect.arrayContaining(['npm:only@1.0.0', 'npm:x@1.0.0', 'npm:y@1.0.0']),
    );
  });
});

describe('conflicts', () => {
  it('reports unmet ranges, peers and duplicate majors', () => {
    const { dependencies, edges } = build([
      'p:a > lib@1.0.0|production|^2.0.0',
      'x > react@18.0.0|peer|^17.0.0',
      'x > lib@3.0.0|production|^3.0.0',
      'x > t@1.0.0|production|latest',
    ]);
    expect(
      findConflicts(dependencies, edges).map((c) => `${c.type} ${c.dependency} ${c.message}`),
    ).toEqual([
      'range-not-satisfied npm:lib@1.0.0 requires ^2.0.0 but 1.0.0 is installed',
      'unmet-peer npm:react@18.0.0 requires ^17.0.0 but 18.0.0 is installed',
      'duplicate-majors npm:lib@1.0.0 is installed next to 3.0.0',
    ]);
  });

  it('recognises Maven mediation to an older version', () => {
    const dependency = { key: 'maven:g:a@1.0', ecosystem: 'maven', name: 'g:a', version: '1.0' };
    const edge = (range: string) => ({
      from: 'maven:g:x@1',
      to: dependency.key,
      scope: 'production' as const,
      range,
    });
    expect(findConflicts([dependency], [edge('2.0')])).toMatchObject([{ type: 'mediated-down' }]);
    expect(findConflicts([dependency], [edge('0.9')])).toEqual([]);
  });
});

describe('upgrade planning', () => {
  it('distinguishes direct changes, lockfile refreshes and blocked parents', () => {
    const direct = build(['p:a > v@1.0.0|production|1.0.0']).graph;
    expect(planUpgrade(direct, 'npm:v@1.0.0', '1.0.1').kind).toBe('direct');
    const refresh = build(['p:a > m|production|^1.0.0', 'm > v@1.0.0|production|^1.0.0']).graph;
    expect(planUpgrade(refresh, 'npm:v@1.0.0', '1.0.1').kind).toBe('refresh');
    const blocked = build(['p:a > top > m', 'm > v@1.0.0|production|~1.0.0']).graph;
    expect(planUpgrade(blocked, 'npm:v@1.0.0', '1.2.0')).toMatchObject({
      kind: 'parents',
      blockers: [{ from: 'npm:m@1.0.0' }],
      entryPoints: ['npm:top@1.0.0'],
    });
  });
});

it('ranks risky paths and discounts development-only ones', () => {
  const { graph } = build(['p:a > x > bad', 'p:a > dev > worse|development']);
  const ranked = riskyPaths(
    graph,
    new Map([
      ['npm:bad@1.0.0', { risk: 60, reason: 'high advisory' }],
      ['npm:x@1.0.0', { risk: 40, reason: 'deprecated' }],
      ['npm:worse@1.0.0', { risk: 90, reason: 'critical advisory' }],
    ]),
  );
  expect(ranked.map((r) => [r.path.at(-1), r.risk])).toEqual([
    ['npm:bad@1.0.0', 64],
    ['npm:worse@1.0.0', 45],
    ['npm:x@1.0.0', 40],
  ]);
  expect(ranked[0]!.reasons).toEqual(['high advisory', 'deprecated']);
});
