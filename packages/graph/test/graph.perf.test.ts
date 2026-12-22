import type { DependencyEdge } from '@depcheck/core';
import { DependencyGraph } from '@depcheck/graph';
import { expect, it } from 'vitest';

/** A layered graph shaped like large monorepos: 50k packages, 250k edges. */
function large(packages: number, fanout: number, projects: number) {
  let seed = 1;
  const random = (n: number) => {
    seed = (seed * 48271) % 2147483647;
    return seed % n;
  };
  const dependencies = Array.from({ length: packages }, (_, i) => ({
    key: `npm:p${i}@1.0.0`,
    ecosystem: 'npm',
    name: `p${i}`,
    version: '1.0.0',
  }));
  const importers = Array.from({ length: projects }, (_, i) => ({
    id: `project:${i}`,
    name: `${i}`,
  }));
  const edges: DependencyEdge[] = [];
  for (let i = 0; i < packages; i++) {
    edges.push({
      from: i < projects * 20 ? importers[i % projects]!.id : dependencies[random(i)]!.key,
      to: dependencies[i]!.key,
      scope: 'production',
    });
    for (let k = 1; k < fanout; k++) {
      const to = i + 1 + random(2000);
      if (to < packages)
        edges.push({ from: dependencies[i]!.key, to: dependencies[to]!.key, scope: 'production' });
    }
  }
  return { dependencies, importers, edges };
}

it('analyses a 50,000 package graph within seconds', () => {
  const input = large(50_000, 5, 100);
  const timings: Record<string, number> = {};
  const measure = <T>(name: string, run: () => T): T => {
    const start = performance.now();
    const result = run();
    timings[name] = Math.round(performance.now() - start);
    return result;
  };
  const graph = measure('build', () => new DependencyGraph(input));
  measure('reachability', () => graph.dependencyCount('npm:p0@1.0.0'));
  measure('dominators', () => graph.singlePointsOfFailure(10));
  measure('shared', () => graph.sharedDependencies());
  measure('1000 path queries', () => {
    for (let i = 0; i < 1000; i++) graph.paths(`npm:p${49_999 - i}@1.0.0`, 3);
  });
  measure('neighbourhood', () => graph.neighbourhood('project:0', { depth: 3, maxNodes: 300 }));
  console.table(timings);
  expect(timings.build).toBeLessThan(3000);
  expect(timings.reachability).toBeLessThan(10_000);
  expect(timings.dominators).toBeLessThan(15_000);
  expect(timings['1000 path queries']).toBeLessThan(5000);
});
