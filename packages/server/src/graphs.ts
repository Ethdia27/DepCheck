import { type ScanReport, type Severity, severityRank } from '@depcheck/core';
import { DependencyGraph, type NodeRisk, riskyPaths, type Subgraph } from '@depcheck/graph';
import type { Graph, GraphInsights } from '@depcheck/sdk/client';

interface LoadedGraph {
  graph: DependencyGraph;
  health: Map<string, number | null>;
  severity: Map<string, Severity>;
  direct: Set<string>;
  names: Map<string, string>;
  risks: Map<string, NodeRisk>;
}

function build(report: ScanReport): LoadedGraph {
  const importers = report.snapshots.flatMap((s) => s.importers);
  const attributes = (of: (d: ScanReport['dependencies'][number]) => string[]) =>
    new Map(report.dependencies.map((d) => [d.key, of(d)] as const));
  const affected = Map.groupBy(report.vulnerabilities, (v) => v.dependency);
  const severity = new Map<string, Severity>();
  for (const [key, list] of affected) {
    severity.set(
      key,
      list.map((v) => v.severity).reduce((a, b) => (severityRank(b) > severityRank(a) ? b : a)),
    );
  }
  for (const v of report.vulnerabilities) severity.set(`vulnerability:${v.id}`, v.severity);
  const risks = new Map<string, NodeRisk>();
  const weight: Record<Severity, number> = {
    critical: 95,
    high: 75,
    medium: 45,
    low: 20,
    unknown: 40,
  };
  for (const d of report.dependencies) {
    const worst = severity.get(d.key);
    if (worst) {
      const count = affected.get(d.key)!.length;
      risks.set(d.key, {
        risk: weight[worst],
        reason: `${d.name}@${d.version} has ${count === 1 ? 'an advisory' : `${count} advisories`}, at worst ${worst}`,
      });
    } else if (d.health.overall !== null && d.health.confidence >= 0.5 && d.health.overall < 40) {
      risks.set(d.key, {
        risk: (100 - d.health.overall) / 2,
        reason: `${d.name}@${d.version} scores ${d.health.overall} for health`,
      });
    }
  }
  return {
    graph: new DependencyGraph({
      importers,
      dependencies: report.dependencies,
      edges: report.edges,
      vulnerabilities: attributes((d) => (affected.get(d.key) ?? []).map((v) => v.id)),
      maintainers: attributes((d) => d.maintainers),
      licenses: attributes((d) => d.license.ids),
    }),
    health: new Map(report.dependencies.map((d) => [d.key, d.health.overall])),
    direct: new Set(report.dependencies.filter((d) => d.direct).map((d) => d.key)),
    names: new Map(importers.map((i) => [i.id, i.name])),
    severity,
    risks,
  };
}

/** Builds graphs from stored reports and keeps the most recent ones. */
export class Graphs {
  readonly #cache = new Map<string, Promise<LoadedGraph>>();
  constructor(private readonly capacity = 16) {}

  load(scanId: string, report: () => Promise<ScanReport>): Promise<LoadedGraph> {
    const existing = this.#cache.get(scanId);
    if (existing) {
      this.#cache.delete(scanId);
      this.#cache.set(scanId, existing);
      return existing;
    }
    const loading = report().then(build);
    this.#cache.set(scanId, loading);
    loading.catch(() => this.#cache.delete(scanId));
    if (this.#cache.size > this.capacity) this.#cache.delete(this.#cache.keys().next().value!);
    return loading;
  }
}

export function excerpt(
  loaded: LoadedGraph,
  { focus, depth, limit }: { focus?: string | undefined; depth: number; limit: number },
): Graph | null {
  const { graph, health, severity, direct, names, risks } = loaded;
  if (focus !== undefined && !graph.has(focus)) return null;
  const importance = (id: string) =>
    (risks.get(id)?.risk ?? 0) * 10 +
    (direct.has(id) ? 100 : 0) +
    (100 - (health.get(id) ?? 100)) / 10;
  const part: Subgraph =
    focus === undefined
      ? graph.overview(importance, limit)
      : graph.neighbourhood(focus, { depth, maxNodes: limit, attributes: true });
  const { size } = graph;
  return {
    nodes: part.nodes.map((n) => ({
      id: n.id,
      kind: n.kind,
      label: names.get(n.id) ?? n.label,
      health: health.get(n.id) ?? null,
      severity: severity.get(n.id) ?? null,
      direct: direct.has(n.id),
    })),
    links: part.links.map(({ from, to, kind }) => ({ from, to, kind })),
    truncated: part.truncated,
    total: { nodes: size.dependencies, edges: size.edges },
  };
}

export const insights = ({ graph, risks }: LoadedGraph): GraphInsights => ({
  singlePointsOfFailure: graph
    .singlePointsOfFailure(15)
    .map(({ id, exclusiveDependencies, dependents }) => ({
      id,
      exclusiveDependencies,
      dependents,
    })),
  riskyPaths: riskyPaths(graph, risks, 15),
  cycles: graph.cycles().slice(0, 20),
});
