import { type DependencyEdge, getEcosystem, groupBy, versionChange } from '@depcheck/core';
import type { DependencyGraph } from './graph.js';

export interface Conflict {
  type: 'range-not-satisfied' | 'mediated-down' | 'unmet-peer' | 'duplicate-majors';
  /** Dependency key the conflict is about. */
  dependency: string;
  message: string;
  requiredBy: string[];
}

interface VersionNode {
  key: string;
  ecosystem: string;
  name: string;
  version: string;
  source?: { type: string };
}

/** Requirements that the selected versions do not meet, and duplicated majors. */
export function findConflicts(
  dependencies: readonly VersionNode[],
  edges: readonly DependencyEdge[],
): Conflict[] {
  const byKey = new Map(dependencies.map((d) => [d.key, d]));
  const conflicts = new Map<string, Conflict>();
  const add = (type: Conflict['type'], dependency: string, message: string, by: string) => {
    const id = `${type}\0${dependency}\0${message}`;
    const existing = conflicts.get(id);
    if (!existing) conflicts.set(id, { type, dependency, message, requiredBy: [by] });
    else if (!existing.requiredBy.includes(by)) existing.requiredBy.push(by);
  };

  for (const edge of edges) {
    const target = byKey.get(edge.to);
    if (!target || !edge.range || (target.source && target.source.type !== 'registry')) continue;
    const { versioning } = getEcosystem(target.ecosystem);
    // Tags, URLs and workspace protocols are not version ranges.
    if (!versioning.isValidRange(edge.range) || !versioning.isValid(target.version)) continue;
    const preferred = versioning.preferredVersion(edge.range);
    if (preferred !== null && versioning.isValid(preferred)) {
      if (versioning.compare(target.version, preferred) < 0) {
        add(
          'mediated-down',
          edge.to,
          `requires ${preferred} but ${target.version} was selected`,
          edge.from,
        );
      }
    } else if (!versioning.satisfies(target.version, edge.range)) {
      add(
        edge.scope === 'peer' ? 'unmet-peer' : 'range-not-satisfied',
        edge.to,
        `requires ${edge.range} but ${target.version} is installed`,
        edge.from,
      );
    }
  }

  for (const versions of groupBy(dependencies, (d) => `${d.ecosystem}:${d.name}`).values()) {
    if (versions.length < 2) continue;
    const { versioning } = getEcosystem(versions[0]!.ecosystem);
    const sorted = [...versions].sort((a, b) => versioning.compare(b.version, a.version));
    const newest = sorted[0]!;
    for (const older of sorted.slice(1)) {
      if (versionChange(versioning, older.version, newest.version) !== 'major') continue;
      add('duplicate-majors', older.key, `is installed next to ${newest.version}`, newest.key);
    }
  }
  return [...conflicts.values()];
}

export interface UpgradePlan {
  target: string;
  toVersion: string;
  /**
   * - `direct`: change the requirement in the project itself.
   * - `refresh`: every requirement already allows it; update the lockfile.
   * - `parents`: some parents pin an older range and must move first.
   */
  kind: 'direct' | 'refresh' | 'parents';
  /** Edges whose range excludes `toVersion`. */
  blockers: DependencyEdge[];
  /** Edges from packages whose requirement is not known. */
  unknown: DependencyEdge[];
  /** Direct dependencies through which the blockers are reached. */
  entryPoints: string[];
}

/**
 * Whether a requirement lets the package manager arrive at `version` or newer
 * on its own. Maven and NuGet pick the stated minimum, so a requirement on an
 * older version holds the package back even though it does not forbid newer.
 */
export function requirementAllows(ecosystem: string, range: string, version: string): boolean {
  const { versioning } = getEcosystem(ecosystem);
  if (!versioning.isValidRange(range)) return true;
  const preferred = versioning.preferredVersion(range);
  if (preferred !== null && versioning.isValid(preferred)) {
    return versioning.compare(preferred, version) >= 0;
  }
  return versioning.satisfies(version, range);
}

/** Works out what has to change before `target` can move to `toVersion`. */
export function planUpgrade(
  graph: DependencyGraph,
  target: string,
  toVersion: string,
  /** Supplies ranges that the lockfile does not record. */
  rangeOf: (edge: DependencyEdge) => string | undefined = (e) => e.range,
): UpgradePlan {
  const ecosystem = target.slice(0, target.indexOf(':'));
  const isProject = (id: string) => id.startsWith('project:');
  const incoming = graph.dependentsOf(target);
  const blockers: DependencyEdge[] = [];
  const unknown: DependencyEdge[] = [];
  for (const edge of incoming) {
    const range = edge.range ?? rangeOf(edge);
    if (range === undefined) {
      // In a project, an unrecorded requirement is usually an exact pin.
      (isProject(edge.from) ? blockers : unknown).push(edge);
    } else if (!requirementAllows(ecosystem, range, toVersion)) blockers.push({ ...edge, range });
  }
  // With Maven and NuGet the project's own requirement beats transitive ones.
  const projectWins = ecosystem === 'maven' || ecosystem === 'nuget';
  const parents =
    projectWins && incoming.some((e) => isProject(e.from))
      ? []
      : blockers.filter((e) => !isProject(e.from));
  const entryPoints = new Set<string>();
  for (const { from } of parents) {
    for (const route of graph.paths(from, 3)) if (route[1]) entryPoints.add(route[1]);
  }
  const kind = parents.length > 0 ? 'parents' : blockers.length > 0 ? 'direct' : 'refresh';
  return { target, toVersion, kind, blockers, unknown, entryPoints: [...entryPoints] };
}

export interface RiskyPath {
  path: string[];
  risk: number;
  reasons: string[];
}

export interface NodeRisk {
  /** 0–100 */
  risk: number;
  reason: string;
}

/**
 * Ranks routes by the risk of the package at their end, discounted when the
 * route only exists during development and raised for risky stops on the way.
 */
export function riskyPaths(
  graph: DependencyGraph,
  risks: ReadonlyMap<string, NodeRisk>,
  limit = 10,
): RiskyPath[] {
  return [...risks]
    .filter(([id, { risk }]) => risk > 0 && graph.has(id))
    .flatMap(([id, { risk, reason }]) => {
      const path = graph.paths(id, 1)[0];
      if (!path) return [];
      const through = path.slice(1, -1).flatMap((p) => {
        const other = risks.get(p);
        return other && other.risk > 0 ? [other] : [];
      });
      const production = graph.isProduction(id);
      const raised = through.reduce(
        (total, o) => total + (100 - total) * (o.risk / 100) * 0.25,
        risk,
      );
      return [
        {
          path,
          risk: Math.round(raised * (production ? 1 : 0.5)),
          reasons: [
            reason,
            ...through.map((o) => o.reason),
            ...(production ? [] : ['only reachable through development dependencies']),
          ],
        },
      ];
    })
    .sort((a, b) => b.risk - a.risk || a.path.length - b.path.length)
    .slice(0, limit);
}
