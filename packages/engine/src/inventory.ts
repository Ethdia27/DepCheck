import {
  type DependencyEdge,
  type DependencySnapshot,
  errorMessage,
  type Importer,
  type ResolvedDependency,
  type ScanWarning,
} from '@depcheck/core';
import { DependencyGraph } from '@depcheck/graph';
import { resolveProject } from '@depcheck/registries';
import { type ProjectFiles, scanFiles } from '@depcheck/scanner';
import type { ScanContext } from './context.js';

/** The merged view of every project found in one scan. */
export interface Inventory {
  snapshots: DependencySnapshot[];
  importers: Importer[];
  dependencies: ResolvedDependency[];
  edges: DependencyEdge[];
  /** Package manager by dependency key. */
  packageManagers: Map<string, string>;
  warnings: ScanWarning[];
}

/** Parses files and, where there is no lockfile, estimates versions. */
export async function takeInventory(
  files: ProjectFiles,
  only: string | undefined,
  context: ScanContext,
): Promise<Inventory> {
  const { config, registries, onProgress } = context;
  onProgress({ stage: 'discover', completed: 0, total: 1 });
  const { projects, warnings } = scanFiles(files, only ? { only } : {});
  onProgress({ stage: 'discover', completed: 1, total: 1 });

  const open = projects.filter((p) => p.resolution === 'manifest-only');
  let resolved = 0;
  const snapshots = await Promise.all(
    projects.map(async (project): Promise<DependencySnapshot> => {
      if (project.resolution !== 'manifest-only') return project;
      const registry = registries.get(project.ecosystem);
      const wanted = config.scan.resolveWithoutLockfile && !config.http.offline;
      try {
        if (registry && wanted) return await resolveProject(project, registry);
      } catch (error) {
        project.warnings.push({ code: 'resolution-failed', message: errorMessage(error) });
      } finally {
        onProgress({ stage: 'resolve', completed: ++resolved, total: open.length });
      }
      return listUnresolved(project, wanted, config.http.offline);
    }),
  );

  const importers = new Map<string, Importer>();
  const dependencies = new Map<string, ResolvedDependency>();
  const packageManagers = new Map<string, string>();
  const edges = new Map<string, DependencyEdge>();
  for (const s of snapshots) {
    for (const i of s.importers) if (!importers.has(i.id)) importers.set(i.id, i);
    for (const d of s.dependencies) {
      if (dependencies.has(d.key)) continue;
      dependencies.set(d.key, d);
      packageManagers.set(d.key, s.packageManager);
    }
    for (const e of s.edges) edges.set(`${e.from}\0${e.to}\0${e.scope}`, e);
  }
  const inventory: Inventory = {
    snapshots,
    importers: [...importers.values()],
    dependencies: [...dependencies.values()],
    edges: [...edges.values()],
    packageManagers,
    warnings,
  };
  return config.scan.includeDevelopment ? inventory : withoutDevelopment(inventory);
}

/** Records declared requirements when their versions cannot be determined. */
function listUnresolved(
  project: DependencySnapshot & { requirements?: { from: string; name: string; range: string }[] },
  attempted: boolean,
  offline: boolean,
): DependencySnapshot {
  const requirements = (project.requirements ?? []) as DependencySnapshot['unresolved'];
  return {
    ...project,
    unresolved: [
      ...project.unresolved,
      ...requirements.map(({ from, name, range, scope }) => ({
        from,
        name,
        range,
        scope,
        reason: attempted
          ? 'the registry could not be queried'
          : offline
            ? 'there is no lockfile, and versions cannot be looked up offline'
            : 'there is no lockfile and resolution is disabled',
      })),
    ],
  };
}

function withoutDevelopment(inventory: Inventory): Inventory {
  const edges = inventory.edges.filter(
    (e) => !(e.scope === 'development' && e.from.startsWith('project:')),
  );
  const graph = new DependencyGraph({ ...inventory, edges });
  const kept = new Set(
    inventory.dependencies.filter((d) => graph.depth(d.key) > 0).map((d) => d.key),
  );
  return {
    ...inventory,
    dependencies: inventory.dependencies.filter((d) => kept.has(d.key)),
    edges: edges.filter(
      (e) => kept.has(e.to) && (kept.has(e.from) || e.from.startsWith('project:')),
    ),
  };
}
