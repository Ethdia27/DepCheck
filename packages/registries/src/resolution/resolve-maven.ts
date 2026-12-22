import { errorMessage, getEcosystem, mapConcurrent, maxSatisfying } from '@depcheck/core';
import {
  MAVEN_SCOPES,
  type ParsedProject,
  type PomDependency,
  type ProjectBuilder,
} from '@depcheck/scanner';
import type { MavenRegistry } from '../adapters/maven.js';
import { type EffectiveDependency, managementKey } from './maven-model.js';
import type { ResolveOptions } from './resolve.js';

interface Node {
  from: string;
  dependency: EffectiveDependency;
  exclusions: PomDependency['exclusions'];
  depth: number;
}

const excluded = (d: PomDependency, exclusions: Node['exclusions']): boolean =>
  exclusions.some(
    (e) =>
      (e.groupId === '*' || e.groupId === d.groupId) &&
      (e.artifactId === '*' || e.artifactId === d.artifactId),
  );

/** Maven mediation: breadth first, nearest declaration wins, root manages. */
export async function resolveMaven(
  project: ParsedProject,
  registry: MavenRegistry,
  builder: ProjectBuilder,
  options: Required<ResolveOptions>,
): Promise<void> {
  const { model, localParents } = project.pom!;
  const importer = project.importers[0]!.id;
  // Modules of the same build were dropped by the parser.
  const external = new Set(project.requirements.map((r) => r.name));
  const nameOf = (d: PomDependency) => `${d.groupId}:${d.artifactId}`;
  const { versioning } = getEcosystem('maven');

  let root: Awaited<ReturnType<typeof registry.models.effective>>;
  try {
    root = await registry.models.effective(model, localParents);
  } catch (error) {
    builder.warn(
      'parent-unavailable',
      `Could not load a parent POM or BOM: ${errorMessage(error)}`,
    );
    for (const r of project.requirements) {
      builder.unresolved(r.from, r.name, r.range, r.scope, 'the effective POM is unavailable');
    }
    return;
  }

  const selected = new Map<string, string>();
  let frontier: Node[] = root.dependencies
    .filter((d) => external.has(nameOf(d)))
    .map((dependency) => ({
      from: importer,
      dependency,
      exclusions: dependency.exclusions,
      depth: 1,
    }));

  while (frontier.length > 0) {
    const added: { key: string; node: Node; name: string; version: string }[] = [];
    for (const node of frontier) {
      const { dependency: d, depth, from } = node;
      const name = nameOf(d);
      const scope =
        depth === 1
          ? d.optional
            ? 'optional'
            : (MAVEN_SCOPES[d.scope] ?? 'production')
          : 'production';
      const winner = selected.get(managementKey(d));
      if (winner) {
        builder.edge(from, winner, scope, d.version);
        continue;
      }
      const wanted =
        (depth > 1 ? root.managed.get(managementKey(d))?.version : undefined) ?? d.version;
      let version = wanted;
      if (wanted && /^[[(]/.test(wanted)) {
        const versions = await registry.fetchVersions(name).catch(() => []);
        version = maxSatisfying(versioning, versions, wanted) ?? undefined;
      }
      if (!version || version.includes('${')) {
        builder.unresolved(from, name, d.version ?? '', scope, 'no version could be determined');
        continue;
      }
      const key = builder.dependency({ name, version, source: { type: 'registry' } });
      selected.set(managementKey(d), key);
      builder.edge(from, key, scope, d.version);
      if (selected.size >= options.maxPackages) {
        builder.warn('resolution-limit', `Stopped after ${options.maxPackages} packages`);
        return;
      }
      added.push({ key, node, name, version });
    }
    const next = await mapConcurrent(
      added,
      options.concurrency,
      async ({ key, node, name, version }) => {
        try {
          const pom = await registry.loadEffective(name, version);
          return pom.dependencies
            .filter((d) => !d.optional && ['compile', 'runtime'].includes(d.scope))
            .filter((d) => {
              // The root may move a transitive dependency out of the runtime scope.
              const managed = root.managed.get(managementKey(d))?.scope;
              return !managed || ['compile', 'runtime'].includes(managed);
            })
            .filter((d) => !excluded(d, node.exclusions))
            .map((dependency) => ({
              from: key,
              dependency,
              exclusions: [
                ...node.exclusions,
                ...dependency.exclusions,
                ...(root.managed.get(managementKey(dependency))?.exclusions ?? []),
              ],
              depth: node.depth + 1,
            }));
        } catch (error) {
          builder.warn('metadata-unavailable', `POM of ${name}@${version}: ${errorMessage(error)}`);
          return [];
        }
      },
    );
    frontier = next.flat();
  }
}
