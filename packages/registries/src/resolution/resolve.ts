import {
  type DependencyScope,
  type DependencySource,
  errorMessage,
  getEcosystem,
  mapConcurrent,
  maxSatisfying,
  type VersionRequirement,
  type VersionScheme,
} from '@depcheck/core';
import { type ParsedProject, ProjectBuilder } from '@depcheck/scanner';
import type { MavenRegistry } from '../adapters/maven.js';
import type { RegistryAdapter } from '../types.js';
import { evaluateMarker } from './markers.js';
import { resolveMaven } from './resolve-maven.js';

export interface ResolveOptions {
  /** Stops runaway graphs from broken metadata. */
  maxPackages?: number;
  concurrency?: number;
}

export interface Task {
  from: string;
  name: string;
  range: string;
  scope: DependencyScope;
  optional: boolean;
}

/** Ecosystems whose environments hold exactly one version of each package. */
const SINGLE_VERSION = new Set(['pypi', 'nuget']);

/**
 * Estimates the full graph of a manifest without lockfile from registry
 * metadata. This approximates the package manager; it does not replace it.
 */
export async function resolveProject(
  project: ParsedProject,
  registry: RegistryAdapter,
  options: ResolveOptions = {},
): Promise<ParsedProject> {
  const { maxPackages = 5000, concurrency = 12 } = options;
  const builder = new ProjectBuilder(project.ecosystem, project.packageManager, 'resolved');
  builder.project.files.push(...project.files);
  builder.project.warnings.push(...project.warnings, {
    code: 'estimated-resolution',
    message:
      'No lockfile was found. Versions were estimated from registry metadata and may differ from an actual install.',
  });
  if (project.ecosystem === 'cargo') {
    builder.warn(
      'features-ignored',
      'Optional crates that are only enabled through Cargo features are not included in the estimate.',
    );
  }
  for (const i of project.importers)
    builder.importer(i.path === '.' ? '' : i.path, i.name, i.version);

  if (project.pom) {
    await resolveMaven(project, registry as MavenRegistry, builder, { maxPackages, concurrency });
    return builder.build();
  }

  const roots: Task[] = [];
  for (const r of project.requirements) {
    if (r.source.type !== 'registry') {
      addExternal(builder, r.from, r.name, r.source, r.scope);
      continue;
    }
    if (r.marker && project.ecosystem === 'pypi' && !evaluateMarker(r.marker)) continue;
    roots.push({
      from: r.from,
      name: r.name,
      range: r.range,
      scope: r.scope,
      optional: r.scope === 'optional',
    });
  }
  if (SINGLE_VERSION.has(project.ecosystem)) {
    await resolveSingle(roots, registry, builder, { maxPackages, concurrency });
  } else {
    await resolveMulti(roots, registry, builder, { maxPackages, concurrency });
  }
  return builder.build();
}

function addExternal(
  builder: ProjectBuilder,
  from: string,
  name: string,
  source: DependencySource,
  scope: DependencyScope,
): void {
  // The version is unknown until it is fetched, which we do not do.
  const version =
    /[#@]([0-9a-f]{7,40}|v?\d[\w.-]*)$/i.exec(source.url ?? '')?.[1] ?? '0.0.0-unknown';
  builder.edge(from, builder.dependency({ name, version, source }), scope);
}

class MetadataCache {
  readonly #versions = new Map<string, Promise<string[]>>();
  readonly #requirements = new Map<string, Promise<VersionRequirement[]>>();
  constructor(private readonly registry: RegistryAdapter) {}

  versions(name: string): Promise<string[]> {
    let result = this.#versions.get(name);
    if (!result) {
      result = this.registry.fetchVersions(name);
      this.#versions.set(name, result);
    }
    return result;
  }
  requirements(name: string, version: string): Promise<VersionRequirement[]> {
    const key = `${name}@${version}`;
    let result = this.#requirements.get(key);
    if (!result) {
      result = this.registry.fetchRequirements(name, version);
      this.#requirements.set(key, result);
    }
    return result;
  }
}

/** npm aliases such as `npm:other@^1`, which may also appear transitively. */
function unalias(task: Task): Task {
  if (!task.range.startsWith('npm:')) return task;
  const spec = task.range.slice(4);
  const at = spec.indexOf('@', 1);
  return at === -1
    ? { ...task, name: spec, range: '*' }
    : { ...task, name: spec.slice(0, at), range: spec.slice(at + 1) };
}

/**
 * npm and Cargo allow several versions side by side. Reuses a selected version
 * whenever it satisfies the new range, which is also what both tools prefer.
 */
async function resolveMulti(
  roots: Task[],
  registry: RegistryAdapter,
  builder: ProjectBuilder,
  options: Required<ResolveOptions>,
): Promise<void> {
  const { versioning } = getEcosystem(registry.ecosystem);
  const metadata = new MetadataCache(registry);
  const selected = new Map<string, string[]>();
  const expanded = new Set<string>();
  let frontier = roots.map(unalias);

  while (frontier.length > 0) {
    const available = await mapConcurrent(frontier, options.concurrency, async (task) => {
      try {
        return await metadata.versions(task.name);
      } catch (error) {
        return errorMessage(error);
      }
    });
    const added: { key: string; name: string; version: string }[] = [];
    for (const [index, task] of frontier.entries()) {
      const versions = available[index]!;
      if (typeof versions === 'string') {
        if (!task.optional)
          builder.unresolved(task.from, task.name, task.range, task.scope, versions);
        continue;
      }
      const isTag = !versioning.isValidRange(task.range);
      const range = isTag ? '*' : task.range;
      const existing = selected.get(task.name) ?? [];
      const version =
        maxSatisfying(versioning, existing, range) ?? maxSatisfying(versioning, versions, range);
      if (!version) {
        if (!task.optional) {
          builder.unresolved(
            task.from,
            task.name,
            task.range,
            task.scope,
            'no published version matches',
          );
        }
        continue;
      }
      if (!existing.includes(version)) selected.set(task.name, [...existing, version]);
      const key = builder.dependency({ name: task.name, version, source: { type: 'registry' } });
      builder.edge(task.from, key, task.scope, task.range);
      if (expanded.has(key)) continue;
      if (expanded.size >= options.maxPackages) {
        builder.warn('resolution-limit', `Stopped after ${options.maxPackages} packages`);
        return;
      }
      expanded.add(key);
      added.push({ key, name: task.name, version });
    }
    const next = await mapConcurrent(added, options.concurrency, async ({ key, name, version }) => {
      try {
        const requirements = await metadata.requirements(name, version);
        return (
          requirements
            // Optional Cargo dependencies depend on features we do not evaluate.
            .filter((r) => !(r.optional && (registry.ecosystem === 'cargo' || r.scope === 'peer')))
            .map((r) =>
              unalias({
                from: key,
                name: r.name,
                range: r.range,
                scope: r.scope,
                optional: r.optional === true,
              }),
            )
        );
      } catch (error) {
        builder.warn(
          'metadata-unavailable',
          `Requirements of ${name}@${version}: ${errorMessage(error)}`,
        );
        return [];
      }
    });
    frontier = next.flat();
  }
}

/** Picks one version that suits every requirement, or null. */
function pick(
  scheme: VersionScheme,
  ecosystem: string,
  versions: string[],
  ranges: string[],
): string | null {
  const matching = versions.filter((v) => ranges.every((r) => scheme.satisfies(v, r)));
  if (ecosystem !== 'nuget') return maxSatisfying(scheme, matching, '');
  // NuGet restores the lowest version that satisfies everybody.
  const stable = matching.filter((v) => !scheme.isPrerelease(v));
  const pool = stable.length > 0 ? stable : matching;
  return pool.reduce<string | null>(
    (a, b) => (a === null || scheme.compare(b, a) < 0 ? b : a),
    null,
  );
}

/**
 * pip and NuGet install one version per package. Iterates until selection and
 * collected constraints agree; there is no backtracking into older versions of
 * the packages that impose a constraint.
 */
async function resolveSingle(
  roots: Task[],
  registry: RegistryAdapter,
  builder: ProjectBuilder,
  options: Required<ResolveOptions>,
): Promise<void> {
  const { ecosystem } = registry;
  const { versioning, normalizeName } = getEcosystem(ecosystem);
  const metadata = new MetadataCache(registry);
  const failures = new Map<string, string>();
  let selection = new Map<string, string>();
  let edges: (Task & { to: string })[] = [];

  for (let round = 0; round < 25; round++) {
    const constraints = new Map<string, string[]>();
    const isDirect = new Set(roots.map((t) => normalizeName(t.name)));
    edges = [];
    const visited = new Set<string>();
    let frontier = roots.map((t) => ({ ...t, name: normalizeName(t.name) }));
    const next = new Map<string, string>();

    while (frontier.length > 0) {
      const names = [...new Set(frontier.map((t) => t.name))];
      for (const t of frontier) {
        constraints.set(t.name, [...(constraints.get(t.name) ?? []), t.range]);
        edges.push({ ...t, to: t.name });
      }
      await mapConcurrent(names, options.concurrency, async (name) => {
        try {
          const versions = await metadata.versions(name);
          const ranges = constraints.get(name)!;
          // NuGet lets a direct reference win over transitive ones.
          const own = roots.filter((r) => normalizeName(r.name) === name).map((r) => r.range);
          const relevant = ecosystem === 'nuget' && isDirect.has(name) ? own : ranges;
          const previous = selection.get(name);
          const chosen =
            previous && relevant.every((r) => versioning.satisfies(previous, r)) && round > 0
              ? previous
              : (pick(versioning, ecosystem, versions, relevant) ??
                pick(versioning, ecosystem, versions, relevant.slice(0, 1)));
          if (chosen) next.set(name, chosen);
          else failures.set(name, 'no published version matches');
        } catch (error) {
          failures.set(name, errorMessage(error));
        }
      });
      const fresh = names.filter((n) => next.has(n) && !visited.has(n));
      for (const n of fresh) visited.add(n);
      if (visited.size > options.maxPackages) {
        builder.warn('resolution-limit', `Stopped after ${options.maxPackages} packages`);
        break;
      }
      const children = await mapConcurrent(fresh, options.concurrency, async (name) => {
        const requirements = await metadata.requirements(name, next.get(name)!).catch(() => null);
        if (requirements === null) {
          builder.warn(
            'metadata-unavailable',
            `Requirements of ${name}@${next.get(name)} are unavailable`,
          );
        }
        return (requirements ?? []).map((r) => ({
          from: `package:${name}`,
          name: normalizeName(r.name),
          range: r.range,
          scope: r.scope,
          optional: r.optional === true,
        }));
      });
      frontier = children.flat();
    }
    // Reuse only what this round reached, with every constraint now known.
    const settled = new Map<string, string>();
    for (const [name, version] of next) {
      const own = roots.filter((r) => normalizeName(r.name) === name).map((r) => r.range);
      const ranges = ecosystem === 'nuget' && own.length > 0 ? own : constraints.get(name)!;
      const versions = await metadata.versions(name);
      settled.set(name, pick(versioning, ecosystem, versions, ranges) ?? version);
    }
    const stable =
      settled.size === selection.size && [...settled].every(([n, v]) => selection.get(n) === v);
    selection = settled;
    if (stable) break;
  }

  const keys = new Map<string, string>();
  for (const [name, version] of selection) {
    keys.set(name, builder.dependency({ name, version, source: { type: 'registry' } }));
  }
  for (const edge of edges) {
    const from = edge.from.startsWith('package:') ? keys.get(edge.from.slice(8)) : edge.from;
    const to = keys.get(edge.to);
    if (!from) continue;
    if (to) builder.edge(from, to, edge.scope, edge.range);
    else if (!edge.optional) {
      builder.unresolved(
        from,
        edge.to,
        edge.range,
        edge.scope,
        failures.get(edge.to) ?? 'not found',
      );
    }
  }
}
