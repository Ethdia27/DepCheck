import { type DependencyReport, getEcosystem, maxSatisfying, packageKey } from '@depcheck/core';
import { planUpgrade, requirementAllows } from '@depcheck/graph';
import type { AnalysisInput, RequirementLookup } from './input.js';

export interface ChainStep {
  dependency: string;
  name: string;
  from: string;
  to: string;
  /** Declared by a project, so somebody has to edit a manifest. */
  direct: boolean;
}

/**
 * - `direct`: edit the requirement in the project.
 * - `refresh`: allowed already; the lockfile is merely behind.
 * - `chain`: move the listed parents, outermost first.
 * - `blocked`: no released parent accepts the target version.
 */
export interface UpgradeChain {
  kind: 'direct' | 'refresh' | 'chain' | 'blocked';
  steps: ChainStep[];
  blockedBy?: { dependency: string; range: string };
  /** Some requirements could not be determined. */
  uncertain: boolean;
}

export interface ChainOptions {
  maxDepth?: number;
  /** Upper bound on metadata lookups across all chains of a planner. */
  maxLookups?: number;
}

/** Finds the releases that have to move before a nested package can. */
export class ChainPlanner {
  readonly #dependencies: Map<string, DependencyReport>;
  readonly #cache = new Map<string, ReturnType<RequirementLookup>>();
  readonly #maxDepth: number;
  /** Versions that direct dependencies are going to move to anyway. */
  readonly #planned = new Map<string, string>();
  #lookups: number;

  constructor(
    private readonly input: Pick<AnalysisInput, 'graph' | 'dependencies' | 'profiles'>,
    private readonly lookup: RequirementLookup,
    options: ChainOptions = {},
  ) {
    this.#dependencies = new Map(input.dependencies.map((d) => [d.key, d]));
    this.#maxDepth = options.maxDepth ?? 8;
    this.#lookups = options.maxLookups ?? 400;
  }

  async #requirement(
    ecosystem: string,
    parent: string,
    version: string,
    child: string,
  ): Promise<{ range: string | null } | null> {
    const key = `${ecosystem}:${parent}@${version}`;
    let pending = this.#cache.get(key);
    if (!pending) {
      if (this.#lookups <= 0) return null;
      this.#lookups--;
      pending = this.lookup(ecosystem, parent, version).catch(() => null);
      this.#cache.set(key, pending);
    }
    const requirements = await pending;
    if (!requirements) return null;
    const { normalizeName } = getEcosystem(ecosystem);
    return { range: requirements.find((r) => normalizeName(r.name) === child)?.range ?? null };
  }

  /** Makes chains go through `version` of a dependency whenever that works. */
  prefer(dependency: string, version: string): void {
    this.#planned.set(dependency, version);
  }

  /**
   * With `ownOnly`, nested copies are left alone: enough for routine updates
   * where the package manager can install several versions side by side.
   */
  async plan(
    target: string,
    to: string,
    { ownOnly = false }: { ownOnly?: boolean } = {},
  ): Promise<UpgradeChain> {
    const ecosystem = target.slice(0, target.indexOf(':'));
    const own = this.input.graph.dependentsOf(target).filter((e) => e.from.startsWith('project:'));
    if (ownOnly && own.length > 0 && (ecosystem === 'npm' || ecosystem === 'cargo')) {
      const d = this.#dependencies.get(target)!;
      const allowed = own.every((e) => e.range && requirementAllows(ecosystem, e.range, to));
      return {
        kind: allowed ? 'refresh' : 'direct',
        steps: [{ dependency: target, name: d.name, from: d.version, to, direct: true }],
        uncertain: false,
      };
    }
    return this.#plan(target, to, 0, new Set());
  }

  async #plan(target: string, to: string, depth: number, seen: Set<string>): Promise<UpgradeChain> {
    const dependency = this.#dependencies.get(target)!;
    const { ecosystem, name } = dependency;
    const step: ChainStep = {
      dependency: target,
      name,
      from: dependency.version,
      to,
      direct: dependency.direct,
    };

    const ranges = new Map<string, string>();
    await Promise.all(
      this.input.graph.dependentsOf(target).map(async (edge) => {
        const parent = this.#dependencies.get(edge.from);
        if (edge.range !== undefined || !parent) return;
        const found = await this.#requirement(ecosystem, parent.name, parent.version, name);
        if (found?.range) ranges.set(edge.from, found.range);
      }),
    );
    const plan = planUpgrade(this.input.graph, target, to, (e) => ranges.get(e.from));
    const uncertain = plan.unknown.length > 0;
    if (plan.kind !== 'parents') return { kind: plan.kind, steps: [step], uncertain };

    const steps = new Map<string, ChainStep>();
    const { versioning } = getEcosystem(ecosystem);
    let doubtful = uncertain;
    for (const blocker of plan.blockers) {
      const parent = this.#dependencies.get(blocker.from);
      if (!parent) continue; // The project's own requirement; `step` covers it.
      const blocked: UpgradeChain = {
        kind: 'blocked',
        steps: [step],
        blockedBy: { dependency: parent.key, range: blocker.range ?? '' },
        uncertain: doubtful,
      };
      if (depth >= this.#maxDepth || seen.has(parent.key)) return blocked;
      const release = await this.#acceptingRelease(parent, name, to);
      if (!release) return blocked;
      // The new parent may ask for something even newer than the fix.
      if (versioning.compare(release.child, step.to) > 0) step.to = release.child;
      const above = await this.#plan(
        parent.key,
        release.version,
        depth + 1,
        new Set([...seen, target]),
      );
      if (above.kind === 'blocked') return { ...above, steps: [step] };
      doubtful ||= above.uncertain;
      for (const s of above.steps) steps.set(s.dependency, s);
    }
    steps.delete(target);
    return { kind: 'chain', steps: [...steps.values(), step], uncertain: doubtful };
  }

  /** The closest release of `parent` that brings in at least `to`. */
  async #acceptingRelease(
    parent: DependencyReport,
    child: string,
    to: string,
  ): Promise<{ version: string; child: string } | null> {
    const { ecosystem } = parent;
    const { versioning } = getEcosystem(ecosystem);
    const options = [
      ...new Set([this.#planned.get(parent.key) ?? null, parent.latestCompatible, parent.latest]),
    ].filter((v): v is string => v !== null && versioning.compare(v, parent.version) > 0);
    const published = (
      this.input.profiles.get(packageKey({ ecosystem, name: child }))?.versions?.value ?? []
    )
      .filter((v) => !v.yanked && versioning.compare(v.version, to) >= 0)
      .map((v) => v.version);
    for (const version of options) {
      const found = await this.#requirement(ecosystem, parent.name, version, child);
      if (!found) continue;
      const { range } = found;
      if (range === null) return { version, child: to };
      const preferred = versioning.preferredVersion(range);
      if (preferred !== null && versioning.isValid(preferred)) {
        if (versioning.compare(preferred, to) >= 0) return { version, child: preferred };
      } else if (requirementAllows(ecosystem, range, to)) return { version, child: to };
      else {
        const newer = maxSatisfying(versioning, published, range);
        if (newer) return { version, child: newer };
      }
    }
    return null;
  }
}
