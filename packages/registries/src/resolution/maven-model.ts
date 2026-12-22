import { mapConcurrent } from '@depcheck/core';
import { interpolate, type PomDependency, type PomModel, pomProperties } from '@depcheck/scanner';

export interface EffectiveDependency extends PomDependency {
  scope: string;
}

export interface EffectivePom {
  dependencies: EffectiveDependency[];
  /** `group:artifact[:type[:classifier]]` → managed version, scope, exclusions. */
  managed: Map<string, PomDependency>;
  licenses: { name?: string; url?: string }[];
  scmUrl?: string;
  relocation?: PomModel['relocation'];
}

export type PomLoader = (groupId: string, artifactId: string, version: string) => Promise<PomModel>;

export function managementKey(
  d: Pick<PomDependency, 'groupId' | 'artifactId' | 'type' | 'classifier'>,
): string {
  return [d.groupId, d.artifactId, d.type ?? 'jar', d.classifier ?? ''].join(':');
}

/** Builds effective POMs: inheritance, property interpolation and BOM imports. */
export class MavenModelBuilder {
  constructor(private readonly load: PomLoader) {}

  async effective(model: PomModel, localParents: readonly PomModel[] = []): Promise<EffectivePom> {
    const ancestors = await this.#ancestors(model, localParents);
    return this.#combine(model, ancestors, 0);
  }

  async #ancestors(model: PomModel, local: readonly PomModel[]): Promise<PomModel[]> {
    const ancestors = [...local];
    let current = ancestors.at(-1) ?? model;
    while (current.parent && ancestors.length < 30) {
      const { groupId, artifactId, version } = current.parent;
      current = await this.load(groupId, artifactId, version);
      ancestors.push(current);
    }
    return ancestors;
  }

  async #combine(model: PomModel, ancestors: PomModel[], depth: number): Promise<EffectivePom> {
    const properties = pomProperties(model, ancestors);
    const text = (value: string) => interpolate(value, properties);
    const resolve = (d: PomDependency): PomDependency => ({
      ...d,
      groupId: text(d.groupId),
      artifactId: text(d.artifactId),
      ...(d.version ? { version: text(d.version) } : {}),
      ...(d.scope ? { scope: text(d.scope) } : {}),
      ...(d.classifier ? { classifier: text(d.classifier) } : {}),
    });
    const chain = [model, ...ancestors];

    // Closest declaration wins, and any declaration beats an imported one.
    const managed = new Map<string, PomDependency>();
    const imports: PomDependency[] = [];
    for (const pom of chain) {
      for (const raw of pom.managed) {
        const dependency = resolve(raw);
        if (dependency.scope === 'import' && dependency.type === 'pom') imports.push(dependency);
        else if (!managed.has(managementKey(dependency))) {
          managed.set(managementKey(dependency), dependency);
        }
      }
    }
    if (depth < 10) {
      const boms = await mapConcurrent(imports, 4, async (d) => {
        const bom = await this.load(d.groupId, d.artifactId, d.version ?? '');
        return this.#combine(bom, await this.#ancestors(bom, []), depth + 1);
      });
      for (const bom of boms) {
        for (const [key, value] of bom.managed) if (!managed.has(key)) managed.set(key, value);
      }
    }

    const dependencies = new Map<string, EffectiveDependency>();
    for (const pom of chain) {
      for (const raw of pom.dependencies) {
        const d = resolve(raw);
        const key = managementKey(d);
        if (dependencies.has(key)) continue;
        const management = managed.get(key);
        const version = d.version ?? management?.version;
        dependencies.set(key, {
          ...d,
          ...(version ? { version } : {}),
          scope: d.scope ?? management?.scope ?? 'compile',
          exclusions: [...d.exclusions, ...(management?.exclusions ?? [])],
        });
      }
    }
    const scmUrl = chain.find((p) => p.scmUrl)?.scmUrl;
    return {
      dependencies: [...dependencies.values()],
      managed,
      licenses: chain.find((p) => p.licenses.length > 0)?.licenses ?? [],
      ...(scmUrl ? { scmUrl: text(scmUrl) } : {}),
      ...(model.relocation ? { relocation: model.relocation } : {}),
    };
  }
}
