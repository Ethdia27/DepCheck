import { createHash } from 'node:crypto';
import {
  type DependencyEdge,
  type DependencyScope,
  type DependencySnapshot,
  type DependencySource,
  getEcosystem,
  type Importer,
  projectId,
  type Resolution,
  type ResolvedDependency,
  type SourceFile,
  versionKey,
} from '@depcheck/core';
import type { PomModel } from './parsers/pom.js';

/** A declared requirement whose version still has to be determined. */
export interface Requirement {
  from: string;
  name: string;
  range: string;
  scope: DependencyScope;
  source: DependencySource;
  /** Environment marker or target that limits where this applies. */
  marker?: string;
}

/** A snapshot plus what a resolver needs to complete it. */
export interface ParsedProject extends DependencySnapshot {
  requirements: Requirement[];
  /** Maven needs the whole model: versions may be managed by parents or BOMs. */
  pom?: { model: PomModel; localParents: PomModel[] };
}

export class ProjectBuilder {
  readonly #dependencies = new Map<string, ResolvedDependency>();
  readonly #edges = new Map<string, DependencyEdge>();
  readonly #importers = new Map<string, Importer>();
  readonly project: ParsedProject;

  constructor(ecosystem: string, packageManager: string, resolution: Resolution) {
    this.project = {
      ecosystem,
      packageManager,
      resolution,
      importers: [],
      dependencies: [],
      edges: [],
      unresolved: [],
      files: [],
      warnings: [],
      requirements: [],
    };
  }

  importer(path: string, name: string | undefined, version?: string): string {
    const id = projectId(path);
    if (!this.#importers.has(id)) {
      this.#importers.set(id, {
        id,
        name: name || (path === '' ? 'project' : path),
        path: path || '.',
        ...(version ? { version } : {}),
      });
    }
    return id;
  }

  dependency(input: Omit<ResolvedDependency, 'key' | 'ecosystem'>): string {
    const { ecosystem } = this.project;
    const name = getEcosystem(ecosystem).normalizeName(input.name);
    const key = versionKey({ ecosystem, name, version: input.version });
    const existing = this.#dependencies.get(key);
    if (!existing) this.#dependencies.set(key, { ...input, name, key, ecosystem });
    else if (input.hasInstallScript) existing.hasInstallScript = true;
    return key;
  }

  edge(from: string, to: string, scope: DependencyScope, range?: string): void {
    const id = `${from}\0${to}\0${scope}`;
    if (this.#edges.has(id)) return;
    this.#edges.set(id, { from, to, scope, ...(range === undefined ? {} : { range }) });
  }

  unresolved(from: string, name: string, range: string, scope: DependencyScope, reason: string) {
    this.project.unresolved.push({ from, name, range, scope, reason });
  }

  requirement(requirement: Omit<Requirement, 'source'> & { source?: DependencySource }): void {
    this.project.requirements.push({ source: { type: 'registry' }, ...requirement });
  }

  warn(code: string, message: string, file?: string): void {
    this.project.warnings.push({ code, message, ...(file ? { file } : {}) });
  }

  file(path: string, content: string, parser: string, kind: SourceFile['kind']): void {
    if (this.project.files.some((f) => f.path === path)) return;
    const sha256 = createHash('sha256').update(content).digest('hex');
    this.project.files.push({ path, parser, kind, sha256 });
  }

  build(): ParsedProject {
    this.project.importers = [...this.#importers.values()];
    this.project.dependencies = [...this.#dependencies.values()];
    this.project.edges = [...this.#edges.values()];
    return this.project;
  }
}
