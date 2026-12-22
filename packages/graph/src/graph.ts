import type { DependencyEdge, DependencyScope, Importer } from '@depcheck/core';
import {
  buildCsr,
  type Csr,
  distances,
  dominators,
  reachableCounts,
  stronglyConnected,
} from './csr.js';

export type NodeKind =
  'project' | 'version' | 'package' | 'vulnerability' | 'maintainer' | 'license';
export type RelationKind =
  'depends-on' | 'instance-of' | 'affected-by' | 'maintained-by' | 'licensed-under';

export interface GraphNode {
  id: string;
  kind: NodeKind;
  label: string;
}

export interface GraphInput {
  importers: readonly Pick<Importer, 'id' | 'name'>[];
  dependencies: readonly { key: string; name: string; ecosystem: string; version: string }[];
  edges: readonly DependencyEdge[];
  /** Attributes by dependency key. */
  vulnerabilities?: ReadonlyMap<string, readonly string[]>;
  maintainers?: ReadonlyMap<string, readonly string[]>;
  licenses?: ReadonlyMap<string, readonly string[]>;
}

export interface GraphLink {
  from: string;
  to: string;
  kind: RelationKind;
  scope?: DependencyScope;
  range?: string;
}

export interface Subgraph {
  nodes: GraphNode[];
  links: GraphLink[];
  /** True when limits hid part of the answer. */
  truncated: boolean;
}

export interface SinglePointOfFailure {
  id: string;
  /** Packages that are only present because of this one. */
  exclusiveDependencies: number;
  /** Packages that depend on this one, directly or not. */
  dependents: number;
  projects: string[];
}

export interface SharedAttribute {
  id: string;
  label: string;
  dependencies: string[];
  projects: string[];
}

/**
 * An immutable graph of projects, package versions and their attributes.
 * Dependency nodes come first so algorithms can run on dense integer ranges.
 */
export class DependencyGraph {
  readonly #nodes: GraphNode[] = [];
  readonly #index = new Map<string, number>();
  readonly #projects: number[] = [];
  /** Nodes below this index are projects or versions. */
  readonly #dependencyNodes: number;
  readonly #edges: DependencyEdge[];
  readonly #forward: Csr;
  readonly #backward: Csr;
  readonly #relations: { from: Uint32Array; to: Uint32Array; kinds: RelationKind[] };
  readonly #relationsForward: Csr;
  readonly #relationsBackward: Csr;
  #depth?: Int32Array;
  #production?: Int32Array;
  #downstream?: Uint32Array;
  #upstream?: Uint32Array;

  constructor(input: GraphInput) {
    for (const i of input.importers) this.#projects.push(this.#add(i.id, 'project', i.name));
    for (const d of input.dependencies) this.#add(d.key, 'version', `${d.name}@${d.version}`);
    this.#dependencyNodes = this.#nodes.length;

    this.#edges = input.edges.filter((e) => this.#index.has(e.from) && this.#index.has(e.to));
    const from = Uint32Array.from(this.#edges, (e) => this.#index.get(e.from)!);
    const to = Uint32Array.from(this.#edges, (e) => this.#index.get(e.to)!);
    this.#forward = buildCsr(this.#dependencyNodes, from, to);
    this.#backward = buildCsr(this.#dependencyNodes, to, from);

    const relations: [number, number, RelationKind][] = [];
    for (const d of input.dependencies) {
      const target = this.#add(`package:${d.ecosystem}:${d.name}`, 'package', d.name);
      relations.push([this.#index.get(d.key)!, target, 'instance-of']);
    }
    const attach = (
      attributes: GraphInput['vulnerabilities'],
      kind: NodeKind,
      relation: RelationKind,
      scoped: boolean,
    ) => {
      for (const [key, values] of attributes ?? []) {
        const source = this.#index.get(key);
        if (source === undefined) continue;
        for (const value of values) {
          // The same account name in two registries may be two people.
          const prefix = scoped ? `${kind}:${key.slice(0, key.indexOf(':'))}:` : `${kind}:`;
          relations.push([source, this.#add(prefix + value, kind, value), relation]);
        }
      }
    };
    attach(input.vulnerabilities, 'vulnerability', 'affected-by', false);
    attach(input.maintainers, 'maintainer', 'maintained-by', true);
    attach(input.licenses, 'license', 'licensed-under', false);
    this.#relations = {
      from: Uint32Array.from(relations, (r) => r[0]),
      to: Uint32Array.from(relations, (r) => r[1]),
      kinds: relations.map((r) => r[2]),
    };
    const { from: rf, to: rt } = this.#relations;
    this.#relationsForward = buildCsr(this.#nodes.length, rf, rt);
    this.#relationsBackward = buildCsr(this.#nodes.length, rt, rf);
  }

  #add(id: string, kind: NodeKind, label: string): number {
    const existing = this.#index.get(id);
    if (existing !== undefined) return existing;
    const index = this.#nodes.length;
    this.#nodes.push({ id, kind, label });
    this.#index.set(id, index);
    return index;
  }

  #require(id: string): number {
    const index = this.#index.get(id);
    if (index === undefined) throw new RangeError(`No such node: ${id}`);
    return index;
  }

  get size(): { nodes: number; dependencies: number; edges: number } {
    return {
      nodes: this.#nodes.length,
      dependencies: this.#dependencyNodes - this.#projects.length,
      edges: this.#edges.length + this.#relations.kinds.length,
    };
  }

  has(id: string): boolean {
    return this.#index.has(id);
  }

  node(id: string): GraphNode | undefined {
    const index = this.#index.get(id);
    return index === undefined ? undefined : this.#nodes[index];
  }

  nodes(kind?: NodeKind): GraphNode[] {
    return kind ? this.#nodes.filter((n) => n.kind === kind) : [...this.#nodes];
  }

  #neighbours(csr: Csr, id: string): DependencyEdge[] {
    const node = this.#require(id);
    if (node >= this.#dependencyNodes) return [];
    return Array.from(
      csr.edges.subarray(csr.offsets[node], csr.offsets[node + 1]),
      (e) => this.#edges[e]!,
    );
  }

  /** Edges to what `id` requires. */
  dependenciesOf(id: string): DependencyEdge[] {
    return this.#neighbours(this.#forward, id);
  }

  /** Edges from whatever requires `id`. */
  dependentsOf(id: string): DependencyEdge[] {
    return this.#neighbours(this.#backward, id);
  }

  /** Hops from the closest project; -1 when nothing reaches the node. */
  depth(id: string): number {
    this.#depth ??= distances(this.#forward, this.#projects);
    return this.#depth[this.#require(id)] ?? -1;
  }

  /** Whether a route exists that does not start with a development dependency. */
  isProduction(id: string): boolean {
    this.#production ??= distances(
      this.#forward,
      this.#projects,
      (e) => this.#edges[e]!.scope !== 'development',
    );
    return (this.#production[this.#require(id)] ?? -1) >= 0;
  }

  /** Distinct packages that `id` brings in. */
  dependencyCount(id: string): number {
    this.#downstream ??= reachableCounts(this.#forward);
    return this.#downstream[this.#require(id)] ?? 0;
  }

  /** Distinct packages that need `id`; projects are not counted. */
  dependentCount(id: string): number {
    this.#upstream ??= reachableCounts(this.#backward, (n) =>
      this.#nodes[n]!.kind === 'version' ? 1 : 0,
    );
    return this.#upstream[this.#require(id)] ?? 0;
  }

  /** Projects that end up with `id`. */
  projectsAffectedBy(id: string): string[] {
    const reached = distances(this.#backward, [this.#require(id)]);
    return this.#projects.filter((p) => reached[p]! >= 0).map((p) => this.#nodes[p]!.id);
  }

  /** Up to `limit` routes from a project to `id`, shortest first. */
  paths(id: string, limit = 5): string[][] {
    const target = this.#require(id);
    this.depth(id);
    const depth = this.#depth!;
    if (depth[target]! < 0) return [];
    // Best-first search backwards; the known depth is an exact lower bound.
    const buckets: number[][][] = [];
    const push = (route: number[]) => {
      const cost = route.length + depth[route[0]!]!;
      buckets[cost] ??= [];
      buckets[cost].push(route);
    };
    push([target]);
    const found: string[][] = [];
    let budget = 20_000;
    for (let cost = 0; cost < buckets.length && found.length < limit; cost++) {
      const bucket = buckets[cost] ?? [];
      for (let i = 0; i < bucket.length && found.length < limit && budget > 0; i++) {
        const route = bucket[i]!;
        const head = route[0]!;
        if (depth[head] === 0) {
          found.push(route.map((n) => this.#nodes[n]!.id));
          continue;
        }
        const seen = new Set(route);
        for (let e = this.#backward.offsets[head]!; e < this.#backward.offsets[head + 1]!; e++) {
          const previous = this.#backward.targets[e]!;
          if (seen.has(previous) || depth[previous]! < 0) continue;
          budget--;
          seen.add(previous);
          push([previous, ...route]);
        }
      }
    }
    return found;
  }

  /** Groups of packages that depend on each other. */
  cycles(): string[][] {
    const { of, count } = stronglyConnected(this.#forward);
    const groups = Array.from({ length: count }, (): string[] => []);
    for (let i = 0; i < this.#dependencyNodes; i++) groups[of[i]!]!.push(this.#nodes[i]!.id);
    return groups.filter((g) => g.length > 1);
  }

  /**
   * Packages that others hinge on. `exclusiveDependencies` comes from the
   * dominator tree: everything that would disappear along with the package.
   */
  singlePointsOfFailure(limit = 10): SinglePointOfFailure[] {
    const n = this.#dependencyNodes;
    // A virtual root above all projects makes this a single-source problem.
    const extraFrom = this.#projects.map(() => n);
    const from = Uint32Array.from([
      ...this.#edges.map((e) => this.#index.get(e.from)!),
      ...extraFrom,
    ]);
    const to = Uint32Array.from([
      ...this.#edges.map((e) => this.#index.get(e.to)!),
      ...this.#projects,
    ]);
    const idom = dominators(buildCsr(n + 1, from, to), buildCsr(n + 1, to, from), n);
    const children: number[][] = Array.from({ length: n + 1 }, () => []);
    for (let i = 0; i < n; i++) if (idom[i]! >= 0) children[idom[i]!]!.push(i);
    const sizes = new Uint32Array(n + 1);
    const order = [n];
    for (const node of order) order.push(...children[node]!);
    for (const node of order.reverse()) {
      for (const child of children[node]!) sizes[node]! += sizes[child]! + 1;
    }
    return this.#nodes
      .slice(0, n)
      .filter((node) => node.kind === 'version')
      .map((node) => ({
        id: node.id,
        exclusiveDependencies: sizes[this.#index.get(node.id)!]!,
        dependents: this.dependentCount(node.id),
      }))
      .filter((r) => r.exclusiveDependencies + r.dependents > 0)
      .sort(
        (a, b) =>
          b.exclusiveDependencies + b.dependents - (a.exclusiveDependencies + a.dependents) ||
          (a.id < b.id ? -1 : 1),
      )
      .slice(0, limit)
      .map((r) => ({ ...r, projects: this.projectsAffectedBy(r.id) }));
  }

  /** Attribute nodes with the packages and projects they touch, widest first. */
  sharedAttributes(
    kind: 'vulnerability' | 'maintainer' | 'license',
    minimum = 2,
  ): SharedAttribute[] {
    const result: SharedAttribute[] = [];
    for (let i = this.#dependencyNodes; i < this.#nodes.length; i++) {
      const node = this.#nodes[i]!;
      if (node.kind !== kind) continue;
      const { offsets, targets } = this.#relationsBackward;
      const members = [...targets.subarray(offsets[i], offsets[i + 1])];
      if (members.length < minimum && kind !== 'vulnerability') continue;
      const reached = distances(this.#backward, members);
      const projects = this.#projects
        .filter((p) => reached[p]! >= 0)
        .map((p) => this.#nodes[p]!.id);
      if (members.length < minimum && projects.length < minimum) continue;
      result.push({
        id: node.id,
        label: node.label,
        dependencies: members.map((m) => this.#nodes[m]!.id),
        projects,
      });
    }
    return result.sort(
      (a, b) =>
        b.projects.length - a.projects.length ||
        b.dependencies.length - a.dependencies.length ||
        (a.id < b.id ? -1 : 1),
    );
  }

  /** Packages used by more than one project, most widespread first. */
  sharedDependencies(limit = 50): { id: string; projects: string[] }[] {
    const reachedBy = new Uint32Array(this.#dependencyNodes);
    for (const project of this.#projects) {
      const reached = distances(this.#forward, [project]);
      for (let i = 0; i < reached.length; i++) if (reached[i]! > 0) reachedBy[i]!++;
    }
    return [...reachedBy.entries()]
      .filter(([, count]) => count > 1)
      .sort((a, b) => b[1] - a[1] || a[0] - b[0])
      .slice(0, limit)
      .map(([i]) => ({
        id: this.#nodes[i]!.id,
        projects: this.projectsAffectedBy(this.#nodes[i]!.id),
      }));
  }

  /** The surroundings of a node, for display. Breadth first up to the limits. */
  neighbourhood(
    id: string,
    options: {
      depth?: number;
      maxNodes?: number;
      direction?: 'both' | 'dependencies' | 'dependents';
      attributes?: boolean;
    } = {},
  ): Subgraph {
    const { depth = 2, maxNodes = 200, direction = 'both', attributes = false } = options;
    const start = this.#require(id);
    const chosen = new Map([[start, 0]]);
    let truncated = false;
    const visit = (csr: Csr) => {
      const queue = [start];
      const level = new Map([[start, 0]]);
      for (const node of queue) {
        if (level.get(node)! >= depth || node >= csr.offsets.length - 1) continue;
        for (let e = csr.offsets[node]!; e < csr.offsets[node + 1]!; e++) {
          const next = csr.targets[e]!;
          if (level.has(next)) continue;
          if (chosen.size >= maxNodes && !chosen.has(next)) {
            truncated = true;
            continue;
          }
          level.set(next, level.get(node)! + 1);
          chosen.set(next, level.get(next)!);
          queue.push(next);
        }
      }
    };
    if (start >= this.#dependencyNodes) visit(this.#relationsBackward);
    else {
      if (direction !== 'dependents') visit(this.#forward);
      if (direction !== 'dependencies') visit(this.#backward);
    }
    return this.#extract(
      new Set(chosen.keys()),
      truncated,
      attributes || start >= this.#dependencyNodes,
    );
  }

  /**
   * A readable excerpt of a large graph: projects, then the packages with the
   * highest `importance`, then whatever connects them to a project.
   */
  overview(importance: (id: string) => number, maxNodes = 300): Subgraph {
    const chosen = new Set(this.#projects);
    const ranked = Array.from({ length: this.#dependencyNodes }, (_, i) => i)
      .filter((i) => this.#nodes[i]!.kind === 'version')
      .map((i) => ({ i, score: importance(this.#nodes[i]!.id) }))
      .sort((a, b) => b.score - a.score || a.i - b.i);
    for (const { i } of ranked) {
      if (chosen.size >= maxNodes) break;
      const route = this.paths(this.#nodes[i]!.id, 1)[0] ?? [this.#nodes[i]!.id];
      for (const id of route) chosen.add(this.#index.get(id)!);
    }
    return this.#extract(chosen, chosen.size < this.#dependencyNodes, false);
  }

  #extract(chosen: Set<number>, truncated: boolean, attributes: boolean): Subgraph {
    const links: GraphLink[] = [];
    const nodes = new Set(chosen);
    for (const node of chosen) {
      if (node < this.#dependencyNodes) {
        for (let e = this.#forward.offsets[node]!; e < this.#forward.offsets[node + 1]!; e++) {
          if (!chosen.has(this.#forward.targets[e]!)) continue;
          const edge = this.#edges[this.#forward.edges[e]!]!;
          links.push({ ...edge, kind: 'depends-on' });
        }
      }
      if (!attributes) continue;
      const { offsets, targets, edges } = this.#relationsForward;
      for (let e = offsets[node]!; e < offsets[node + 1]!; e++) {
        nodes.add(targets[e]!);
        links.push({
          from: this.#nodes[node]!.id,
          to: this.#nodes[targets[e]!]!.id,
          kind: this.#relations.kinds[edges[e]!]!,
        });
      }
    }
    return { nodes: [...nodes].map((n) => this.#nodes[n]!), links, truncated };
  }
}
