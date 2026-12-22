import { DepCheckError } from '@depcheck/core';
import { ProjectBuilder } from '../builder.js';
import { asObject, asString, entriesOf, type Json, parseJson, stringEntries } from '../data.js';
import { addNpmImporter, npmDeclarations, npmResolvedSource, parseNpmAlias } from './npm-common.js';
import type { FileParser, ParseInput } from './types.js';

const MODULES = 'node_modules/';

export const packageLockParser: FileParser = {
  id: 'package-lock.json',
  ecosystem: 'npm',
  kind: 'lockfile',
  priority: 10,
  matches: (name) => name === 'package-lock.json' || name === 'npm-shrinkwrap.json',
  parse(input) {
    const lock = parseJson(input.path, input.content);
    const builder = new ProjectBuilder('npm', 'npm', 'lockfile');
    builder.file(input.path, input.content, 'package-lock.json', 'lockfile');
    if (lock.packages !== undefined) parsePackages(builder, lock, input);
    else if (lock.dependencies !== undefined || lock.lockfileVersion !== undefined) {
      parseLegacyTree(builder, lock, input);
    } else {
      throw new DepCheckError(
        'PARSE_FAILED',
        `${input.path} has neither "packages" nor "dependencies"`,
      );
    }
    return builder.build();
  },
};

/** Name of the package at an install path, unless the entry says otherwise. */
function nameFromPath(path: string): string {
  return path.slice(path.lastIndexOf(MODULES) + MODULES.length);
}

/** Lockfile versions 2 and 3: a flat map of install paths. */
function parsePackages(builder: ProjectBuilder, lock: Json, input: ParseInput): void {
  const packages = new Map(entriesOf(lock.packages).map(([k, v]) => [k, asObject(v)]));
  const nodes = new Map<string, string>();
  const importers = new Set<string>();
  const inProject = (path: string) => [input.directory, path].filter(Boolean).join('/');

  for (const [path, entry] of packages) {
    if (!path.includes(MODULES)) {
      const id = builder.importer(
        inProject(path),
        asString(entry.name) ?? (path === '' ? asString(lock.name) : undefined),
        asString(entry.version),
      );
      importers.add(path);
      nodes.set(path, id);
      addNpmImporter(builder, input.files, inProject(path));
    } else if (!String(entry.link).startsWith('true')) {
      const version = asString(entry.version);
      if (!version) {
        builder.warn('missing-version', `No version recorded for ${path}`, input.path);
        continue;
      }
      nodes.set(
        path,
        builder.dependency({
          name: asString(entry.name) ?? nameFromPath(path),
          version,
          source: npmResolvedSource(asString(entry.resolved)),
          ...(asString(entry.integrity) ? { integrity: asString(entry.integrity)! } : {}),
          ...(entry.hasInstallScript === true ? { hasInstallScript: true } : {}),
        }),
      );
    }
  }

  /** Node's resolution: look in each enclosing node_modules directory. */
  const locate = (from: string, name: string): string | null => {
    let base = from;
    for (;;) {
      const candidate = `${base ? `${base}/` : ''}${MODULES}${name}`;
      if (packages.has(candidate)) return candidate;
      if (base === '') return null;
      const nested = base.lastIndexOf(`/${MODULES}`);
      if (base.includes(MODULES)) base = nested === -1 ? '' : base.slice(0, nested);
      else base = base.includes('/') ? base.slice(0, base.lastIndexOf('/')) : '';
    }
  };

  for (const [path, entry] of packages) {
    const from = nodes.get(path);
    if (!from) continue;
    const isImporter = importers.has(path);
    for (const { name, range, scope, optionalPeer } of npmDeclarations(entry)) {
      if (!isImporter && scope === 'development') continue;
      const target = locate(path, name);
      if (target === null) {
        const expected = scope === 'optional' || optionalPeer || (isImporter && scope === 'peer');
        if (!expected) builder.unresolved(from, name, range, scope, 'not present in the lockfile');
        continue;
      }
      if (packages.get(target)!.link === true) continue; // workspace member
      const to = nodes.get(target);
      if (to) builder.edge(from, to, scope, parseNpmAlias(range)?.range ?? range);
    }
  }
}

interface TreeNode {
  key: string;
  name: string;
  requires: [string, string][];
  children: Map<string, TreeNode>;
  parent: TreeNode | null;
}

/** Lockfile version 1: a nested tree that mirrors node_modules. */
function parseLegacyTree(builder: ProjectBuilder, lock: Json, input: ParseInput): void {
  const nodes: TreeNode[] = [];
  const build = (entries: unknown, parent: TreeNode): void => {
    for (const [name, value] of entriesOf(entries)) {
      const entry = asObject(value);
      const recorded = asString(entry.version);
      if (!recorded) continue;
      const alias = parseNpmAlias(recorded);
      const isVersion = /^\d/.test(alias?.range ?? recorded);
      const resolved = asString(entry.resolved) ?? (isVersion ? undefined : recorded);
      const node: TreeNode = {
        name,
        key: builder.dependency({
          name: alias?.name ?? name,
          version: alias?.range ?? recorded,
          source: npmResolvedSource(resolved),
          ...(asString(entry.integrity) ? { integrity: asString(entry.integrity)! } : {}),
        }),
        requires: stringEntries(entry.requires),
        children: new Map(),
        parent,
      };
      parent.children.set(name, node);
      nodes.push(node);
      build(entry.dependencies, node);
    }
  };
  const root: TreeNode = { key: '', name: '', requires: [], children: new Map(), parent: null };
  build(lock.dependencies, root);

  const locate = (from: TreeNode, name: string): TreeNode | null => {
    for (let node: TreeNode | null = from; node; node = node.parent) {
      const child = node.children.get(name);
      if (child) return child;
    }
    return null;
  };

  const required = new Set<TreeNode>();
  for (const node of nodes) {
    for (const [name, range] of node.requires) {
      const target = locate(node, name);
      // Version 1 does not say which requirements are optional, so a missing
      // one is most likely a platform-specific package and not an error.
      if (!target) continue;
      required.add(target);
      builder.edge(node.key, target.key, 'production', range);
    }
  }

  const importer = addNpmImporter(builder, input.files, input.directory);
  if (importer) {
    for (const { name, range, scope } of npmDeclarations(importer.manifest)) {
      const target = root.children.get(name);
      if (target)
        builder.edge(importer.id, target.key, scope, parseNpmAlias(range)?.range ?? range);
      else if (scope !== 'optional' && scope !== 'peer') {
        builder.unresolved(importer.id, name, range, scope, 'not present in the lockfile');
      }
    }
    return;
  }
  const id = builder.importer(input.directory, asString(lock.name), asString(lock.version));
  builder.warn(
    'missing-manifest',
    'package.json was not found; packages nothing else requires are treated as direct',
    input.path,
  );
  for (const node of root.children.values()) {
    if (!required.has(node)) builder.edge(id, node.key, 'production');
  }
}
