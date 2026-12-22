import { DepCheckError, type DependencyScope, type DependencySource } from '@depcheck/core';
import { ProjectBuilder } from '../builder.js';
import { asArray, asObject, asString, entriesOf, type Json, parseToml } from '../data.js';
import { directoryOf, type ProjectFiles } from '../files.js';
import type { FileParser } from './types.js';

interface CargoDeclaration {
  name: string;
  range: string;
  scope: DependencyScope;
  source: DependencySource;
  marker?: string;
}

const TABLES: [string, DependencyScope][] = [
  ['dependencies', 'production'],
  ['dev-dependencies', 'development'],
  ['build-dependencies', 'build'],
];

function declarations(manifest: Json, workspace: Json): CargoDeclaration[] {
  const shared = asObject(workspace.dependencies);
  const read = (container: Json, marker?: string): CargoDeclaration[] =>
    TABLES.flatMap(([table, scope]) =>
      entriesOf(container[table]).map(([alias, value]) => {
        const inherited = asObject(value).workspace === true;
        const spec = inherited ? shared[alias] : value;
        const detail = asObject(spec);
        const git = asString(detail.git);
        const local = asString(detail.path);
        const range = typeof spec === 'string' ? spec : (asString(detail.version) ?? '*');
        const optional = detail.optional === true || asObject(value).optional === true;
        return {
          name: asString(detail.package) ?? alias,
          range,
          scope: optional ? ('optional' as const) : scope,
          source: git
            ? { type: 'git' as const, url: git }
            : local
              ? { type: 'path' as const, url: local }
              : { type: 'registry' as const },
          ...(marker ? { marker } : {}),
        };
      }),
    );
  return [
    ...read(manifest),
    ...entriesOf(manifest.target).flatMap(([target, table]) => read(asObject(table), target)),
  ];
}

/** Walks up to the manifest that defines the enclosing workspace. */
function findWorkspace(files: ProjectFiles, directory: string, manifest: Json): Json {
  if (manifest.workspace !== undefined) return asObject(manifest.workspace);
  for (let dir = directory; dir !== ''; ) {
    dir = directoryOf(dir);
    const path = dir ? `${dir}/Cargo.toml` : 'Cargo.toml';
    const content = files.read(path);
    const workspace = content === null ? undefined : parseToml(path, content).workspace;
    if (workspace !== undefined) return asObject(workspace);
  }
  return {};
}

function packageInfo(manifest: Json, workspace: Json): { name?: string; version?: string } {
  const pkg = asObject(manifest.package);
  const name = asString(pkg.name);
  const version = asString(pkg.version) ?? asString(asObject(workspace.package).version);
  return { ...(name ? { name } : {}), ...(version ? { version } : {}) };
}

export const cargoTomlParser: FileParser = {
  id: 'Cargo.toml',
  ecosystem: 'cargo',
  kind: 'manifest',
  priority: 0,
  matches: (name) => name === 'Cargo.toml',
  parse({ path, directory, content, files }) {
    const manifest = parseToml(path, content);
    if (manifest.package === undefined) return null; // a virtual workspace root
    const workspace = findWorkspace(files, directory, manifest);
    const builder = new ProjectBuilder('cargo', 'cargo', 'manifest-only');
    builder.file(path, content, 'Cargo.toml', 'manifest');
    const info = packageInfo(manifest, workspace);
    const id = builder.importer(directory, info.name, info.version);
    for (const declaration of declarations(manifest, workspace)) {
      if (declaration.source.type === 'path') continue;
      builder.requirement({ from: id, ...declaration });
    }
    return builder.build();
  },
};

export const cargoLockParser: FileParser = {
  id: 'Cargo.lock',
  ecosystem: 'cargo',
  kind: 'lockfile',
  priority: 10,
  matches: (name) => name === 'Cargo.lock',
  parse({ path, directory, content, files }) {
    const lock = parseToml(path, content);
    const entries = [...asArray(lock.package), ...(lock.root ? [lock.root] : [])].map(asObject);
    if (entries.length === 0) throw new DepCheckError('PARSE_FAILED', `${path} lists no packages`);
    const builder = new ProjectBuilder('cargo', 'cargo', 'lockfile');
    builder.file(path, content, 'Cargo.lock', 'lockfile');

    const manifests = new Map<string, { directory: string; manifest: Json; workspace: Json }>();
    const prefix = directory ? `${directory}/` : '';
    for (const file of files.list()) {
      if (!file.startsWith(prefix) || !/(^|\/)Cargo\.toml$/.test(file)) continue;
      const text = files.read(file)!;
      const manifest = parseToml(file, text);
      const memberDirectory = directoryOf(file);
      const workspace = findWorkspace(files, memberDirectory, manifest);
      const { name } = packageInfo(manifest, workspace);
      if (!name || manifests.has(name)) continue;
      manifests.set(name, { directory: memberDirectory, manifest, workspace });
      builder.file(file, text, 'Cargo.toml', 'manifest');
    }

    interface Node {
      id: string;
      version: string;
      source?: string;
      member: boolean;
      entry: Json;
    }
    const byName = new Map<string, Node[]>();
    for (const entry of entries) {
      const name = asString(entry.name);
      const version = asString(entry.version);
      if (!name || !version) continue;
      const source = asString(entry.source);
      const member = source === undefined;
      const checksum = asString(entry.checksum);
      const id = member
        ? builder.importer(manifests.get(name)?.directory ?? `${prefix}${name}`, name, version)
        : builder.dependency({
            name,
            version,
            source: source.startsWith('git+')
              ? { type: 'git', url: source }
              : { type: 'registry', url: source },
            ...(checksum ? { integrity: `sha256:${checksum}` } : {}),
          });
      const list = byName.get(name) ?? [];
      list.push({ id, version, member, entry, ...(source ? { source } : {}) });
      byName.set(name, list);
    }

    for (const nodes of byName.values()) {
      for (const node of nodes) {
        const info = node.member ? manifests.get(String(node.entry.name)) : undefined;
        const declared = info ? declarations(info.manifest, info.workspace) : [];
        for (const reference of asArray(node.entry.dependencies)) {
          // "name", "name version" or "name version (source)"
          const [name, version, source] = String(reference).split(' ');
          const target = byName
            .get(name!)
            ?.find(
              (n) =>
                (!version || n.version === version) &&
                (!source ||
                  !n.source ||
                  source === `(${n.source})` ||
                  source === `(${n.source.split('#')[0]})`),
            );
          if (!target) {
            builder.unresolved(
              node.id,
              name!,
              version ?? '',
              'production',
              'not present in the lockfile',
            );
            continue;
          }
          if (target.member) continue;
          const matching = declared.filter((d) => d.name === name);
          if (matching.length === 0) builder.edge(node.id, target.id, 'production');
          for (const d of matching) builder.edge(node.id, target.id, d.scope, d.range);
        }
      }
    }
    return builder.build();
  },
};
