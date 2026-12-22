import type { DependencyScope } from '@depcheck/core';
import { type ParsedProject, ProjectBuilder } from '../builder.js';
import { asObject, asString, entriesOf, type Json, parseJson, stringEntries } from '../data.js';
import { directoryOf, type ProjectFiles } from '../files.js';
import type { FileParser } from './types.js';
import { children, parseXml, text } from './xml.js';

const PROJECT_FILE = /\.(cs|fs|vb)proj$/;

function expand(value: string, properties: ReadonlyMap<string, string>): string {
  let current = value;
  for (let depth = 0; depth < 10 && current.includes('$('); depth++) {
    const next = current.replace(
      /\$\(([\w.]+)\)/g,
      (whole, key: string) => properties.get(key) ?? whole,
    );
    if (next === current) break;
    current = next;
  }
  return current;
}

function readProperties(project: Json, into: Map<string, string>): void {
  for (const group of children(project, 'PropertyGroup')) {
    for (const [key] of entriesOf(group)) {
      const value = text(group, key);
      if (value !== undefined && !key.startsWith('@')) into.set(key, value);
    }
  }
}

/** Finds the closest ancestor file, the way MSBuild imports `Directory.*.props`. */
function findUpwards(files: ProjectFiles, directory: string, name: string) {
  for (let dir = directory; ; dir = directoryOf(dir)) {
    const path = dir ? `${dir}/${name}` : name;
    const content = files.read(path);
    if (content !== null) return { path, content };
    if (dir === '') return null;
  }
}

interface PackageReference {
  name: string;
  version: string;
  scope: DependencyScope;
}

function attributeOrChild(item: unknown, name: string): string | undefined {
  return asString(asObject(item)[`@${name}`]) ?? text(item, name);
}

/** Reads PackageReference items, with central versions and shared properties. */
function packageReferences(
  builder: ProjectBuilder,
  files: ProjectFiles,
  path: string,
  content: string,
): PackageReference[] {
  const directory = directoryOf(path);
  const properties = new Map<string, string>();
  const central = new Map<string, string>();
  const shared: Json[] = [];
  for (const name of ['Directory.Build.props', 'Directory.Packages.props']) {
    const found = findUpwards(files, directory, name);
    if (!found) continue;
    builder.file(found.path, found.content, name, 'manifest');
    const props = parseXml(found.path, found.content, 'Project');
    readProperties(props, properties);
    shared.push(props);
    for (const item of children(props, 'ItemGroup').flatMap((g) => children(g, 'PackageVersion'))) {
      const id = attributeOrChild(item, 'Include');
      const version = attributeOrChild(item, 'Version');
      if (id && version) central.set(id.toLowerCase(), version);
    }
  }
  const project = parseXml(path, content, 'Project');
  readProperties(project, properties);

  const references = new Map<string, PackageReference>();
  for (const source of [...shared, project]) {
    for (const item of children(source, 'ItemGroup').flatMap((g) =>
      children(g, 'PackageReference'),
    )) {
      const name = attributeOrChild(item, 'Include') ?? attributeOrChild(item, 'Update');
      if (!name) continue;
      const declared =
        attributeOrChild(item, 'VersionOverride') ??
        attributeOrChild(item, 'Version') ??
        central.get(name.toLowerCase()) ??
        references.get(name.toLowerCase())?.version;
      const version = expand(declared ?? '', properties);
      if (version.includes('$(')) {
        builder.warn(
          'unresolved-property',
          `Version of ${name} uses an undefined property: ${version}`,
          path,
        );
      }
      // PrivateAssets="all" marks analyzers and build tools.
      const isPrivate = attributeOrChild(item, 'PrivateAssets')?.toLowerCase() === 'all';
      references.set(name.toLowerCase(), {
        name,
        version: version.includes('$(') ? '' : version,
        scope: isPrivate ? 'build' : 'production',
      });
    }
  }
  return [...references.values()];
}

const projectName = (path: string): string =>
  path.slice(path.lastIndexOf('/') + 1).replace(PROJECT_FILE, '');

export const nugetProjectParser: FileParser = {
  id: 'nuget-project',
  ecosystem: 'nuget',
  kind: 'manifest',
  priority: 1,
  matches: (name) => PROJECT_FILE.test(name),
  parse({ path, content, files }) {
    const builder = new ProjectBuilder('nuget', 'nuget', 'manifest-only');
    builder.file(path, content, 'nuget-project', 'manifest');
    const id = builder.importer(path, projectName(path));
    for (const { name, version, scope } of packageReferences(builder, files, path, content)) {
      builder.requirement({ from: id, name, range: version, scope });
    }
    return builder.build();
  },
};

export const packagesConfigParser: FileParser = {
  id: 'packages.config',
  ecosystem: 'nuget',
  kind: 'lockfile',
  priority: 0,
  matches: (name) => name === 'packages.config',
  parse({ path, directory, content }) {
    const builder = new ProjectBuilder('nuget', 'nuget', 'lockfile');
    builder.file(path, content, 'packages.config', 'lockfile');
    const id = builder.importer(directory, undefined);
    builder.warn(
      'flat-lockfile',
      'packages.config does not record which package requires which; every package is attached to the project',
      path,
    );
    for (const item of children(parseXml(path, content, 'packages'), 'package').map(asObject)) {
      const name = asString(item['@id']);
      const version = asString(item['@version']);
      if (!name || !version) continue;
      const key = builder.dependency({ name, version, source: { type: 'registry' } });
      builder.edge(
        id,
        key,
        item['@developmentDependency'] === 'true' ? 'development' : 'production',
      );
    }
    return builder.build();
  },
};

export const nugetLockParser: FileParser = {
  id: 'packages.lock.json',
  ecosystem: 'nuget',
  kind: 'lockfile',
  priority: 10,
  matches: (name) => name === 'packages.lock.json',
  parse({ path, directory, content, files }): ParsedProject {
    const lock = parseJson(path, content);
    const builder = new ProjectBuilder('nuget', 'nuget', 'lockfile');
    builder.file(path, content, 'packages.lock.json', 'lockfile');

    const prefix = directory ? `${directory}/` : '';
    const projectFile = files
      .list()
      .find(
        (f) =>
          f.startsWith(prefix) && PROJECT_FILE.test(f) && !f.slice(prefix.length).includes('/'),
      );
    const scopes = new Map<string, DependencyScope>();
    if (projectFile) {
      const projectContent = files.read(projectFile)!;
      builder.file(projectFile, projectContent, 'nuget-project', 'manifest');
      for (const r of packageReferences(builder, files, projectFile, projectContent)) {
        scopes.set(r.name.toLowerCase(), r.scope);
      }
    }
    const id = builder.importer(projectFile ?? directory, projectFile && projectName(projectFile));

    // Every target framework has its own closed graph.
    for (const [, framework] of entriesOf(lock.dependencies)) {
      const keys = new Map<string, string>();
      const packages = entriesOf(framework).map(([name, value]) => ({
        name,
        entry: asObject(value),
      }));
      for (const { name, entry } of packages) {
        const version = asString(entry.resolved);
        if (!version || entry.type === 'Project') continue;
        const integrity = asString(entry.contentHash);
        keys.set(
          name.toLowerCase(),
          builder.dependency({
            name,
            version,
            source: { type: 'registry' },
            ...(integrity ? { integrity: `sha512-${integrity}` } : {}),
          }),
        );
      }
      for (const { name, entry } of packages) {
        const from = keys.get(name.toLowerCase());
        if (from && entry.type === 'Direct') {
          builder.edge(
            id,
            from,
            scopes.get(name.toLowerCase()) ?? 'production',
            asString(entry.requested),
          );
        }
        // Dependencies of a referenced project reach us through that project.
        const parent = from ?? id;
        for (const [dependency, range] of stringEntries(entry.dependencies)) {
          const to = keys.get(dependency.toLowerCase());
          if (to) builder.edge(parent, to, 'production', range);
        }
      }
    }
    return builder.build();
  },
};
