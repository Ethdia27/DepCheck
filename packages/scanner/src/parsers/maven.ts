import type { DependencyScope } from '@depcheck/core';
import { ProjectBuilder } from '../builder.js';
import { directoryOf, joinPath, type ProjectFiles } from '../files.js';
import { interpolate, MAVEN_SCOPES, type PomModel, parsePom, pomProperties } from './pom.js';
import type { FileParser } from './types.js';

/** Parents that are part of the same checkout, nearest first. */
function localParents(files: ProjectFiles, directory: string, model: PomModel): PomModel[] {
  const parents: PomModel[] = [];
  let current = model;
  let dir = directory;
  while (current.parent && parents.length < 20) {
    const relative = current.parent.relativePath ?? '../pom.xml';
    const target = joinPath(dir, relative.endsWith('.xml') ? relative : `${relative}/pom.xml`);
    const content = target === null ? null : files.read(target);
    if (content === null) break;
    const parent = parsePom(target!, content);
    // Maven ignores the file when the coordinates do not match.
    if (parent.artifactId !== current.parent.artifactId) break;
    parents.push(parent);
    current = parent;
    dir = directoryOf(target!);
  }
  return parents;
}

/** Coordinates of every module in the checkout; these are not dependencies. */
function localModules(files: ProjectFiles): Set<string> {
  const modules = new Set<string>();
  for (const file of files.list()) {
    if (!/(^|\/)pom\.xml$/.test(file)) continue;
    try {
      const pom = parsePom(file, files.read(file)!);
      modules.add(`${pom.groupId ?? pom.parent?.groupId}:${pom.artifactId}`);
    } catch {
      // Reported when that file is parsed in its own right.
    }
  }
  return modules;
}

export const pomParser: FileParser = {
  id: 'pom.xml',
  ecosystem: 'maven',
  kind: 'manifest',
  priority: 0,
  matches: (name) => name === 'pom.xml',
  parse({ path, directory, content, files }) {
    const model = parsePom(path, content);
    const builder = new ProjectBuilder('maven', 'maven', 'manifest-only');
    builder.file(path, content, 'pom.xml', 'manifest');
    const parents = localParents(files, directory, model);
    const properties = pomProperties(model, parents);
    const resolve = (value: string) => interpolate(value, properties);
    const id = builder.importer(
      directory,
      `${properties.get('project.groupId')}:${model.artifactId}`,
      resolve(properties.get('project.version') ?? '') || undefined,
    );
    const modules = localModules(files);
    const managed = new Map(
      [model, ...parents]
        .reverse()
        .flatMap((p) => p.managed)
        .map((d) => [`${resolve(d.groupId)}:${d.artifactId}`, d]),
    );
    for (const dependency of [model, ...parents].flatMap((p) => p.dependencies)) {
      const name = `${resolve(dependency.groupId)}:${resolve(dependency.artifactId)}`;
      if (modules.has(name)) continue;
      const management = managed.get(name);
      const version = resolve(dependency.version ?? management?.version ?? '');
      const scope = dependency.scope ?? management?.scope ?? 'compile';
      builder.requirement({
        from: id,
        name,
        // Left empty when a remote parent or BOM decides; the resolver fills it in.
        range: version.includes('${') ? '' : version,
        scope: dependency.optional ? 'optional' : (MAVEN_SCOPES[scope] ?? 'production'),
      });
    }
    builder.project.pom = { model, localParents: parents };
    return builder.build();
  },
};

/** `mvn dependency:tree -DoutputFile=dependency-tree.txt`: Maven's own answer. */
export const mavenTreeParser: FileParser = {
  id: 'maven-dependency-tree',
  ecosystem: 'maven',
  kind: 'lockfile',
  priority: 10,
  matches: (name) => name === 'dependency-tree.txt',
  parse({ path, directory, content }) {
    const builder = new ProjectBuilder('maven', 'maven', 'lockfile');
    builder.file(path, content, 'maven-dependency-tree', 'lockfile');
    const stack: string[] = [];
    let isTree = false;
    for (const raw of content.split(/\r?\n/)) {
      const line = raw.replace(/^\[INFO\] /, '');
      const match = /^((?:[|+\\ ][ -] ?)*)([\w.-]+(?::[\w.${}-]+){3,5})(?: .*)?$/.exec(line);
      if (!match) continue;
      const depth = Math.floor(match[1]!.length / 3);
      const parts = match[2]!.split(':');
      if (depth === 0) {
        // group:artifact:packaging:version
        stack.length = 0;
        stack.push(builder.importer(directory, `${parts[0]}:${parts[1]}`, parts.at(-1)));
        isTree = true;
        continue;
      }
      const parent = stack[depth - 1];
      if (!parent) continue;
      // group:artifact:type[:classifier]:version:scope
      const scope = parts.at(-1)!;
      const key = builder.dependency({
        name: `${parts[0]}:${parts[1]}`,
        version: parts.at(-2)!,
        source: { type: 'registry' },
      });
      const optional = /\(optional\)\s*$/.test(line);
      const mapped: DependencyScope = optional ? 'optional' : (MAVEN_SCOPES[scope] ?? 'production');
      // Below the first level Maven prints the inherited scope, which would
      // mark e.g. everything under a test dependency as test. Keep it simple.
      builder.edge(parent, key, depth === 1 ? mapped : optional ? 'optional' : 'production');
      stack.length = depth;
      stack.push(key);
    }
    return isTree ? builder.build() : null;
  },
};
