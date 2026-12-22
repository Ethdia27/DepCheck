import { DepCheckError, type DependencyScope, getEcosystem } from '@depcheck/core';
import { type ParsedProject, ProjectBuilder } from '../builder.js';
import {
  asArray,
  asObject,
  asString,
  entriesOf,
  type Json,
  parseJson,
  parseToml,
} from '../data.js';
import { directoryOf, joinPath, type ProjectFiles } from '../files.js';
import { addPyproject, type PythonRequirement, parsePep508 } from './python-common.js';
import type { FileParser } from './types.js';

const normalize = getEcosystem('pypi').normalizeName;

export const pyprojectParser: FileParser = {
  id: 'pyproject.toml',
  ecosystem: 'pypi',
  kind: 'manifest',
  priority: 1,
  matches: (name) => name === 'pyproject.toml',
  parse({ directory, files }) {
    const builder = new ProjectBuilder('pypi', 'pip', 'manifest-only');
    const { id, project } = addPyproject(builder, files, directory)!;
    for (const requirement of project.requirements)
      builder.requirement({ from: id, ...requirement });
    return builder.build();
  },
};

interface RequirementLine extends PythonRequirement {
  /** Names from pip-compile's "# via" annotations. */
  via: string[];
  /** Listed as an input rather than as somebody's dependency. */
  isInput: boolean;
}

/** Reads a requirements file, following `-r` includes inside the project. */
function readRequirements(
  builder: ProjectBuilder,
  files: ProjectFiles,
  path: string,
  seen: Set<string>,
): RequirementLine[] {
  if (seen.has(path)) return [];
  seen.add(path);
  const content = files.read(path);
  if (content === null) {
    builder.warn('missing-include', `Included requirements file ${path} was not found`, path);
    return [];
  }
  builder.file(path, content, 'requirements.txt', 'manifest');
  const result: RequirementLine[] = [];
  let current: RequirementLine | null = null;
  let inVia = false;

  for (const raw of content.replace(/\\\r?\n/g, ' ').split(/\r?\n/)) {
    const line = raw.trim();
    if (line === '') continue;
    if (line.startsWith('#')) {
      // pip-compile writes "# via flask" or a "# via" block with one name per line.
      const via = /^#\s+via\b\s*(.*)$/.exec(line);
      const text = via ? via[1]! : inVia && /^#\s{2,}\S/.test(line) ? line.slice(1).trim() : null;
      if (current && text !== null && /^\s/.test(raw)) {
        inVia = true;
        for (const item of text
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean)) {
          if (/^-[rc]\s|\.(in|txt|toml)\b|\(/.test(item)) current.isInput = true;
          else current.via.push(normalize(item));
        }
      }
      continue;
    }
    inVia = false;
    const include = /^(?:-r|--requirement)[\s=]+(\S+)/.exec(line);
    if (include) {
      const target = joinPath(directoryOf(path), include[1]!);
      if (target === null) {
        builder.warn(
          'unsafe-include',
          `Ignored include outside of the project: ${include[1]}`,
          path,
        );
      } else result.push(...readRequirements(builder, files, target, seen));
      current = null;
      continue;
    }
    const editable = /^(?:-e|--editable)[\s=]+(\S+)/.exec(line);
    if (editable) {
      const url = editable[1]!;
      const egg = /[#&]egg=([\w.-]+)/.exec(url)?.[1];
      current = null;
      if (!url.includes('://')) continue; // a local project, not a dependency
      if (egg)
        result.push({ name: egg, range: '', source: { type: 'git', url }, via: [], isInput: true });
      else builder.warn('unnamed-requirement', `No package name in "${line}"`, path);
      continue;
    }
    if (line.startsWith('-')) {
      current = null;
      continue;
    }
    const text = line
      .replace(/\s+#.*$/, '')
      .replace(/\s+--(hash|config-settings|global-option)[=\s].*$/, '');
    const parsed = parsePep508(text);
    if (!parsed) {
      builder.warn('unparsed-requirement', `Could not interpret "${text}"`, path);
      current = null;
      continue;
    }
    current = { ...parsed, via: [], isInput: false };
    result.push(current);
  }
  return result;
}

const PINNED = /^===?([^,*]+)$/;

export const requirementsParser: FileParser = {
  id: 'requirements.txt',
  ecosystem: 'pypi',
  kind: 'manifest',
  priority: 0,
  matches: (name) =>
    /^(requirements([-_.][\w-]+)*|dev-requirements|test-requirements)\.txt$/.test(name),
  parse({ path, directory, files }) {
    const builder = new ProjectBuilder('pypi', 'pip', 'manifest-only');
    const id = builder.importer(directory, undefined);
    const lines = readRequirements(builder, files, path, new Set());
    const scope: DependencyScope = /dev|test|lint|docs/.test(path.slice(directory.length))
      ? 'development'
      : 'production';

    // Fully pinned output of pip-compile or uv records the graph in comments,
    // which makes it as good as a lockfile.
    const compiled =
      lines.length > 0 &&
      lines.every((l) => PINNED.test(l.range) && (l.via.length > 0 || l.isInput));
    if (!compiled) {
      for (const { name, range, source, marker } of lines) {
        builder.requirement({
          from: id,
          name,
          range,
          source,
          scope,
          ...(marker ? { marker } : {}),
        });
      }
      return builder.build();
    }
    builder.project.resolution = 'lockfile';
    const keys = new Map(
      lines.map((l) => [
        normalize(l.name),
        builder.dependency({ name: l.name, version: PINNED.exec(l.range)![1]!, source: l.source }),
      ]),
    );
    for (const line of lines) {
      const to = keys.get(normalize(line.name))!;
      if (line.isInput) builder.edge(id, to, scope);
      for (const parent of line.via) {
        const from = keys.get(parent);
        if (from) builder.edge(from, to, 'production');
        // The parent is the project itself when compiled from pyproject.toml.
        else builder.edge(id, to, scope);
      }
    }
    return builder.build();
  },
};

/** Connects lockfile packages by name; Python environments hold one version of each. */
class NameIndex {
  readonly #keys = new Map<string, { key: string; version: string }[]>();
  add(name: string, version: string, key: string): void {
    const list = this.#keys.get(normalize(name)) ?? [];
    list.push({ key, version });
    this.#keys.set(normalize(name), list);
  }
  find(name: string, range?: string): string | null {
    const list = this.#keys.get(normalize(name));
    if (!list) return null;
    if (list.length === 1 || !range) return list[0]!.key;
    const { versioning } = getEcosystem('pypi');
    return (list.find((c) => versioning.satisfies(c.version, range)) ?? list[0]!).key;
  }
}

export const poetryLockParser: FileParser = {
  id: 'poetry.lock',
  ecosystem: 'pypi',
  kind: 'lockfile',
  priority: 20,
  matches: (name) => name === 'poetry.lock',
  parse({ path, directory, content, files }) {
    const lock = parseToml(path, content);
    if (!Array.isArray(lock.package) && lock.metadata === undefined) {
      throw new DepCheckError('PARSE_FAILED', `${path} has no packages`);
    }
    const builder = new ProjectBuilder('pypi', 'poetry', 'lockfile');
    builder.file(path, content, 'poetry.lock', 'lockfile');
    const index = new NameIndex();
    const packages = asArray(lock.package)
      .map(asObject)
      .flatMap((entry) => {
        const name = asString(entry.name);
        const version = asString(entry.version);
        if (!name || !version) return [];
        const source = asObject(entry.source);
        const type = asString(source.type);
        const url = asString(source.url);
        const key = builder.dependency({
          name,
          version,
          source: {
            type:
              type === 'git'
                ? 'git'
                : type === 'url'
                  ? 'url'
                  : type === 'directory' || type === 'file'
                    ? 'path'
                    : 'registry',
            ...(url ? { url } : {}),
          },
        });
        index.add(name, version, key);
        return [{ key, name, entry }];
      });

    const hasIncoming = new Set<string>();
    for (const { key, entry } of packages) {
      for (const [name, spec] of entriesOf(entry.dependencies)) {
        const specs = (Array.isArray(spec) ? spec : [spec]).map((s) =>
          typeof s === 'string' ? { version: s, optional: false } : (asObject(s) as Json),
        );
        const range = specs.map((s) => asString(s.version) ?? '*').join(' || ');
        const to = index.find(name, range);
        // Absent means a marker excluded it for every supported environment.
        if (!to) continue;
        hasIncoming.add(to);
        const optional = specs.every((s) => s.optional === true);
        builder.edge(key, to, optional ? 'optional' : 'production', range);
      }
    }

    const found = addPyproject(builder, files, directory);
    if (found) {
      for (const { name, range, scope } of found.project.requirements) {
        if (scope === 'build') continue;
        const to = index.find(name, range);
        if (to) builder.edge(found.id, to, scope, range);
        else if (scope !== 'optional') {
          builder.unresolved(found.id, name, range, scope, 'not present in the lockfile');
        }
      }
      return builder.build();
    }
    const id = builder.importer(directory, undefined);
    builder.warn(
      'missing-manifest',
      'pyproject.toml was not found; packages nothing else requires are treated as direct',
      path,
    );
    for (const { key, entry } of packages) {
      if (hasIncoming.has(key)) continue;
      const groups = asArray(entry.groups);
      const dev = entry.category === 'dev' || (groups.length > 0 && !groups.includes('main'));
      builder.edge(id, key, dev ? 'development' : 'production');
    }
    return builder.build();
  },
};

export const uvLockParser: FileParser = {
  id: 'uv.lock',
  ecosystem: 'pypi',
  kind: 'lockfile',
  priority: 30,
  matches: (name) => name === 'uv.lock',
  parse({ path, directory, content, files }): ParsedProject {
    const lock = parseToml(path, content);
    if (lock.version === undefined) {
      throw new DepCheckError('PARSE_FAILED', `${path} has no version field`);
    }
    const builder = new ProjectBuilder('pypi', 'uv', 'lockfile');
    builder.file(path, content, 'uv.lock', 'lockfile');
    const index = new NameIndex();
    const members: { id: string; entry: Json }[] = [];
    const packages: { key: string; entry: Json }[] = [];

    for (const entry of asArray(lock.package).map(asObject)) {
      const name = asString(entry.name);
      if (!name) continue;
      const source = asObject(entry.source);
      const local = asString(source.editable) ?? asString(source.virtual);
      if (local !== undefined) {
        const memberPath = joinPath(directory, local);
        if (memberPath === null) continue;
        addPyproject(builder, files, memberPath);
        members.push({ id: builder.importer(memberPath, name, asString(entry.version)), entry });
        continue;
      }
      const git = asString(source.git);
      const url = asString(source.url);
      const directorySource = asString(source.directory) ?? asString(source.path);
      const version = asString(entry.version) ?? '0';
      const key = builder.dependency({
        name,
        version,
        source: git
          ? { type: 'git', url: git }
          : url
            ? { type: 'url', url }
            : directorySource
              ? { type: 'path', url: directorySource }
              : { type: 'registry' },
      });
      index.add(name, version, key);
      packages.push({ key, entry });
    }

    const memberNames = new Set(members.map((m) => normalize(String(m.entry.name))));
    const connect = (
      from: string,
      list: unknown,
      scope: DependencyScope,
      ranges?: Map<string, string>,
    ) => {
      for (const item of asArray(list).map(asObject)) {
        const name = asString(item.name);
        if (!name || memberNames.has(normalize(name))) continue;
        const pinned = asString(item.version);
        const range = ranges?.get(normalize(name));
        const to = index.find(name, pinned ? `==${pinned}` : range);
        if (to) builder.edge(from, to, scope, range);
        else builder.unresolved(from, name, range ?? '', scope, 'not present in the lockfile');
      }
    };
    for (const { key, entry } of packages) {
      connect(key, entry.dependencies, 'production');
      for (const [, list] of entriesOf(entry['optional-dependencies']))
        connect(key, list, 'optional');
    }
    for (const { id, entry } of members) {
      const metadata = asObject(entry.metadata);
      const declared = (list: unknown) =>
        new Map(
          asArray(list)
            .map(asObject)
            .map((r) => [normalize(String(r.name)), asString(r.specifier) ?? ''] as const),
        );
      const ranges = declared(metadata['requires-dist']);
      connect(id, entry.dependencies, 'production', ranges);
      for (const [, list] of entriesOf(entry['optional-dependencies']))
        connect(id, list, 'optional', ranges);
      for (const [group, list] of entriesOf(entry['dev-dependencies'])) {
        connect(id, list, 'development', declared(asObject(metadata['requires-dev'])[group]));
      }
    }
    return builder.build();
  },
};

export const pipfileLockParser: FileParser = {
  id: 'Pipfile.lock',
  ecosystem: 'pypi',
  kind: 'lockfile',
  priority: 10,
  matches: (name) => name === 'Pipfile.lock',
  parse({ path, directory, content, files }) {
    const lock = parseJson(path, content);
    const builder = new ProjectBuilder('pypi', 'pipenv', 'lockfile');
    builder.file(path, content, 'Pipfile.lock', 'lockfile');
    const id = builder.importer(directory, undefined);
    const pipfilePath = directory ? `${directory}/Pipfile` : 'Pipfile';
    const pipfile = files.read(pipfilePath);
    const manifest = pipfile === null ? null : parseToml(pipfilePath, pipfile);
    if (pipfile !== null) builder.file(pipfilePath, pipfile, 'Pipfile', 'manifest');
    builder.warn(
      'flat-lockfile',
      'Pipfile.lock does not record which package requires which; transitive packages are attached to the project',
      path,
    );
    for (const [section, manifestSection, scope] of [
      ['default', 'packages', 'production'],
      ['develop', 'dev-packages', 'development'],
    ] as const) {
      const declared = new Map(
        entriesOf(manifest?.[manifestSection]).map(([name, spec]) => [
          normalize(name),
          asString(spec) ?? asString(asObject(spec).version) ?? '',
        ]),
      );
      for (const [name, value] of entriesOf(lock[section])) {
        const entry = asObject(value);
        const version = PINNED.exec(asString(entry.version) ?? '')?.[1];
        const git = asString(entry.git);
        if (!version && !git) continue;
        const key = builder.dependency({
          name,
          version: version ?? asString(entry.ref) ?? '0',
          source: git ? { type: 'git', url: git } : { type: 'registry' },
        });
        const range = declared.get(normalize(name));
        builder.edge(id, key, scope, range === '*' ? '' : range);
      }
    }
    return builder.build();
  },
};
