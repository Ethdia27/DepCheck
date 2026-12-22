import { DepCheckError } from '@depcheck/core';
import { ProjectBuilder } from '../builder.js';
import { asObject, asString, entriesOf, parseYaml, stringEntries } from '../data.js';
import type { ProjectFiles } from '../files.js';
import {
  addNpmImporter,
  npmDeclarations,
  npmRequirementSource,
  npmResolvedSource,
  parseNpmAlias,
  workspaceDirectories,
  workspacePatterns,
} from './npm-common.js';
import type { FileParser, ParseInput } from './types.js';

export interface YarnEntry {
  descriptors: string[];
  version: string;
  resolved?: string;
  integrity?: string;
  dependencies: [string, string][];
  optionalDependencies: [string, string][];
}

/** Parses the Yarn 1 format: YAML-like, but with its own quoting rules. */
export function parseYarnV1(file: string, content: string): YarnEntry[] {
  const entries: YarnEntry[] = [];
  let entry: YarnEntry | null = null;
  let block: [string, string][] | null = null;

  const fail = (line: number, reason: string): never => {
    throw new DepCheckError('PARSE_FAILED', `${file}:${line + 1}: ${reason}`);
  };
  const tokens = (text: string, line: number): string[] => {
    const result: string[] = [];
    let rest = text.trim();
    while (rest) {
      if (rest.startsWith('"')) {
        const match = /^"((?:[^"\\]|\\.)*)"/.exec(rest);
        if (!match) return fail(line, 'unterminated string');
        result.push(match[1]!.replace(/\\(.)/g, '$1'));
        rest = rest.slice(match[0].length).trimStart();
      } else {
        const match = /^[^\s,"]+/.exec(rest);
        if (!match) return fail(line, `unexpected "${rest[0]}"`);
        result.push(match[0]);
        rest = rest.slice(match[0].length).trimStart();
      }
      if (rest.startsWith(',')) rest = rest.slice(1).trimStart();
    }
    return result;
  };

  const lines = content.split(/\r?\n/);
  for (const [index, line] of lines.entries()) {
    if (line.trim() === '' || line.trimStart().startsWith('#')) continue;
    if (/^(<<<<<<<|=======|>>>>>>>)/.test(line)) fail(index, 'unresolved merge conflict');
    const indent = line.length - line.trimStart().length;
    if (indent === 0) {
      if (!line.trimEnd().endsWith(':')) fail(index, 'expected an entry header');
      entry = {
        descriptors: tokens(line.trimEnd().slice(0, -1), index),
        version: '',
        dependencies: [],
        optionalDependencies: [],
      };
      entries.push(entry);
      block = null;
    } else if (!entry) {
      fail(index, 'property outside of an entry');
    } else if (indent === 2) {
      block = null;
      const trimmed = line.trim();
      if (trimmed === 'dependencies:') block = entry.dependencies;
      else if (trimmed === 'optionalDependencies:') block = entry.optionalDependencies;
      else {
        const [key, value] = tokens(trimmed, index);
        if (key === 'version' && value) entry.version = value;
        else if (key === 'resolved' && value) entry.resolved = value;
        else if (key === 'integrity' && value) entry.integrity = value;
      }
    } else if (block) {
      const [name, range] = tokens(line, index);
      if (name && range) block.push([name, range]);
    }
  }
  const incomplete = entries.find((e) => !e.version);
  if (incomplete) {
    throw new DepCheckError(
      'PARSE_FAILED',
      `${file}: "${incomplete.descriptors[0]}" has no version`,
    );
  }
  return entries;
}

function splitDescriptor(descriptor: string): { name: string; range: string } {
  const at = descriptor.indexOf('@', 1);
  return at === -1
    ? { name: descriptor, range: '' }
    : { name: descriptor.slice(0, at), range: descriptor.slice(at + 1) };
}

/** Finds nodes by descriptor, tolerating the `npm:` prefix Yarn 2+ adds. */
class DescriptorIndex {
  readonly #exact = new Map<string, string>();
  readonly #byName = new Map<string, Set<string>>();

  add(descriptor: string, key: string): void {
    const { name, range } = splitDescriptor(descriptor);
    this.#exact.set(`${name}@${range.replace(/^npm:/, '')}`, key);
    const keys = this.#byName.get(name) ?? new Set();
    this.#byName.set(name, keys.add(key));
  }

  find(name: string, range: string): string | null {
    const exact = this.#exact.get(`${name}@${range.replace(/^npm:/, '')}`);
    if (exact) return exact;
    // `resolutions` rewrite ranges. With a single candidate there is no doubt.
    const candidates = this.#byName.get(name);
    return candidates?.size === 1 ? [...candidates][0]! : null;
  }
}

export const yarnLockParser: FileParser = {
  id: 'yarn.lock',
  ecosystem: 'npm',
  kind: 'lockfile',
  priority: 20,
  matches: (name) => name === 'yarn.lock',
  parse(input) {
    const berry = /^__metadata:/m.test(input.content);
    const builder = new ProjectBuilder('npm', berry ? 'yarn-berry' : 'yarn', 'lockfile');
    builder.file(input.path, input.content, 'yarn.lock', 'lockfile');
    const index = new DescriptorIndex();
    if (berry) addBerryPackages(builder, index, input);
    else addClassicPackages(builder, index, input);
    addImporters(builder, index, input.files, input.directory, input.path);
    return builder.build();
  },
};

function link(
  builder: ProjectBuilder,
  index: DescriptorIndex,
  from: string,
  dependencies: [string, string][],
  scope: 'production' | 'optional',
): void {
  for (const [name, range] of dependencies) {
    const to = index.find(name, range);
    if (to) builder.edge(from, to, scope, declaredRange(range));
    else if (scope === 'production' && npmRequirementSource(range).type !== 'workspace') {
      builder.unresolved(from, name, range, scope, 'not present in the lockfile');
    }
  }
}

function declaredRange(range: string): string {
  return parseNpmAlias(range)?.range ?? range.replace(/^npm:/, '');
}

function addClassicPackages(
  builder: ProjectBuilder,
  index: DescriptorIndex,
  { path, content }: ParseInput,
): void {
  const added = parseYarnV1(path, content).map((entry) => {
    const { name, range } = splitDescriptor(entry.descriptors[0]!);
    const key = builder.dependency({
      name: parseNpmAlias(range)?.name ?? name,
      version: entry.version,
      source: npmResolvedSource(
        entry.resolved?.replace('registry.yarnpkg.com', 'registry.npmjs.org'),
      ),
      ...(entry.integrity ? { integrity: entry.integrity } : {}),
    });
    for (const descriptor of entry.descriptors) index.add(descriptor, key);
    return { entry, key };
  });
  for (const { entry, key } of added) {
    // Yarn repeats optional dependencies in both blocks.
    const optional = new Set(entry.optionalDependencies.map(([name]) => name));
    link(
      builder,
      index,
      key,
      entry.dependencies.filter(([n]) => !optional.has(n)),
      'production',
    );
    link(builder, index, key, entry.optionalDependencies, 'optional');
  }
}

function addBerryPackages(
  builder: ProjectBuilder,
  index: DescriptorIndex,
  { path, content }: ParseInput,
): void {
  const pending: { key: string; required: [string, string][]; optional: [string, string][] }[] = [];
  for (const [header, value] of entriesOf(parseYaml(path, content))) {
    if (header === '__metadata') continue;
    const entry = asObject(value);
    const resolution = asString(entry.resolution);
    const version = asString(entry.version);
    if (!resolution || !version) {
      builder.warn('unrecognised-entry', `Could not interpret "${header}"`, path);
      continue;
    }
    const { name, range } = splitDescriptor(resolution);
    if (range.startsWith('workspace:')) continue;
    const isRegistry = /^(npm|patch):/.test(range);
    const key = builder.dependency({
      name,
      version,
      source: isRegistry ? { type: 'registry' } : npmResolvedSource(range),
    });
    for (const descriptor of header.split(/,\s*/)) index.add(descriptor, key);
    const meta = asObject(entry.dependenciesMeta);
    const all = stringEntries(entry.dependencies);
    const isOptional = ([n]: [string, string]) => asString(asObject(meta[n]).optional) === 'true';
    pending.push({
      key,
      required: all.filter((d) => !isOptional(d)),
      optional: all.filter(isOptional),
    });
  }
  for (const { key, required, optional } of pending) {
    link(builder, index, key, required, 'production');
    link(builder, index, key, optional, 'optional');
  }
}

function addImporters(
  builder: ProjectBuilder,
  index: DescriptorIndex,
  files: ProjectFiles,
  directory: string,
  lockfile: string,
): void {
  const root = addNpmImporter(builder, files, directory);
  if (!root) {
    builder.importer(directory, undefined);
    builder.warn(
      'missing-manifest',
      'yarn.lock does not say which dependencies are direct and package.json was not found',
      lockfile,
    );
    return;
  }
  const members = workspaceDirectories(files, directory, workspacePatterns(root.manifest)).flatMap(
    (d) => addNpmImporter(builder, files, d) ?? [],
  );
  const localNames = new Set(members.map((m) => asString(m.manifest.name)));
  for (const { id, manifest } of [root, ...members]) {
    for (const { name, range, scope } of npmDeclarations(manifest)) {
      if (scope === 'peer' || npmRequirementSource(range).type === 'workspace') continue;
      const to = index.find(name, range);
      if (to) builder.edge(id, to, scope, declaredRange(range));
      else if (!localNames.has(name) && scope !== 'optional') {
        builder.unresolved(id, name, range, scope, 'not present in the lockfile');
      }
    }
  }
}
