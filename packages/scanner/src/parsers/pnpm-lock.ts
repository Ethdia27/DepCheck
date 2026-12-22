import { DepCheckError, type DependencyScope } from '@depcheck/core';
import { ProjectBuilder } from '../builder.js';
import { asObject, asString, entriesOf, type Json, parseYaml, stringEntries } from '../data.js';
import { joinPath } from '../files.js';
import {
  addNpmImporter,
  NPM_DEPENDENCY_FIELDS,
  npmDeclarations,
  npmResolvedSource,
  parseNpmAlias,
} from './npm-common.js';
import type { FileParser } from './types.js';

interface DepPath {
  name: string;
  version: string;
}

/**
 * Splits a pnpm dependency path. Formats by lockfile version:
 * 5.x `/name/1.0.0_peers`, 6.x `/name@1.0.0(peers)`, 9.x `name@1.0.0(peers)`.
 */
export function parseDepPath(depPath: string): DepPath | null {
  const path = depPath.replace(/^\//, '').replace(/\(.*$/s, '');
  // Checked first: legacy peer suffixes contain "@" too.
  const legacy = /^((?:@[^/]+\/)?[^/@]+)\/(\d[^/_]*)(?:_.*)?$/.exec(path);
  if (legacy) return { name: legacy[1]!, version: legacy[2]! };
  const at = path.indexOf('@', 1);
  return at > 0 ? { name: path.slice(0, at), version: path.slice(at + 1) } : null;
}

export const pnpmLockParser: FileParser = {
  id: 'pnpm-lock.yaml',
  ecosystem: 'npm',
  kind: 'lockfile',
  priority: 30,
  matches: (name) => name === 'pnpm-lock.yaml',
  parse({ path, directory, content, files }) {
    const lock = parseYaml(path, content);
    if (lock.lockfileVersion === undefined) {
      throw new DepCheckError('PARSE_FAILED', `${path} has no lockfileVersion`);
    }
    const builder = new ProjectBuilder('npm', 'pnpm', 'lockfile');
    builder.file(path, content, 'pnpm-lock.yaml', 'lockfile');

    const metadata = asObject(lock.packages);
    // Version 9 split resolved graphs ("snapshots") from package metadata.
    const snapshots = lock.snapshots === undefined ? metadata : asObject(lock.snapshots);
    const keys = new Map<string, string>();

    for (const [depPath, value] of entriesOf(snapshots)) {
      const meta = asObject(metadata[depPath.replace(/\(.*$/s, '')] ?? metadata[depPath] ?? value);
      const parsed = parseDepPath(depPath);
      const name = asString(meta.name) ?? parsed?.name;
      const version = asString(meta.version) ?? parsed?.version;
      if (!name || !version) {
        builder.warn('unrecognised-entry', `Could not interpret "${depPath}"`, path);
        continue;
      }
      const resolution = asObject(meta.resolution);
      const url = asString(resolution.tarball) ?? asString(resolution.repo);
      // The path holds the URL even when the metadata adds a version number.
      const reference = parsed?.version ?? version;
      const isUrl = /^(https?|git\+|git@|file):/.test(reference) || resolution.repo !== undefined;
      const integrity = asString(resolution.integrity);
      keys.set(
        depPath,
        builder.dependency({
          name,
          version,
          source: isUrl ? npmResolvedSource(url ?? reference) : { type: 'registry' },
          ...(integrity ? { integrity } : {}),
          ...(asString(meta.requiresBuild) === 'true' ? { hasInstallScript: true } : {}),
        }),
      );
    }

    /** Maps a (name, reference) pair as written in the lockfile to a node. */
    const locate = (name: string, reference: string): string | null => {
      for (const candidate of [
        `${name}@${reference}`,
        `/${name}@${reference}`,
        `/${name}/${reference}`,
        reference,
        `/${reference}`,
      ]) {
        const key = keys.get(candidate);
        if (key) return key;
      }
      return null;
    };
    const isLocal = (reference: string) => /^(link|workspace):/.test(reference);

    for (const [depPath, value] of entriesOf(snapshots)) {
      const from = keys.get(depPath);
      if (!from) continue;
      const entry = asObject(value);
      const meta = asObject(metadata[depPath.replace(/\(.*$/s, '')] ?? entry);
      const peers = asObject(meta.peerDependencies);
      for (const field of ['dependencies', 'optionalDependencies'] as const) {
        for (const [name, reference] of stringEntries(entry[field])) {
          if (isLocal(reference)) continue;
          const to = locate(name, reference);
          const peerRange = asString(peers[name]);
          // Only peer ranges are recorded here; regular ones are not in the file.
          const scope: DependencyScope =
            peerRange !== undefined ? 'peer' : field === 'dependencies' ? 'production' : 'optional';
          if (to) builder.edge(from, to, scope, peerRange);
          else if (scope !== 'optional') {
            builder.unresolved(from, name, reference, scope, 'not present in the lockfile');
          }
        }
      }
    }

    // Single-project lockfiles before version 9 inline the root importer.
    const importers: [string, unknown][] =
      lock.importers === undefined ? [['.', lock]] : entriesOf(lock.importers);
    for (const [importerPath, value] of importers) {
      const projectPath = joinPath(directory, importerPath);
      if (projectPath === null) continue;
      const found = addNpmImporter(builder, files, projectPath);
      const id = found?.id ?? builder.importer(projectPath, undefined);
      const declared = new Map(
        found ? npmDeclarations(found.manifest).map((d) => [`${d.scope}:${d.name}`, d.range]) : [],
      );
      const importer = asObject(value);
      const specifiers = asObject(importer.specifiers);
      for (const [field, scope] of NPM_DEPENDENCY_FIELDS) {
        for (const [name, raw] of entriesOf(importer[field])) {
          const entry: Json = typeof raw === 'string' ? { version: raw } : asObject(raw);
          const reference = asString(entry.version);
          if (!reference || isLocal(reference)) continue;
          const range =
            asString(entry.specifier) ??
            asString(specifiers[name]) ??
            declared.get(`${scope}:${name}`);
          const to = locate(name, reference);
          if (to) builder.edge(id, to, scope, range && (parseNpmAlias(range)?.range ?? range));
          else
            builder.unresolved(id, name, range ?? reference, scope, 'not present in the lockfile');
        }
      }
    }
    return builder.build();
  },
};
