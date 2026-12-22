import type { DependencyScope, DependencySource } from '@depcheck/core';
import type { ProjectBuilder } from '../builder.js';
import { asArray, asObject, asString, type Json, parseJson, stringEntries } from '../data.js';
import { globToRegExp, joinPath, type ProjectFiles } from '../files.js';

export const NPM_DEPENDENCY_FIELDS: [string, DependencyScope][] = [
  ['dependencies', 'production'],
  ['optionalDependencies', 'optional'],
  ['devDependencies', 'development'],
  ['peerDependencies', 'peer'],
];

export interface NpmDeclaration {
  name: string;
  range: string;
  scope: DependencyScope;
  /** Peer dependency marked optional through `peerDependenciesMeta`. */
  optionalPeer: boolean;
}

/** Declared dependencies; npm repeats optional ones in `dependencies`. */
export function npmDeclarations(manifest: Json): NpmDeclaration[] {
  const optional = asObject(manifest.optionalDependencies);
  const peerMeta = asObject(manifest.peerDependenciesMeta);
  return NPM_DEPENDENCY_FIELDS.flatMap(([field, scope]) =>
    stringEntries(manifest[field])
      .filter(([name]) => !(field === 'dependencies' && Object.hasOwn(optional, name)))
      .map(([name, range]) => ({
        name,
        range,
        scope,
        optionalPeer: scope === 'peer' && String(asObject(peerMeta[name]).optional) === 'true',
      })),
  );
}

/** Classifies an npm requirement such as `^1.0.0`, `file:../x` or a Git URL. */
export function npmRequirementSource(range: string): DependencySource {
  if (/^(workspace|link|portal):/.test(range)) return { type: 'workspace' };
  if (/^file:|^\.{1,2}\/|^~?\//.test(range)) return { type: 'path', url: range };
  if (/^(git[+:@]|github:|gitlab:|bitbucket:|gist:)/.test(range) || /\.git(#.*)?$/.test(range)) {
    return { type: 'git', url: range };
  }
  if (/^https?:/.test(range)) {
    return { type: /^https:\/\/codeload\.github\.com/.test(range) ? 'git' : 'url', url: range };
  }
  // `owner/repo` shorthand. Scoped aliases start with `npm:` and never match.
  if (/^[\w.-]+\/[\w.-]+(#.*)?$/.test(range)) return { type: 'git', url: `github:${range}` };
  return { type: 'registry' };
}

/** Classifies the `resolved` URL a lockfile recorded for an installed package. */
export function npmResolvedSource(resolved: string | undefined): DependencySource {
  if (!resolved) return { type: 'registry' };
  // Registry tarballs live at `<registry>/<name>/-/<file>.tgz`.
  if (/^https?:.*\/-\//.test(resolved)) return { type: 'registry', url: resolved };
  // GitHub Packages and Artifactory use other layouts, but still serve tarballs by version.
  if (/^https?:\/\/npm\.pkg\.github\.com\//.test(resolved))
    return { type: 'registry', url: resolved };
  return { ...npmRequirementSource(resolved), url: resolved };
}

export interface Alias {
  name: string;
  range: string;
}

/** `npm:real-name@^1.0.0` → the package that is really installed. */
export function parseNpmAlias(range: string): Alias | null {
  if (!range.startsWith('npm:')) return null;
  const spec = range.slice(4);
  const at = spec.indexOf('@', 1);
  if (at === -1) return /^[\d^~>=<*]/.test(spec) ? null : { name: spec, range: '*' };
  return { name: spec.slice(0, at), range: spec.slice(at + 1) };
}

export function readPackageJson(
  files: ProjectFiles,
  directory: string,
): { path: string; content: string; manifest: Json } | null {
  const path = directory ? `${directory}/package.json` : 'package.json';
  const content = files.read(path);
  return content === null ? null : { path, content, manifest: parseJson(path, content) };
}

/** Directories of workspace members declared by a root manifest. */
export function workspaceDirectories(
  files: ProjectFiles,
  root: string,
  patterns: readonly string[],
): string[] {
  const include = patterns.filter((p) => !p.startsWith('!'));
  const exclude = patterns.filter((p) => p.startsWith('!')).map((p) => p.slice(1));
  const compile = (list: string[]) =>
    list.flatMap((p) => {
      const joined = joinPath(root, p.replace(/\/$/, ''));
      return joined === null ? [] : [globToRegExp(joined)];
    });
  const [included, excluded] = [compile(include), compile(exclude)];
  return files
    .list()
    .filter((f) => f.endsWith('/package.json'))
    .map((f) => f.slice(0, -'/package.json'.length))
    .filter(
      (d) => d !== root && included.some((r) => r.test(d)) && !excluded.some((r) => r.test(d)),
    );
}

export function workspacePatterns(manifest: Json): string[] {
  const field = manifest.workspaces;
  const list = Array.isArray(field) ? field : asArray(asObject(field).packages);
  return list.filter((p): p is string => typeof p === 'string');
}

/** Registers a package.json as an importer and records it as a source file. */
export function addNpmImporter(
  builder: ProjectBuilder,
  files: ProjectFiles,
  directory: string,
): { id: string; manifest: Json } | null {
  const found = readPackageJson(files, directory);
  if (!found) return null;
  builder.file(found.path, found.content, 'package.json', 'manifest');
  const id = builder.importer(
    directory,
    asString(found.manifest.name),
    asString(found.manifest.version),
  );
  return { id, manifest: found.manifest };
}
