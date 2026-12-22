import type { DependencyScope, DependencySource } from '@depcheck/core';
import type { ProjectBuilder } from '../builder.js';
import { asArray, asObject, asString, entriesOf, type Json, parseToml } from '../data.js';
import type { ProjectFiles } from '../files.js';

export interface PythonRequirement {
  name: string;
  range: string;
  source: DependencySource;
  marker?: string;
}

const NAME = /^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*/;

/** Parses a PEP 508 requirement such as `requests[socks]>=2,<3; python_version>"3.8"`. */
export function parsePep508(text: string): PythonRequirement | null {
  const match = NAME.exec(text.trim());
  if (!match) return null;
  let rest = text.trim().slice(match[0].length);
  let marker: string | undefined;
  // URLs may contain ";", so there the marker must be preceded by a space.
  const separator = rest.startsWith('@') ? rest.search(/\s;/) : rest.indexOf(';');
  if (separator !== -1) {
    marker = rest.slice(rest.indexOf(';', separator) + 1).trim();
    rest = rest.slice(0, separator).trim();
  }
  const base = { name: match[1]!, ...(marker ? { marker } : {}) };
  if (rest.startsWith('@')) {
    const url = rest.slice(1).trim();
    const type = url.startsWith('git+') ? 'git' : url.startsWith('file:') ? 'path' : 'url';
    return { ...base, range: '', source: { type, url } };
  }
  const range = rest.replace(/^\((.*)\)$/, '$1').replace(/\s+/g, '');
  if (range !== '' && !/^(===|[~=!<>]=|[<>])/.test(range)) return null;
  return { ...base, range, source: { type: 'registry' } };
}

export interface PythonProject {
  name?: string;
  version?: string;
  requirements: (PythonRequirement & { scope: DependencyScope })[];
}

function poetryRequirement(name: string, spec: unknown): PythonRequirement[] {
  if (typeof spec === 'string') {
    return [{ name, range: spec === '*' ? '' : spec, source: { type: 'registry' } }];
  }
  // A list holds alternatives for different environments.
  if (Array.isArray(spec)) return spec.flatMap((s) => poetryRequirement(name, s));
  const table = asObject(spec);
  const version = asString(table.version) ?? '';
  const marker = asString(table.markers);
  const git = asString(table.git);
  const url = asString(table.url);
  const local = asString(table.path);
  const source: DependencySource = git
    ? { type: 'git', url: git }
    : url
      ? { type: 'url', url }
      : local
        ? { type: 'path', url: local }
        : { type: 'registry' };
  return [{ name, range: version === '*' ? '' : version, source, ...(marker ? { marker } : {}) }];
}

/** Reads PEP 621, PEP 735 and Poetry metadata from a parsed pyproject.toml. */
export function readPyproject(document: Json): PythonProject {
  const requirements: PythonProject['requirements'] = [];
  const add = (list: unknown, scope: DependencyScope) => {
    for (const item of asArray(list)) {
      const parsed = typeof item === 'string' ? parsePep508(item) : null;
      if (parsed) requirements.push({ ...parsed, scope });
    }
  };
  const project = asObject(document.project);
  add(project.dependencies, 'production');
  for (const [, list] of entriesOf(project['optional-dependencies'])) add(list, 'optional');
  for (const [, list] of entriesOf(document['dependency-groups'])) add(list, 'development');
  add(asObject(document['build-system']).requires, 'build');

  const tool = asObject(document.tool);
  add(asObject(tool.uv)['dev-dependencies'], 'development');

  const poetry = asObject(tool.poetry);
  const addPoetry = (table: unknown, scope: DependencyScope) => {
    for (const [name, spec] of entriesOf(table)) {
      if (name === 'python') continue;
      const optional = asObject(spec).optional === true;
      for (const requirement of poetryRequirement(name, spec)) {
        requirements.push({ ...requirement, scope: optional ? 'optional' : scope });
      }
    }
  };
  addPoetry(poetry.dependencies, 'production');
  addPoetry(poetry['dev-dependencies'], 'development');
  for (const [group, value] of entriesOf(poetry.group)) {
    addPoetry(asObject(value).dependencies, group === 'main' ? 'production' : 'development');
  }
  const name = asString(project.name) ?? asString(poetry.name);
  const version = asString(project.version) ?? asString(poetry.version);
  return { requirements, ...(name ? { name } : {}), ...(version ? { version } : {}) };
}

/** Loads the pyproject.toml next to a lockfile and registers it as importer. */
export function addPyproject(
  builder: ProjectBuilder,
  files: ProjectFiles,
  directory: string,
): { id: string; project: PythonProject } | null {
  const path = directory ? `${directory}/pyproject.toml` : 'pyproject.toml';
  const content = files.read(path);
  if (content === null) return null;
  builder.file(path, content, 'pyproject.toml', 'manifest');
  const project = readPyproject(parseToml(path, content));
  return { id: builder.importer(directory, project.name, project.version), project };
}
