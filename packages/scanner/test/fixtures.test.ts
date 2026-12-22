import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { DirectoryFiles, type ParsedProject, scanFiles } from '@depcheck/scanner';
import { describe, expect, it } from 'vitest';

/** Lockfiles in these fixtures were written by the real package managers. */
const fixture = (name: string) => fileURLToPath(new URL(`./fixtures/${name}`, import.meta.url));
function scan(name: string): ParsedProject {
  const { projects, warnings } = scanFiles(new DirectoryFiles(fixture(name)));
  expect(warnings).toEqual([]);
  expect(projects).toHaveLength(1);
  return projects[0]!;
}
const direct = (p: ParsedProject) =>
  p.edges
    .filter((e) => e.from.startsWith('project:'))
    .map((e) => `${e.to} ${e.range ?? ''} ${e.scope}`)
    .sort();
const expected = (name: string) =>
  readFileSync(`${fixture(name)}/expected.txt`, 'utf8')
    .trim()
    .split('\n')
    .sort();
const packages = (p: ParsedProject) => p.dependencies.map((d) => `${d.name}@${d.version}`).sort();

const NPM_DIRECT = [
  'npm:express@4.17.1 4.17.1 production',
  'npm:lodash@4.17.20 4.17.20 production',
  'npm:mocha@9.2.2 ^9.0.0 development',
  'npm:ms@2.0.0 2.0.0 production', // declared through the alias "alias-ms"
];

describe('lockfiles written by real package managers', () => {
  it('package-lock.json lists exactly what `npm ls --all` lists', () => {
    const project = scan('npm');
    expect(packages(project)).toEqual(expected('npm'));
    expect(direct(project)).toEqual(NPM_DIRECT);
  });

  it('Cargo.lock lists exactly what `cargo tree --target all` lists', () => {
    const project = scan('cargo');
    expect(packages(project)).toEqual(expected('cargo'));
    expect(direct(project)).toEqual([
      'cargo:serde@1.0.230 1 production',
      'cargo:tempfile@3.27.0 3 development',
      'cargo:tokio@1.55.0 1 production',
    ]);
  });

  it.each(['yarn1', 'berry', 'pnpm'])('%s agrees on direct dependencies', (name) => {
    const project = scan(name);
    expect(direct(project)).toEqual(NPM_DIRECT);
    expect(project.unresolved).toEqual([]);
    expect(project.resolution).toBe('lockfile');
  });

  it.each(['npm', 'yarn1', 'berry', 'pnpm', 'uv', 'poetry', 'pip-compile', 'cargo', 'maven'])(
    '%s has no dangling edges or unreachable packages',
    (name) => {
      const project = scan(name);
      const known = new Set([
        ...project.importers.map((i) => i.id),
        ...project.dependencies.map((d) => d.key),
      ]);
      for (const edge of project.edges) {
        expect(known).toContain(edge.from);
        expect(known).toContain(edge.to);
      }
      const reached = new Set(project.importers.map((i) => i.id));
      for (const id of reached) for (const e of project.edges) if (e.from === id) reached.add(e.to);
      expect([...known].filter((k) => !reached.has(k))).toEqual([]);
    },
  );

  it('uv.lock separates development groups', () => {
    expect(direct(scan('uv'))).toEqual([
      'pypi:flask@2.3.3 >=2,<3 production',
      'pypi:pytest@9.2.0 >=7 development',
      'pypi:requests@2.19.0 ==2.19.0 production',
    ]);
  });

  it('poetry.lock takes direct dependencies from pyproject.toml', () => {
    expect(direct(scan('poetry'))).toEqual([
      'pypi:pytest@7.4.4 ^7 development',
      'pypi:requests@2.19.0 2.19.0 production',
    ]);
  });

  it('compiled requirements recover the graph from "# via" comments', () => {
    const project = scan('pip-compile');
    expect(direct(project)).toEqual([
      'pypi:flask@2.3.3  production',
      'pypi:requests@2.19.0  production',
    ]);
    expect(project.edges).toContainEqual({
      from: 'pypi:requests@2.19.0',
      to: 'pypi:urllib3@1.23',
      scope: 'production',
    });
  });

  it('reads the tree printed by maven-dependency-plugin', () => {
    const project = scan('maven');
    expect(project.importers[0]).toMatchObject({ name: 'com.example:fx', version: '1.0' });
    expect(packages(project)).toHaveLength(9);
    expect(project.edges).toContainEqual({
      from: 'maven:org.springframework:spring-core@5.3.18',
      to: 'maven:org.springframework:spring-jcl@5.3.18',
      scope: 'production',
    });
  });

  it('finds the project when asked for a file that a generated one stands in for', () => {
    const files = new DirectoryFiles(fixture('maven'));
    expect(scanFiles(files, { only: 'pom.xml' }).projects).toHaveLength(1);
    expect(scanFiles(files, { only: 'missing/pom.xml' }).projects).toHaveLength(0);
  });
});
