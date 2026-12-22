import type { VersionRequirement } from '@depcheck/core';
import { MavenRegistry, type RegistryAdapter, resolveProject } from '@depcheck/registries';
import { MemoryFiles, type ParsedProject, scanFiles } from '@depcheck/scanner';
import { describe, expect, it } from 'vitest';
import { fakeHttp } from '../../../test/support.js';

type Registry = Record<string, Record<string, Record<string, string>>>;

/** `{ name: { version: { dependency: range } } }`; `?name` marks optional ones. */
function registry(ecosystem: string, packages: Registry): RegistryAdapter {
  const find = (name: string) => {
    const found = packages[name];
    if (!found) throw new Error(`${name} does not exist`);
    return found;
  };
  return {
    ecosystem,
    source: 'fake',
    fetchProfile: () => Promise.reject(new Error('unused')),
    fetchVersions: async (name) => Object.keys(find(name)),
    fetchRequirements: async (name, version) =>
      Object.entries(find(name)[version] ?? {}).map(
        ([n, range]): VersionRequirement => ({
          name: n.replace('?', ''),
          range,
          scope: n.startsWith('?') ? 'optional' : 'production',
          optional: n.startsWith('?'),
        }),
      ),
  };
}
const project = (files: Record<string, string>): ParsedProject =>
  scanFiles(new MemoryFiles(files)).projects[0]!;
const npm = (dependencies: object) =>
  project({ 'package.json': JSON.stringify({ name: 'app', dependencies }) });
const versions = (p: ParsedProject) => p.dependencies.map((d) => `${d.name}@${d.version}`).sort();

describe('npm resolution', () => {
  it('picks the best match, reuses versions and nests incompatible ones', async () => {
    const resolved = await resolveProject(
      npm({ a: '^1.0.0', c: '^1.0.0' }),
      registry('npm', {
        a: { '1.0.0': { c: '^1.0.0' }, '1.2.0': { c: '^1.0.0', d: '*' }, '2.0.0': {} },
        c: { '1.5.0': {}, '2.0.0': {} },
        d: { '1.0.0': { c: '^2.0.0' } },
      }),
    );
    expect(versions(resolved)).toEqual(['a@1.2.0', 'c@1.5.0', 'c@2.0.0', 'd@1.0.0']);
    expect(resolved.resolution).toBe('resolved');
    expect(resolved.warnings.map((w) => w.code)).toContain('estimated-resolution');
  });

  it('follows aliases, tags and cycles, and reports what it cannot resolve', async () => {
    const resolved = await resolveProject(
      npm({
        x: 'npm:real@^1.0.0',
        t: 'latest',
        gone: '1',
        none: '^9.0.0',
        g: 'github:u/g#abcdef1',
      }),
      registry('npm', {
        real: { '1.0.0': { t: '*' } },
        t: { '3.0.0': { real: '^1.0.0', '?missing': '1' } },
        none: { '1.0.0': {} },
      }),
    );
    expect(versions(resolved)).toEqual(['g@abcdef1', 'real@1.0.0', 't@3.0.0']);
    expect(resolved.unresolved.map((u) => [u.name, u.reason])).toEqual([
      ['gone', 'gone does not exist'],
      ['none', 'no published version matches'],
    ]);
  });

  it('stops at the package limit', async () => {
    const chain = Object.fromEntries(
      Array.from({ length: 50 }, (_, i) => [`p${i}`, { '1.0.0': { [`p${i + 1}`]: '*' } }]),
    );
    const resolved = await resolveProject(npm({ p0: '*' }), registry('npm', chain), {
      maxPackages: 10,
    });
    expect(resolved.dependencies).toHaveLength(11);
    expect(resolved.warnings.at(-1)?.code).toBe('resolution-limit');
  });
});

describe('single-version resolution', () => {
  it('pip: narrows a shared package to what everybody accepts', async () => {
    const resolved = await resolveProject(
      project({ 'requirements.txt': 'a\nb\n' }),
      registry('pypi', {
        a: { '1.0': { shared: '>=1' } },
        b: { '1.0': { shared: '<2' } },
        shared: { '1.0': {}, '1.9': {}, '2.0': { 'only-for-2': '' } },
        'only-for-2': { '1.0': {} },
      }),
    );
    expect(versions(resolved)).toEqual(['a@1.0', 'b@1.0', 'shared@1.9']);
  });

  it('pip: keeps going when constraints contradict each other', async () => {
    const resolved = await resolveProject(
      project({ 'requirements.txt': 'a\nb\n' }),
      registry('pypi', {
        a: { '1.0': { s: '>=2' } },
        b: { '1.0': { s: '<2' } },
        s: { '1.0': {}, '2.0': {} },
      }),
    );
    expect(resolved.dependencies.filter((d) => d.name === 's')).toHaveLength(1);
    expect(resolved.edges.filter((e) => e.to.startsWith('pypi:s@')).map((e) => e.range)).toEqual([
      '>=2',
      '<2',
    ]);
  });

  it('NuGet: restores the lowest applicable version and lets direct references win', async () => {
    const files = (version: string) => ({
      'A.csproj': `<Project><ItemGroup><PackageReference Include="A" Version="1.0.0"/>${version}</ItemGroup></Project>`,
    });
    const packages = {
      a: { '1.0.0': { S: '[2.0.0, )' }, '1.5.0': {} },
      s: { '1.0.0': {}, '2.0.0': {}, '3.0.0': {} },
    };
    const transitive = await resolveProject(project(files('')), registry('nuget', packages));
    expect(versions(transitive)).toEqual(['a@1.0.0', 's@2.0.0']);
    const direct = await resolveProject(
      project(files('<PackageReference Include="S" Version="3.0.0"/>')),
      registry('nuget', packages),
    );
    expect(versions(direct)).toEqual(['a@1.0.0', 's@3.0.0']);
  });
});

describe('Maven resolution', () => {
  const pom = (artifact: string, version: string, body = '') =>
    `<project><groupId>g</groupId><artifactId>${artifact}</artifactId><version>${version}</version>${body}</project>`;
  const dep = (artifact: string, version?: string, extra = '') =>
    `<dependency><groupId>g</groupId><artifactId>${artifact}</artifactId>${version ? `<version>${version}</version>` : ''}${extra}</dependency>`;
  const routes = (poms: Record<string, string>) =>
    Object.fromEntries(
      Object.entries(poms).map(([key, body]) => {
        const [artifact, version] = key.split('@');
        return [
          `https://repo1.maven.org/maven2/g/${artifact}/${version}/${artifact}-${version}.pom`,
          pom(artifact!, version!, body),
        ];
      }),
    );
  const resolve = (root: string, poms: Record<string, string>) =>
    resolveProject(
      project({ 'pom.xml': pom('app', '1', root) }),
      new MavenRegistry(fakeHttp(routes(poms)).http),
    );

  it('lets the nearest declaration win and records the losing request', async () => {
    const resolved = await resolve(
      `<dependencies>${dep('a', '1')}${dep('b', '1')}</dependencies>`,
      {
        'a@1': `<dependencies>${dep('mid', '1')}</dependencies>`,
        'mid@1': `<dependencies>${dep('shared', '9')}</dependencies>`,
        'b@1': `<dependencies>${dep('shared', '2')}${dep('t', '1', '<scope>test</scope>')}${dep('o', '1', '<optional>true</optional>')}</dependencies>`,
        'shared@2': '',
      },
    );
    expect(versions(resolved)).toEqual(['g:a@1', 'g:b@1', 'g:mid@1', 'g:shared@2']);
    expect(resolved.edges).toContainEqual({
      from: 'maven:g:mid@1',
      to: 'maven:g:shared@2',
      scope: 'production',
      range: '9',
    });
  });

  // biome-ignore lint/suspicious/noTemplateCurlyInString: a Maven property
  const PROPERTY = '${a.v}';
  it('applies imported BOMs, root management and exclusions', async () => {
    const resolved = await resolve(
      `<dependencyManagement><dependencies>${dep('bom', '5', '<type>pom</type><scope>import</scope>')}${dep('deep', '3')}</dependencies></dependencyManagement>
       <dependencies>${dep('a')}${dep('x', '1', '<exclusions><exclusion><groupId>g</groupId><artifactId>noisy</artifactId></exclusion></exclusions>')}</dependencies>`,
      {
        'bom@5': `<properties><a.v>4</a.v></properties><dependencyManagement><dependencies>${dep('a', PROPERTY)}${dep('deep', '1')}</dependencies></dependencyManagement>`,
        'a@4': `<dependencies>${dep('deep', '2')}</dependencies>`,
        'deep@3': '',
        'x@1': `<dependencies>${dep('noisy', '1')}</dependencies>`,
      },
    );
    expect(versions(resolved)).toEqual(['g:a@4', 'g:deep@3', 'g:x@1']);
  });

  it('explains itself when a parent POM cannot be loaded', async () => {
    const resolved = await resolveProject(
      project({
        'pom.xml': `<project><parent><groupId>g</groupId><artifactId>gone</artifactId><version>1</version></parent><artifactId>app</artifactId><dependencies>${dep('a')}</dependencies></project>`,
      }),
      new MavenRegistry(fakeHttp({}).http),
    );
    expect(resolved.warnings.map((w) => w.code)).toContain('parent-unavailable');
    expect(resolved.unresolved).toMatchObject([{ name: 'g:a' }]);
  });
});
