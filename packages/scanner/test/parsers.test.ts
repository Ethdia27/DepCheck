import { readFileSync } from 'node:fs';
import { DepCheckError } from '@depcheck/core';
import { MemoryFiles, type ParsedProject, scanFiles } from '@depcheck/scanner';
import { describe, expect, it } from 'vitest';

function one(files: Record<string, unknown>): ParsedProject {
  const text = Object.fromEntries(
    Object.entries(files).map(([k, v]) => [k, typeof v === 'string' ? v : JSON.stringify(v)]),
  );
  const { projects } = scanFiles(new MemoryFiles(text));
  expect(projects).toHaveLength(1);
  return projects[0]!;
}
const edges = (p: ParsedProject) =>
  p.edges.map((e) => `${e.from} > ${e.to} ${e.range ?? '-'} ${e.scope}`);

describe('npm lockfile structure', () => {
  it('resolves nested packages the way Node does', () => {
    const project = one({
      'package-lock.json': {
        lockfileVersion: 3,
        packages: {
          '': { name: 'app', dependencies: { a: '^1.0.0', b: '^2.0.0' } },
          'node_modules/a': { version: '1.0.0', dependencies: { b: '^1.0.0' } },
          'node_modules/a/node_modules/b': { version: '1.5.0' },
          'node_modules/b': { version: '2.0.0', hasInstallScript: true },
        },
      },
    });
    expect(edges(project)).toEqual([
      'project:. > npm:a@1.0.0 ^1.0.0 production',
      'project:. > npm:b@2.0.0 ^2.0.0 production',
      'npm:a@1.0.0 > npm:b@1.5.0 ^1.0.0 production',
    ]);
    expect(project.dependencies.find((d) => d.version === '2.0.0')?.hasInstallScript).toBe(true);
  });

  it('models workspace members as separate projects', () => {
    const project = one({
      'package-lock.json': {
        lockfileVersion: 3,
        packages: {
          '': { name: 'root', workspaces: ['packages/*'] },
          'packages/ui': {
            name: '@x/ui',
            version: '1.0.0',
            dependencies: { '@x/core': '*', a: '1' },
          },
          'packages/core': { name: '@x/core', version: '1.0.0', devDependencies: { a: '2' } },
          'node_modules/@x/ui': { resolved: 'packages/ui', link: true },
          'node_modules/@x/core': { resolved: 'packages/core', link: true },
          'node_modules/a': { version: '1.0.0' },
          'packages/core/node_modules/a': { version: '2.0.0' },
        },
      },
      'packages/ui/package.json': { name: '@x/ui' },
      'packages/core/package.json': { name: '@x/core' },
    });
    expect(project.importers.map((i) => i.name)).toEqual(['root', '@x/ui', '@x/core']);
    expect(edges(project)).toEqual([
      'project:packages/ui > npm:a@1.0.0 1 production',
      'project:packages/core > npm:a@2.0.0 2 development',
    ]);
  });

  it('classifies sources that bypass the registry', () => {
    const project = one({
      'package-lock.json': {
        lockfileVersion: 3,
        packages: {
          '': { dependencies: { g: 'user/g', t: 'https://x.test/t.tgz', r: '1' } },
          'node_modules/g': {
            version: '1.0.0',
            resolved: 'git+ssh://git@github.com/user/g.git#abc',
          },
          'node_modules/t': { version: '1.0.0', resolved: 'https://x.test/t.tgz' },
          'node_modules/r': {
            version: '1.0.0',
            resolved: 'https://registry.npmjs.org/r/-/r-1.0.0.tgz',
          },
        },
      },
    });
    expect(project.dependencies.map((d) => d.source.type)).toEqual(['git', 'url', 'registry']);
  });

  it('reads version 1 trees', () => {
    const project = one({
      'package.json': { name: 'app', dependencies: { a: '^1' }, devDependencies: { c: '^1' } },
      'package-lock.json': {
        lockfileVersion: 1,
        dependencies: {
          a: { version: '1.0.0', requires: { b: '^1' }, dependencies: { b: { version: '1.1.0' } } },
          b: { version: '2.0.0' },
          c: { version: '1.0.0', dev: true, requires: { b: '^2' } },
        },
      },
    });
    expect(edges(project)).toEqual([
      'npm:a@1.0.0 > npm:b@1.1.0 ^1 production',
      'npm:c@1.0.0 > npm:b@2.0.0 ^2 production',
      'project:. > npm:a@1.0.0 ^1 production',
      'project:. > npm:c@1.0.0 ^1 development',
    ]);
  });

  it('reports required packages that are missing, but not optional ones', () => {
    const project = one({
      'package-lock.json': {
        lockfileVersion: 3,
        packages: { '': { dependencies: { gone: '1' }, optionalDependencies: { fsevents: '2' } } },
      },
    });
    expect(project.unresolved.map((u) => u.name)).toEqual(['gone']);
  });
});

describe('pnpm lockfile versions', () => {
  const manifest = { name: 'app', dependencies: { a: '^1.0.0' } };
  it('5.4', () => {
    const project = one({
      'package.json': manifest,
      'pnpm-lock.yaml': `lockfileVersion: 5.4
specifiers: {a: ^1.0.0}
dependencies: {a: 1.0.0_react@17.0.2}
packages:
  /a/1.0.0_react@17.0.2:
    resolution: {integrity: sha512-x}
    requiresBuild: true
    dependencies: {'@s/b': 1.10}
  /@s/b/1.10:
    resolution: {integrity: sha512-y}
`,
    });
    expect(edges(project)).toEqual([
      'npm:a@1.0.0 > npm:@s/b@1.10 - production',
      'project:. > npm:a@1.0.0 ^1.0.0 production',
    ]);
    expect(project.dependencies[0]?.hasInstallScript).toBe(true);
  });

  it('6.0', () => {
    const project = one({
      'package.json': manifest,
      'pnpm-lock.yaml': `lockfileVersion: '6.0'
dependencies:
  a: {specifier: ^1.0.0, version: 1.0.0(react@17.0.2)}
packages:
  /a@1.0.0(react@17.0.2):
    peerDependencies: {react: ^17}
    dependencies: {react: 17.0.2}
  /react@17.0.2: {}
`,
    });
    expect(edges(project)).toEqual([
      'npm:a@1.0.0 > npm:react@17.0.2 ^17 peer',
      'project:. > npm:a@1.0.0 ^1.0.0 production',
    ]);
  });

  it('9.0 with workspaces and git dependencies', () => {
    const project = one({
      'package.json': { name: 'root' },
      'packages/x/package.json': { name: 'x' },
      'pnpm-lock.yaml': `lockfileVersion: '9.0'
importers:
  .: {}
  packages/x:
    dependencies:
      g: {specifier: github:u/g, version: https://codeload.github.com/u/g/tar.gz/abc}
      y: {specifier: workspace:*, version: link:../y}
packages:
  g@https://codeload.github.com/u/g/tar.gz/abc:
    resolution: {tarball: https://codeload.github.com/u/g/tar.gz/abc}
    version: 3.0.0
snapshots:
  g@https://codeload.github.com/u/g/tar.gz/abc: {}
`,
    });
    expect(project.dependencies).toMatchObject([{ key: 'npm:g@3.0.0', source: { type: 'git' } }]);
    expect(edges(project)).toEqual(['project:packages/x > npm:g@3.0.0 github:u/g production']);
  });
});

describe('yarn', () => {
  it('uses workspaces and resolution overrides', () => {
    const project = one({
      'package.json': {
        name: 'root',
        workspaces: { packages: ['pkgs/*', '!pkgs/skip'] },
        resolutions: { a: '2.0.0' },
      },
      'pkgs/one/package.json': { name: 'one', dependencies: { a: '^1.0.0', two: '1.0.0' } },
      'pkgs/two/package.json': { name: 'two' },
      'yarn.lock':
        '# yarn lockfile v1\n\n"a@^1.0.0", a@2.0.0:\n  version "2.0.0"\n  resolved "https://registry.yarnpkg.com/a/-/a-2.0.0.tgz#abc"\n',
    });
    expect(edges(project)).toEqual(['project:pkgs/one > npm:a@2.0.0 ^1.0.0 production']);
    expect(project.unresolved).toEqual([]);
  });
});

describe('python', () => {
  it('reads requirements with markers, extras, URLs, includes and options', () => {
    const project = one({
      'requirements.txt': `--index-url https://pypi.org/simple
requests[socks] >= 2.0, <3 ; python_version >= "3.8"  # comment
Flask==2.0.1 \\
    --hash=sha256:abc
pkg @ https://example.com/pkg.zip
-e git+https://github.com/a/b.git#egg=b
-r extra/more.txt
-r ../../etc/passwd
???
`,
      'extra/more.txt': 'django~=4.2\n-r ../requirements.txt\n',
    });
    expect(project.requirements.map((r) => [r.name, r.range, r.source.type])).toEqual([
      ['requests', '>=2.0,<3', 'registry'],
      ['Flask', '==2.0.1', 'registry'],
      ['pkg', '', 'url'],
      ['b', '', 'git'],
      ['django', '~=4.2', 'registry'],
    ]);
    expect(project.requirements[0]?.marker).toBe('python_version >= "3.8"');
    expect(project.warnings.map((w) => w.code)).toEqual(['unsafe-include', 'unparsed-requirement']);
  });

  it('reads every dependency table of pyproject.toml', () => {
    const project = one({
      'pyproject.toml': `[build-system]
requires = ["hatchling"]
[project]
name = "x"
dependencies = ["a>=1"]
[project.optional-dependencies]
cli = ["b"]
[dependency-groups]
dev = ["c", {include-group = "test"}]
[tool.poetry.dependencies]
python = "^3.9"
d = {version = "^1.2", optional = true}
e = [{version = "^1", python = "<3.8"}, {version = "^2", python = ">=3.8"}]
`,
    });
    expect(project.requirements.map((r) => `${r.name} ${r.range} ${r.scope}`)).toEqual([
      'a >=1 production',
      'b  optional',
      'c  development',
      'hatchling  build',
      'd ^1.2 optional',
      'e ^1 production',
      'e ^2 production',
    ]);
  });

  it('reads Pipfile.lock and says that its graph is flat', () => {
    const project = one({
      Pipfile: '[packages]\nrequests = "*"\n',
      'Pipfile.lock': {
        default: { requests: { version: '==2.31.0' }, urllib3: { version: '==2.0.0' } },
        develop: { pytest: { version: '==8.0.0' } },
      },
    });
    expect(project.dependencies).toHaveLength(3);
    expect(project.warnings[0]?.code).toBe('flat-lockfile');
  });
});

describe('cargo', () => {
  it('handles workspaces, inheritance, renames and duplicate versions', () => {
    const project = one({
      'Cargo.toml':
        '[workspace]\nmembers=["app"]\n[workspace.package]\nversion="3.0.0"\n[workspace.dependencies]\nrand="0.8"\n',
      'app/Cargo.toml': `[package]
name = "app"
version.workspace = true
[dependencies]
rand.workspace = true
old = { package = "rand", version = "0.7" }
[target.'cfg(windows)'.build-dependencies]
winapi = "0.3"
`,
      'Cargo.lock': `version = 3
[[package]]
name = "app"
version = "3.0.0"
dependencies = ["rand 0.7.3", "rand 0.8.5", "winapi"]
[[package]]
name = "rand"
version = "0.7.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
[[package]]
name = "rand"
version = "0.8.5"
source = "registry+https://github.com/rust-lang/crates.io-index"
[[package]]
name = "winapi"
version = "0.3.9"
source = "git+https://github.com/x/winapi#abc"
`,
    });
    expect(project.importers).toEqual([
      { id: 'project:app', name: 'app', path: 'app', version: '3.0.0' },
    ]);
    expect(edges(project)).toContain('project:app > cargo:winapi@0.3.9 0.3 build');
    expect(project.dependencies.at(-1)?.source.type).toBe('git');
  });
});

describe('maven', () => {
  it('interpolates properties and inherits from local parents', () => {
    const { projects } = scanFiles(
      new MemoryFiles({
        'pom.xml': `<project><groupId>g</groupId><artifactId>parent</artifactId><version>1</version><packaging>pom</packaging>
          <properties><v.major>2</v.major><lib.version>\${v.major}.5</lib.version></properties>
          <dependencyManagement><dependencies><dependency><groupId>x</groupId><artifactId>lib</artifactId><version>\${lib.version}</version></dependency></dependencies></dependencyManagement></project>`,
        'mod/pom.xml': `<project><parent><groupId>g</groupId><artifactId>parent</artifactId><version>1</version></parent><artifactId>mod</artifactId>
          <dependencies>
            <dependency><groupId>x</groupId><artifactId>lib</artifactId></dependency>
            <dependency><groupId>x</groupId><artifactId>remote-managed</artifactId></dependency>
            <dependency><groupId>\${project.groupId}</groupId><artifactId>parent</artifactId><version>1</version></dependency>
            <dependency><groupId>x</groupId><artifactId>t</artifactId><version>1.10</version><scope>test</scope></dependency>
          </dependencies></project>`,
      }),
    );
    expect(projects).toHaveLength(1);
    expect(projects[0]!.importers[0]).toMatchObject({ name: 'g:mod', version: '1' });
    expect(projects[0]!.requirements.map((r) => `${r.name} ${r.range} ${r.scope}`)).toEqual([
      'x:lib 2.5 production',
      'x:remote-managed  production',
      'x:t 1.10 development',
    ]);
  });
});

describe('nuget', () => {
  it('applies central package management and MSBuild properties', () => {
    const project = one({
      'Directory.Packages.props':
        '<Project><ItemGroup><PackageVersion Include="Serilog" Version="3.0.0" /></ItemGroup></Project>',
      'src/App/App.csproj': `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><JsonVersion>13.0.1</JsonVersion></PropertyGroup>
        <ItemGroup><PackageReference Include="Serilog" /><PackageReference Include="Newtonsoft.Json" Version="$(JsonVersion)" />
        <PackageReference Include="StyleCop"><Version>1.1.0</Version><PrivateAssets>all</PrivateAssets></PackageReference></ItemGroup></Project>`,
    });
    expect(project.requirements.map((r) => `${r.name} ${r.range} ${r.scope}`)).toEqual([
      'Serilog 3.0.0 production',
      'Newtonsoft.Json 13.0.1 production',
      'StyleCop 1.1.0 build',
    ]);
  });

  it('reads packages.lock.json', () => {
    const project = one({
      'App.csproj':
        '<Project><ItemGroup><PackageReference Include="A" Version="1.0.0" /></ItemGroup></Project>',
      'packages.lock.json': {
        version: 1,
        dependencies: {
          'net8.0': {
            A: {
              type: 'Direct',
              requested: '[1.0.0, )',
              resolved: '1.0.0',
              dependencies: { b: '2.0.0' },
            },
            B: { type: 'Transitive', resolved: '2.1.0' },
          },
        },
      },
    });
    expect(edges(project)).toEqual([
      'project:App.csproj > nuget:a@1.0.0 [1.0.0, ) production',
      'nuget:a@1.0.0 > nuget:b@2.1.0 2.0.0 production',
    ]);
  });
});

describe('discovery', () => {
  it('prefers lockfiles, reports ignored ones and falls back when one is broken', () => {
    const both = scanFiles(
      new MemoryFiles({
        'package.json': '{"name":"x"}',
        'pnpm-lock.yaml': "lockfileVersion: '9.0'\n",
        'package-lock.json': '{"lockfileVersion":3,"packages":{}}',
      }),
    );
    expect(both.projects.map((p) => p.packageManager)).toEqual(['pnpm']);
    expect(both.warnings).toMatchObject([
      { code: 'multiple-lockfiles', file: 'package-lock.json' },
    ]);

    const broken = scanFiles(
      new MemoryFiles({
        'package.json': '{"dependencies":{"a":"1"}}',
        'package-lock.json': '{"lockfileVersion": 3, "packages":',
      }),
    );
    expect(broken.projects).toMatchObject([{ resolution: 'manifest-only' }]);
    expect(broken.warnings).toMatchObject([{ code: 'parse_failed', file: 'package-lock.json' }]);
  });

  it('can be limited to one file', () => {
    const files = new MemoryFiles({
      'a/package.json': '{"dependencies":{"x":"1"}}',
      'b/package.json': '{"dependencies":{"y":"1"}}',
    });
    expect(scanFiles(files, { only: 'b/package.json' }).projects).toHaveLength(1);
  });

  it('rejects paths that leave the project', () => {
    expect(() => new MemoryFiles({ '../x': '' })).toThrow(DepCheckError);
    expect(() => new MemoryFiles({ '/etc/passwd': '' })).toThrow(DepCheckError);
  });
});

describe('malformed input', () => {
  it.each([
    ['package-lock.json', '{}'],
    ['package-lock.json', '[1]'],
    ['package-lock.json', '{"packages": null, "dependencies": "x"'],
    ['pnpm-lock.yaml', 'a: [b'],
    ['pnpm-lock.yaml', 'packages: {}'],
    ['yarn.lock', 'a@1:\n  version "1.0.0\n'],
    ['yarn.lock', '<<<<<<< HEAD\na@1:\n  version "1.0.0"\n'],
    ['yarn.lock', 'a@1:\n  resolved "x"\n'],
    ['poetry.lock', '[[package]\nname='],
    ['uv.lock', 'x = 1'],
    ['Cargo.lock', 'version = 3'],
    ['pom.xml', '<project><dependencies></project>'],
    ['App.csproj', '<Foo/>'],
    ['packages.lock.json', 'nope'],
  ])('%s: %j is reported and not thrown', (name, content) => {
    const { projects, warnings } = scanFiles(new MemoryFiles({ [name]: content }));
    expect(projects).toEqual([]);
    expect(warnings).toMatchObject([{ code: 'parse_failed', file: name }]);
    expect(() => scanFiles(new MemoryFiles({ [name]: content }), { only: name })).toThrow(
      DepCheckError,
    );
  });

  it('does not expand XML entities', () => {
    const bomb = `<!DOCTYPE p [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;">]><project><artifactId>&b;</artifactId></project>`;
    const { projects } = scanFiles(new MemoryFiles({ 'pom.xml': bomb }));
    expect(JSON.stringify(projects)).not.toContain('aaaa');
  });

  it('is not fooled by prototype keys', () => {
    const project = one({
      'package-lock.json':
        '{"lockfileVersion":3,"packages":{"":{"dependencies":{"__proto__":"1","constructor":"1"}},"node_modules/constructor":{"version":"1.0.0"}}}',
    });
    expect(project.dependencies.map((d) => d.name)).toEqual(['constructor']);
    expect(({} as Record<string, unknown>).version).toBeUndefined();
  });

  it('survives truncated and mutated lockfiles', () => {
    const read = (path: string) =>
      readFileSync(new URL(`./fixtures/${path}`, import.meta.url), 'utf8');
    // Deterministic generator, so a failure can be reproduced.
    let seed = 42;
    const random = (n: number) => {
      seed = (seed * 1103515245 + 12345) % 2147483648;
      return seed % n;
    };
    for (const path of [
      'npm/package-lock.json',
      'pnpm/pnpm-lock.yaml',
      'yarn1/yarn.lock',
      'berry/yarn.lock',
      'uv/uv.lock',
      'poetry/poetry.lock',
      'cargo/Cargo.lock',
      'maven/pom.xml',
      'maven/dependency-tree.txt',
    ]) {
      const content = read(path);
      const name = path.split('/')[1]!;
      for (let i = 0; i < 12; i++) {
        const cut = random(content.length);
        const mutated =
          i % 2 === 0
            ? content.slice(0, cut)
            : content.slice(0, cut) + '{["\n:'[random(6)] + content.slice(cut + random(50));
        expect(() => scanFiles(new MemoryFiles({ [name]: mutated }))).not.toThrow();
      }
    }
  });
});
