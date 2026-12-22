import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { commentMarker, runAction, Workflow } from '@depcheck/github';
import { MemoryCache } from '@depcheck/ingestion';
import { describe, expect, it } from 'vitest';

const packument = (name: string) => ({
  name,
  'dist-tags': { latest: '1.1.0' },
  maintainers: [{ name: 'x' }],
  time: { '1.0.0': '2026-01-01T00:00:00Z', '1.1.0': '2026-02-01T00:00:00Z' },
  versions: Object.fromEntries(
    ['1.0.0', '1.1.0'].map((v) => [v, { name, version: v, license: 'MIT' }]),
  ),
});
const project = (dependencies: Record<string, string>) => ({
  'package.json': JSON.stringify({ name: 'app', dependencies }),
  'package-lock.json': JSON.stringify({
    name: 'app',
    lockfileVersion: 3,
    packages: {
      '': { name: 'app', dependencies },
      ...Object.fromEntries(
        Object.entries(dependencies).map(([n, version]) => [`node_modules/${n}`, { version }]),
      ),
    },
  }),
});
type Files = Record<string, string>;
interface StoredComment {
  id: number;
  body: string;
  user: { login: string; type: string };
}

/** A repository with a base and a pull request commit, checked out like CI. */
function setup({
  base,
  head,
  event = 'pull_request',
  inputs = {},
  comments = [],
  denied = false,
  mergeRef = false,
}: {
  base: Files;
  head?: Files;
  event?: string;
  inputs?: Record<string, string>;
  comments?: StoredComment[];
  denied?: boolean;
  mergeRef?: boolean;
}) {
  const temporary = mkdtempSync(path.join(tmpdir(), 'depcheck-action-'));
  const origin = path.join(temporary, 'origin');
  const workspace = path.join(temporary, 'work');
  mkdirSync(origin);
  const git = (cwd: string, ...args: string[]) =>
    execFileSync(
      'git',
      [
        '-c',
        'user.name=t',
        '-c',
        'user.email=t@example.com',
        '-c',
        'commit.gpgsign=false',
        ...args,
      ],
      { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] },
    ).trim();
  const commit = (files: Files, message: string) => {
    for (const [name, content] of Object.entries(files)) {
      mkdirSync(path.dirname(path.join(origin, name)), { recursive: true });
      writeFileSync(path.join(origin, name), content);
    }
    git(origin, 'add', '-A');
    git(origin, 'commit', '--allow-empty', '-qm', message);
    return git(origin, 'rev-parse', 'HEAD');
  };
  git(origin, 'init', '-q', '-b', 'main');
  git(origin, 'config', 'uploadpack.allowAnySHA1InWant', 'true');
  let baseSha = commit(base, 'base');
  if (head) {
    git(origin, 'checkout', '-qb', 'feature');
    commit(head, 'change');
    if (mergeRef) {
      // The base moves on after the event was sent.
      git(origin, 'checkout', '-q', 'main');
      commit({ 'moved.txt': 'x' }, 'moved');
      git(origin, 'merge', '-q', '--no-ff', '-m', 'merge', 'feature');
    }
  }
  // Exactly what actions/checkout does by default.
  git(temporary, 'clone', '-q', '--depth=1', `file://${origin}`, workspace);
  if (mergeRef) baseSha = '0'.repeat(40);

  const eventPath = path.join(temporary, 'event.json');
  writeFileSync(eventPath, JSON.stringify({ pull_request: { number: 7, base: { sha: baseSha } } }));
  const file = (name: string) => path.join(temporary, name);
  writeFileSync(file('output'), '');
  writeFileSync(file('summary'), '');
  const log: string[] = [];
  const requests: { method: string; url: string; body: unknown }[] = [];
  const run = () =>
    runAction({
      cwd: workspace,
      write: (t) => log.push(t),
      environment: {
        GITHUB_EVENT_NAME: event,
        GITHUB_EVENT_PATH: eventPath,
        GITHUB_REPOSITORY: 'o/r',
        GITHUB_REF: mergeRef ? 'refs/pull/7/merge' : 'refs/heads/main',
        GITHUB_REF_NAME: 'main',
        GITHUB_SHA: 'abc',
        GITHUB_OUTPUT: file('output'),
        GITHUB_STEP_SUMMARY: file('summary'),
        RUNNER_TEMP: temporary,
        'INPUT_GITHUB-TOKEN': 'token',
        ...Object.fromEntries(
          Object.entries(inputs).map(([k, v]) => [`INPUT_${k.toUpperCase()}`, v]),
        ),
      },
      context: {
        cache: new MemoryCache(),
        now: new Date('2026-06-01T00:00:00Z'),
        fetch: async (url, init) => {
          const name = /registry\.npmjs\.org\/([a-z]+)$/.exec(url)?.[1];
          if (name) return Response.json(packument(name));
          if (url.includes('advisories/bulk')) return Response.json({});
          if (url.includes('querybatch')) {
            const { queries } = JSON.parse(init.body!) as {
              queries: { package: { name: string }; version: string }[];
            };
            return Response.json({
              results: queries.map((q) =>
                q.package.name.startsWith('bad') && q.version === '1.0.0'
                  ? { vulns: [{ id: `GHSA-${q.package.name}` }] }
                  : {},
              ),
            });
          }
          const id = /vulns\/GHSA-(\w+)/.exec(url)?.[1];
          if (id) {
            return Response.json({
              id: `GHSA-${id}`,
              summary: 'Broken\n::error::injected',
              database_specific: { severity: 'HIGH' },
              affected: [
                {
                  package: { ecosystem: 'npm', name: id },
                  ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.1.0' }] }],
                },
              ],
            });
          }
          return new Response('', { status: 404 });
        },
      },
      fetch: (async (url: string, init: RequestInit) => {
        const method = init.method ?? 'GET';
        const body = typeof init.body === 'string' ? JSON.parse(init.body) : init.body;
        requests.push({ method, url, body });
        if (url.endsWith('/user')) return Response.json({ message: 'no' }, { status: 403 });
        if (denied && method !== 'GET') {
          return Response.json({ message: 'Resource not accessible' }, { status: 403 });
        }
        if (method === 'GET') return Response.json(comments);
        return Response.json({ id: 1 });
      }) as typeof fetch,
    });
  const output = (name: string) =>
    new RegExp(`^${name}<<(\\S+)\\n([\\s\\S]*?)\\n\\1$`, 'm').exec(
      readFileSync(file('output'), 'utf8'),
    )?.[2];
  return {
    run,
    output,
    workspace,
    git,
    requests,
    log: () => log.join(''),
    summary: () => readFileSync(file('summary'), 'utf8'),
    writes: () => requests.filter((r) => r.method !== 'GET'),
  };
}

describe('pull requests', () => {
  it('fails for what the change introduces and comments on it', async () => {
    const t = setup({
      base: project({ ok: '1.0.0' }),
      head: project({ ok: '1.0.0', bad: '1.0.0' }),
    });
    expect(await t.run()).toBe(1);
    expect(t.output('status')).toBe('fail');
    expect(t.output('advisories')).toBe('1');
    expect(t.log()).toMatch(
      /::error title=DepCheck%3A vulnerabilities,file=package\.json::bad@1\.0\.0/,
    );
    expect(t.log()).toContain('1 policy violation introduced by this change');
    const [comment] = t.writes();
    expect(comment).toMatchObject({
      method: 'POST',
      url: 'https://api.github.com/repos/o/r/issues/7/comments',
    });
    const { body } = comment!.body as { body: string };
    expect(body.startsWith(commentMarker('root'))).toBe(true);
    expect(body).toContain('❌ Failed');
    expect(body).toContain('New advisories');
    expect(t.summary()).toContain('GHSA');
    // Nothing is left behind in the repository.
    expect(t.git(t.workspace, 'worktree', 'list').split('\n')).toHaveLength(1);
  });

  it('does not blame a change for older problems, unless asked to', async () => {
    const files = {
      base: project({ bad: '1.0.0' }),
      head: project({ bad: '1.0.0', ok: '1.0.0' }),
    };
    const t = setup(files);
    expect(await t.run()).toBe(0);
    expect(t.output('status')).toBe('pass');
    expect((t.writes()[0]!.body as { body: string }).body).toMatch(
      /✅ Passed[\s\S]*1 policy finding existed before/,
    );
    expect(await setup({ ...files, inputs: { scope: 'all' } }).run()).toBe(1);
  });

  it('compares with the parent of the merge commit, not the event', async () => {
    const t = setup({
      base: project({ ok: '1.0.0' }),
      head: project({ ok: '1.0.0', bad: '1.0.0' }),
      mergeRef: true, // the event names a commit that does not exist
    });
    expect(await t.run()).toBe(1);
    expect(t.output('violations')).toBe('1');
  });

  it('stays quiet when no dependency changed', async () => {
    const t = setup({ base: project({ bad: '1.0.0' }), head: { 'README.md': 'x' } });
    expect(await t.run()).toBe(0);
    expect(t.writes()).toEqual([]);
  });

  it('updates its own comment, never one that merely looks like it', async () => {
    const body = `${commentMarker('root')}\nold`;
    const t = setup({
      base: project({ ok: '1.0.0' }),
      head: { 'README.md': 'x' },
      comments: [
        { id: 1, body, user: { login: 'mallory', type: 'User' } },
        { id: 2, body, user: { login: 'github-actions[bot]', type: 'Bot' } },
      ],
    });
    expect(await t.run()).toBe(0);
    expect(t.writes()).toMatchObject([
      { method: 'PATCH', url: expect.stringContaining('/issues/comments/2') },
    ]);
  });

  it('keeps its verdict when it may not comment', async () => {
    const t = setup({
      base: project({}),
      head: project({ bad: '1.0.0' }),
      denied: true,
    });
    expect(await t.run()).toBe(1);
    expect(t.log()).toContain('::notice title=DepCheck comment::The token may not comment');
  });

  it('treats a project that is new as entirely new', async () => {
    const t = setup({ base: { 'README.md': 'x' }, head: project({ bad: '1.0.0' }) });
    expect(await t.run()).toBe(1);
    expect(t.output('violations')).toBe('1');
  });
});

describe('untrusted pull requests', () => {
  const lenient = JSON.stringify({ rules: { vulnerabilities: { level: 'off' } } });
  const change = { base: project({ ok: '1.0.0' }), head: project({ bad: '1.0.0' }) };

  it('judges by the policy of the base branch', async () => {
    const t = setup({
      base: { ...change.base, 'depcheck.config.json': '{}' },
      head: { ...change.head, 'depcheck.config.json': lenient },
    });
    expect(await t.run()).toBe(1);
    const approved = setup({
      base: { ...change.base, 'depcheck.config.json': lenient },
      head: change.head,
    });
    expect(await approved.run()).toBe(0);
  });

  it('never runs a proposed configuration that comes with secrets in reach', async () => {
    const proof = path.join(mkdtempSync(path.join(tmpdir(), 'depcheck-proof-')), 'ran');
    const evil = `require('node:fs').writeFileSync(${JSON.stringify(proof)}, 'x');\nmodule.exports = ${lenient};`;
    const head = { ...change.head, 'depcheck.config.cjs': evil };
    const t = setup({ base: change.base, head, event: 'pull_request_target' });
    expect(await t.run()).toBe(1);
    expect(existsSync(proof)).toBe(false);
    expect(t.log()).toContain('is ignored until it is merged');
    // Not even when a trusted file of another name exists.
    const both = setup({
      base: { ...change.base, 'depcheck.config.json': '{}' },
      head,
      event: 'pull_request_target',
    });
    expect(await both.run()).toBe(1);
    expect(existsSync(proof)).toBe(false);
  });

  it('does not let package data issue workflow commands', async () => {
    const t = setup(change);
    await t.run();
    const outside = t.log().replace(/::stop-commands::(\S+)\n[\s\S]*?\n::\1::/g, '');
    expect(outside).not.toMatch(/^::error::injected/m);
    expect(t.log()).toMatch(/stop-commands/);
  });
});

describe('other events', () => {
  it('checks everything on push and uploads the report', async () => {
    const t = setup({
      base: project({ bad: '1.0.0' }),
      event: 'push',
      inputs: { 'server-url': 'https://depcheck.example.com', 'server-token': 'dck_x' },
    });
    expect(await t.run()).toBe(1);
    expect(t.writes()).toMatchObject([
      {
        method: 'POST',
        url: 'https://depcheck.example.com/api/v1/reports',
        body: { project: 'o/r', branch: 'main', commit: 'abc' },
      },
    ]);
    const sarif = JSON.parse(readFileSync(t.output('sarif')!, 'utf8'));
    expect(sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri).toBe(
      'package.json',
    );
  });

  it('locates findings of a subdirectory within the repository', async () => {
    const files = Object.fromEntries(
      Object.entries(project({ bad: '1.0.0' })).map(([k, v]) => [`apps/web/${k}`, v]),
    );
    const t = setup({
      base: files,
      event: 'push',
      inputs: { path: 'apps/web', 'fail-on': 'never' },
    });
    expect(await t.run()).toBe(0);
    expect(t.log()).toContain('file=apps/web/package.json');
    expect(readFileSync(t.output('sarif')!, 'utf8')).toContain('"apps/web/package.json"');
  });

  it('explains wrong inputs', async () => {
    const t = setup({ base: project({}), event: 'push', inputs: { 'fail-on': 'sometimes' } });
    expect(await t.run()).toBe(1);
    expect(t.log()).toContain('Input fail-on must be one of error, warn, never');
    const outside = setup({ base: project({}), event: 'push', inputs: { path: '../..' } });
    expect(await outside.run()).toBe(1);
    expect(outside.log()).toContain('must stay inside the workspace');
  });
});

it('escapes command properties', () => {
  const out: string[] = [];
  new Workflow({}, (t) => out.push(t)).annotate('error', 'a%\nb', { title: 'x:y,z' });
  expect(out).toEqual(['::error title=x%3Ay%2Cz::a%25%0Ab\n']);
});
