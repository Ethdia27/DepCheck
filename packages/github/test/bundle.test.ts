import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { expect, it } from 'vitest';

it('runs from the committed bundle, TypeScript configuration included', () => {
  const directory = mkdtempSync(path.join(tmpdir(), 'depcheck-bundle-'));
  const write = (name: string, content: string) =>
    writeFileSync(path.join(directory, name), content);
  write('package.json', '{"name":"app","dependencies":{"a":"1.0.0"}}');
  write(
    'package-lock.json',
    '{"lockfileVersion":3,"packages":{"":{"dependencies":{"a":"1.0.0"}},"node_modules/a":{"version":"1.0.0"}}}',
  );
  write(
    'depcheck.config.ts',
    `import { defineConfig } from '@depcheck/core';
     const name: string = 'from-typescript';
     export default defineConfig({ projectName: name, http: { offline: true } });`,
  );
  write('output', '');
  const bundle = fileURLToPath(new URL('../dist-action/index.js', import.meta.url));
  const { status, stdout, stderr } = spawnSync(process.execPath, [bundle], {
    encoding: 'utf8',
    env: {
      PATH: process.env.PATH,
      GITHUB_WORKSPACE: directory,
      GITHUB_EVENT_NAME: 'push',
      GITHUB_OUTPUT: path.join(directory, 'output'),
      RUNNER_TEMP: directory,
      DEPCHECK_CACHE_DIR: path.join(directory, 'cache'),
    },
  });
  expect(stderr).toBe('');
  expect([status, stdout.match(/^::error.*$/m)]).toEqual([0, null]);
  const report = path.join(directory, 'depcheck-reports/root/report.json');
  expect(JSON.parse(readFileSync(report, 'utf8')).project.name).toBe('from-typescript');
});
