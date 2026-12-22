import { findUnusedNpmDependencies, MemoryFiles } from '@depcheck/scanner';
import { expect, it } from 'vitest';

const unused = (files: Record<string, string>) =>
  findUnusedNpmDependencies(new MemoryFiles(files)).map((u) => `${u.directory}:${u.name}`);

it('reports only production dependencies that are mentioned nowhere', () => {
  const manifest = JSON.stringify({
    dependencies: {
      used: '1',
      dynamic: '1',
      'in-config': '1',
      'in-script': '1',
      unused: '1',
      sharp: '1',
    },
    devDependencies: { tool: '1' },
    scripts: { start: 'in-script serve' },
  });
  expect(
    unused({
      'package.json': manifest,
      'src/a.ts': "import x from 'used';",
      'src/b.js': 'const y = require(`dynamic/lib`)',
      'webpack.config.js': "module.exports = { loader: 'in-config' }",
      'package-lock.json': '{"unused": true}',
    }),
  ).toEqual([':unused']);
});

it('checks each workspace against its own files', () => {
  expect(
    unused({
      'a/package.json': '{"dependencies":{"left-pad":"1"}}',
      'a/index.js': '',
      'b/package.json': '{"dependencies":{"left-pad":"1"}}',
      'b/index.js': "require('left-pad')",
    }),
  ).toEqual(['a:left-pad']);
});

it('says nothing when there is no source to search', () => {
  expect(unused({ 'package.json': '{"dependencies":{"x-y-z":"1"}}' })).toEqual([]);
});
