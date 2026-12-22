import { isRelatedFile } from '@depcheck/scanner';
import { expect, it } from 'vitest';
import { ticks } from '../src/charts.js';
import { isManifest } from '../src/manifests.js';

it('sends every file the scanner can use, and nothing else', () => {
  const files = [
    ...['package.json', 'package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml'],
    ...['pyproject.toml', 'poetry.lock', 'uv.lock', 'Pipfile', 'Pipfile.lock', 'requirements.txt'],
    ...['requirements-dev.txt', 'dev-requirements.txt', 'Cargo.toml', 'Cargo.lock', 'pom.xml'],
    ...['dependency-tree.txt', 'App.csproj', 'App.fsproj', 'packages.config', 'packages.lock.json'],
    ...['Directory.Packages.props', 'Directory.Build.props'],
  ];
  for (const file of files) {
    expect([file, isRelatedFile(file)]).toEqual([file, true]);
    expect([file, isManifest(`services/a/${file}`)]).toEqual([file, true]);
  }
  for (const file of ['.env', '.npmrc', 'index.ts', 'id_rsa', 'notes.txt', 'settings.json']) {
    expect([file, isManifest(file)]).toEqual([file, false]);
  }
  expect(isManifest('node_modules/a/package.json')).toBe(false);
});

it('labels axes with round whole numbers', () => {
  expect(ticks(36)).toEqual([0, 10, 20, 30, 40]);
  expect(ticks(130)).toEqual([0, 50, 100, 150]);
  expect(ticks(3)).toEqual([0, 1, 2, 3]);
  expect(ticks(0)).toEqual([0, 1]);
});
