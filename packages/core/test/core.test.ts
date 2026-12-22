import {
  assessLicense,
  DepCheckError,
  licenseSatisfies,
  mapConcurrent,
  packageKey,
  parseConfig,
  toPurl,
  versionKey,
  wildcardMatch,
} from '@depcheck/core';
import { describe, expect, it } from 'vitest';

describe('package identity', () => {
  it('normalises names per ecosystem', () => {
    expect(packageKey({ ecosystem: 'pypi', name: 'Flask_SQLAlchemy' })).toBe(
      'pypi:flask-sqlalchemy',
    );
    expect(packageKey({ ecosystem: 'nuget', name: 'Newtonsoft.Json' })).toBe(
      'nuget:newtonsoft.json',
    );
    expect(versionKey({ ecosystem: 'npm', name: '@a/b', version: '1.0.0' })).toBe('npm:@a/b@1.0.0');
  });

  it('formats package URLs', () => {
    expect(toPurl({ ecosystem: 'npm', name: '@babel/core', version: '7.0.0' })).toBe(
      'pkg:npm/%40babel/core@7.0.0',
    );
    expect(toPurl({ ecosystem: 'maven', name: 'org.a:b', version: '1' })).toBe(
      'pkg:maven/org.a/b@1',
    );
  });
});

describe('licences', () => {
  it.each([
    ['MIT', 'permissive', false],
    ['Apache License, Version 2.0', 'permissive', true],
    ['The Apache Software License, Version 2.0', 'permissive', true],
    ['(MIT OR GPL-3.0-only)', 'permissive', false],
    ['MIT AND GPL-3.0-only', 'strong-copyleft', false],
    ['MIT/Apache-2.0', 'permissive', false],
    ['GPL-2.0-only WITH Classpath-exception-2.0', 'weak-copyleft', false],
    ['AGPL-3.0-or-later', 'network-copyleft', false],
    ['BUSL-1.1', 'source-available', false],
    ['UNLICENSED', 'proprietary', false],
    ['SEE LICENSE IN LICENSE.txt', 'unknown', false],
    ['', 'unknown', false],
    ['some bespoke terms nobody has heard of', 'unknown', false],
  ])('%s → %s', (declared, category, normalized) => {
    expect(assessLicense(declared)).toMatchObject({ category, normalized });
  });

  it('checks expressions against an allow list', () => {
    const allowed = new Set(['MIT', 'Apache-2.0']);
    expect(licenseSatisfies('MIT OR GPL-3.0-only', allowed)).toBe(true);
    expect(licenseSatisfies('MIT AND GPL-3.0-only', allowed)).toBe(false);
  });
});

describe('configuration', () => {
  it('fills in defaults at every level', () => {
    const config = parseConfig({ rules: { staleRelease: { maxAgeDays: 100 } } });
    expect(config.rules.staleRelease).toEqual({ level: 'info', maxAgeDays: 100, directOnly: true });
    expect(config.rules.vulnerabilities.minSeverity).toBe('high');
    expect(config.health.weights.security).toBe(30);
  });

  it('rejects unknown keys and says where they are', () => {
    expect(() => parseConfig({ rules: { vulnerabilties: {} } })).toThrow(DepCheckError);
    expect(() => parseConfig({ rules: { vulnerabilties: {} } })).toThrow(/vulnerabilties/);
  });

  it('requires a reason and a target for exceptions', () => {
    expect(() => parseConfig({ exceptions: [{ package: 'x', reason: '' }] })).toThrow(/reason/);
    expect(() => parseConfig({ exceptions: [{ reason: 'because' }] })).toThrow(
      /package or an advisory/,
    );
  });
});

describe('utilities', () => {
  it('matches wildcards literally and without backtracking', () => {
    expect(wildcardMatch('@acme/*', '@acme/ui')).toBe(true);
    expect(wildcardMatch('a.c', 'abc')).toBe(false);
    expect(wildcardMatch('*a*b', 'xxaxxb')).toBe(true);
    expect(wildcardMatch('ab*b', 'ab')).toBe(false);
    expect(wildcardMatch(`${'*a'.repeat(30)}b`, 'a'.repeat(5000))).toBe(false);
  });

  it('bounds concurrency and keeps order', async () => {
    let active = 0;
    let peak = 0;
    const result = await mapConcurrent([1, 2, 3, 4, 5, 6], 2, async (n) => {
      peak = Math.max(peak, ++active);
      await new Promise((r) => setTimeout(r, 1));
      active--;
      return n * 2;
    });
    expect(result).toEqual([2, 4, 6, 8, 10, 12]);
    expect(peak).toBe(2);
  });
});
