import { readFileSync } from 'node:fs';
import {
  cargoScheme,
  isCompatibleUpgrade,
  mavenScheme,
  maxSatisfying,
  npmScheme,
  nugetScheme,
  parseIntervals,
  pep440Scheme,
  versionChange,
} from '@depcheck/core';
import { describe, expect, it } from 'vitest';

const sorted = (scheme: { compare(a: string, b: string): number }, input: string[]) =>
  [...input].sort(scheme.compare);

describe('maven ordering', () => {
  it('agrees with Apache Maven on every pair of the oracle fixture', () => {
    const { versions, matrix } = JSON.parse(
      readFileSync(new URL('./fixtures/maven-ordering.json', import.meta.url), 'utf8'),
    ) as { versions: string[]; matrix: string[] };
    const mismatches: string[] = [];
    versions.forEach((a, i) => {
      versions.forEach((b, j) => {
        const sign = Math.sign(mavenScheme.compare(a, b));
        const actual = sign === 0 ? '=' : sign > 0 ? '>' : '<';
        if (actual !== matrix[i]![j]) mismatches.push(`${a} ${actual} ${b}`);
      });
    });
    expect(versions.length).toBeGreaterThan(50);
    expect(mismatches).toEqual([]);
  });

  it.each([
    ['1.5', '[1.0,2.0)', true],
    ['2.0', '[1.0,2.0)', false],
    ['1.0', '(,1.0]', true],
    ['1.1', '(,1.0]', false],
    ['1.0', '[1.0]', true],
    ['1.0.1', '[1.0]', false],
    ['1.6', '(,1.0],[1.5,)', true],
    ['1.2', '(,1.0],[1.5,)', false],
    // A bare version is a preference, so anything satisfies it.
    ['0.9', '1.0', true],
  ])('%s satisfies %s: %s', (version, range, expected) => {
    expect(mavenScheme.satisfies(version, range)).toBe(expected);
  });

  it('recognises prereleases without mistaking classifiers for them', () => {
    expect(['1.0-RC1', '2.0.0.M1', '1.0-SNAPSHOT', '3.0-b02'].every(mavenScheme.isPrerelease)).toBe(
      true,
    );
    expect(['1.0', '31.1-jre', '5.0.Final', '2.0.0.RELEASE'].some(mavenScheme.isPrerelease)).toBe(
      false,
    );
  });
});

describe('interval parsing', () => {
  it.each(['', '[', '1.0', '(1.0)', '[1.0,2.0', '[1,2,3]', '[1.0] junk'])('rejects %j', (input) => {
    expect(parseIntervals(input)).toBeNull();
  });
});

describe('nuget', () => {
  it('orders four-part and prerelease versions', () => {
    const order = [
      '1.0.0-alpha',
      '1.0.0-alpha.2',
      '1.0.0-alpha.10',
      '1.0.0-Beta',
      '1.0.0',
      '1.0.0.1',
      '1.0.1',
    ];
    expect(sorted(nugetScheme, [...order].reverse())).toEqual(order);
    expect(nugetScheme.compare('1.0', '1.0.0.0')).toBe(0);
    expect(nugetScheme.compare('1.0.0+abc', '1.0.0+def')).toBe(0);
  });

  it.each([
    ['2.0.0', '1.0.0', true],
    ['0.9.0', '1.0.0', false],
    ['1.9.0', '1.*', true],
    ['2.0.0', '1.*', false],
    ['1.2.9', '1.2.*', true],
    ['1.5.0', '[1.0,2.0)', true],
    ['1.0.0', '[1.0.0]', true],
  ])('%s satisfies %s: %s', (version, range, expected) => {
    expect(nugetScheme.satisfies(version, range)).toBe(expected);
  });
});

describe('cargo', () => {
  it.each([
    ['1.9.0', '1.2', true],
    ['2.0.0', '1.2', false],
    ['0.2.9', '0.2.3', true],
    ['0.3.0', '0.2.3', false],
    ['1.2.9', '~1.2.3', true],
    ['1.3.0', '=1.2.3', false],
    ['1.5.0', '>=1.2, <1.6', true],
    ['1.6.0', '>=1.2, <1.6', false],
    ['7.1.0', '*', true],
    ['1.4.0', '1.*', true],
  ])('%s satisfies %s: %s', (version, range, expected) => {
    expect(cargoScheme.satisfies(version, range)).toBe(expected);
  });
});

describe('pep 440', () => {
  it('orders epochs, dev, pre, post and local releases', () => {
    const order = ['1.0.dev1', '1.0a1', '1.0rc1', '1.0', '1.0+local', '1.0.post1', '1.1', '1!0.1'];
    expect(sorted(pep440Scheme, [...order].reverse())).toEqual(order);
  });

  it.each([
    ['2.5', '>=2.0,<3', true],
    ['3.0', '>=2.0,<3', false],
    ['2.2.9', '~=2.2', true],
    ['3.0', '~=2.2', false],
    ['1.4.5', '==1.4.*', true],
    ['1.5.0', '!=1.5.0', false],
    ['1.9', '^1.2', true],
    ['2.0', '^1.2', false],
    ['0.2.9', '^0.2.3', true],
    ['0.3.0', '^0.2.3', false],
    ['1.2.9', '~1.2.3', true],
    ['1.3.0', '~1.2.3', false],
    ['5.0', '*', true],
    ['3.1', '^1.0 || ^3.0', true],
  ])('%s satisfies %s: %s', (version, range, expected) => {
    expect(pep440Scheme.satisfies(version, range)).toBe(expected);
  });
});

describe('shared behaviour', () => {
  it('never throws on invalid versions and sorts them first', () => {
    for (const scheme of [npmScheme, cargoScheme, pep440Scheme, nugetScheme]) {
      expect(scheme.compare('not a version', '1.0.0')).toBeLessThan(0);
      expect(scheme.satisfies('not a version', '1.0.0')).toBe(false);
      expect(scheme.release('not a version')).toBeNull();
    }
  });

  it('prefers stable releases when picking the best match', () => {
    const versions = ['1.0.0', '1.1.0', '1.2.0-beta.1', '2.0.0'];
    expect(maxSatisfying(npmScheme, versions, '^1.0.0')).toBe('1.1.0');
    expect(maxSatisfying(pep440Scheme, ['2.0rc1'], '>=1.0')).toBe('2.0rc1');
    expect(maxSatisfying(npmScheme, versions, '^3.0.0')).toBeNull();
  });

  it('classifies version changes', () => {
    expect(versionChange(npmScheme, '1.0.0', '2.0.0')).toBe('major');
    expect(versionChange(npmScheme, '1.0.0', '1.1.0')).toBe('minor');
    expect(versionChange(npmScheme, '1.0.0', '1.0.1')).toBe('patch');
    expect(versionChange(npmScheme, '1.0.0-rc.1', '1.0.0')).toBe('prerelease');
    expect(versionChange(pep440Scheme, '2.0', '2.0.0')).toBe('none');
  });

  it('treats 0.x minors as incompatible', () => {
    expect(isCompatibleUpgrade(npmScheme, '1.2.0', '1.9.0')).toBe(true);
    expect(isCompatibleUpgrade(npmScheme, '0.2.0', '0.3.0')).toBe(false);
    expect(isCompatibleUpgrade(npmScheme, '1.9.0', '1.2.0')).toBe(false);
  });
});
