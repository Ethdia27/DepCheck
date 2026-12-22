import { createHash } from 'node:crypto';
import type { PolicyViolation, ScanReport } from '@depcheck/core';
import { indexDependencies } from './format.js';

const LEVELS = { error: 'error', warn: 'warning', info: 'note' } as const;
const RULES: Record<string, string> = {
  vulnerabilities: 'Dependency with a published advisory',
  malicious: 'Dependency reported as malicious',
  deprecated: 'Deprecated dependency',
  yanked: 'Dependency version withdrawn from the registry',
  unmaintained: 'Unmaintained dependency',
  staleRelease: 'Dependency without a recent release',
  outdated: 'Outdated dependency',
  endOfLife: 'Release line at or near its end of life',
  licenses: 'Licence that needs attention',
  conflicts: 'Conflicting version requirements',
  suspiciousReleases: 'Release that deserves a review',
  installScripts: 'Dependency that runs a script on installation',
  nonRegistrySources: 'Dependency installed from outside the registry',
  minimumHealth: 'Dependency below the minimum health score',
};

/** Policy violations as SARIF 2.1.0, for GitHub code scanning and similar. */
export function renderSarif(report: ScanReport): string {
  const dependencies = indexDependencies(report);
  const vulnerabilities = new Map(
    report.vulnerabilities.map((v) => [
      `${v.malicious ? 'malicious' : 'vulnerability'}|${v.dependency}|${v.id}`,
      v,
    ]),
  );
  const { violations } = report.policy;
  const rules = [...new Set(violations.map((v) => v.rule))];

  const locate = (v: PolicyViolation): string => {
    const d = v.dependency ? dependencies.get(v.dependency) : undefined;
    const project = d?.path[0];
    const snapshot =
      report.snapshots.find(
        (s) => s.ecosystem === d?.ecosystem && s.importers.some((i) => i.id === project),
      ) ?? report.snapshots[0];
    const importer = snapshot?.importers.find((i) => i.id === project);
    const directory = importer && importer.path !== '.' ? `${importer.path}/` : '';
    const files = snapshot?.files ?? [];
    // The manifest is where a developer acts on a direct dependency.
    const own = files.filter(
      (f) => f.path.startsWith(directory) && !f.path.slice(directory.length).includes('/'),
    );
    return (own.find((f) => f.kind === 'manifest') ?? own[0] ?? files[0])?.path ?? 'package.json';
  };

  return `${JSON.stringify(
    {
      $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: 'DepCheck',
              semanticVersion: report.tool.version,
              informationUri: 'https://github.com/Ethdia27/DepCheck',
              rules: rules.map((id) => ({
                id,
                shortDescription: { text: RULES[id] ?? id },
                ...(id === 'vulnerabilities' || id === 'malicious'
                  ? { properties: { tags: ['security'] } }
                  : {}),
              })),
            },
          },
          results: violations.map((v) => {
            const found = v.findingId ? vulnerabilities.get(v.findingId) : undefined;
            return {
              ruleId: v.rule,
              ruleIndex: rules.indexOf(v.rule),
              level: LEVELS[v.level],
              message: { text: v.message },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: encodeURI(locate(v)) },
                    region: { startLine: 1 },
                  },
                },
              ],
              partialFingerprints: {
                'depcheck/v1': createHash('sha256')
                  .update(`${v.rule}|${v.dependency}|${v.findingId ?? v.message}`)
                  .digest('hex'),
              },
              ...(found?.cvss
                ? { properties: { 'security-severity': String(found.cvss.score) } }
                : {}),
            };
          }),
        },
      ],
    },
    null,
    2,
  )}\n`;
}
