import type {
  DependencyReport,
  Finding,
  ReportSummary,
  Severity,
  Vulnerability,
} from '@depcheck/core';

const mean = (values: number[]): number | null =>
  values.length === 0 ? null : values.reduce((a, b) => a + b, 0) / values.length;

export function summarize(
  dependencies: readonly DependencyReport[],
  vulnerabilities: readonly Vulnerability[],
  findings: readonly Finding[],
): ReportSummary {
  const severity: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    unknown: 0,
  };
  const real = vulnerabilities.filter((v) => !v.malicious);
  for (const v of real) severity[v.severity]++;
  const affected = (type: Finding['type']) =>
    new Set(findings.filter((f) => f.type === type).map((f) => f.dependency)).size;
  const direct = dependencies.filter((d) => d.direct && d.source.type === 'registry');
  const scored = direct.filter((d) => d.health.overall !== null);
  const score = mean(scored.map((d) => d.health.overall!));
  return {
    dependencies: dependencies.length,
    direct: dependencies.filter((d) => d.direct).length,
    transitive: dependencies.filter((d) => !d.direct).length,
    vulnerabilities: severity,
    vulnerableDependencies: new Set(real.map((v) => v.dependency)).size,
    malicious: affected('malicious'),
    outdated: direct.filter((d) => d.updateType !== 'none' && d.updateType !== 'unknown').length,
    deprecated: affected('deprecated'),
    unmaintained: affected('unmaintained'),
    licenseIssues: affected('license'),
    healthScore: score === null ? null : Math.round(score),
    healthConfidence: Number((mean(direct.map((d) => d.health.confidence)) ?? 0).toFixed(2)),
  };
}
