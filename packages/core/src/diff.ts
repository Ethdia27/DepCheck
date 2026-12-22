import { getEcosystem } from './ecosystem.js';
import type { DependencyReport, PolicyViolation, ScanReport, Vulnerability } from './report.js';

export interface DependencyChange {
  ecosystem: string;
  name: string;
  /** Versions before and after; empty when added or removed. */
  from: string[];
  to: string[];
  kind: 'added' | 'removed' | 'upgraded' | 'downgraded' | 'changed';
  direct: boolean;
  /** Reports of the versions that are new. */
  introduced: DependencyReport[];
}

export interface ReportDiff {
  changes: DependencyChange[];
  newVulnerabilities: Vulnerability[];
  fixedVulnerabilities: Vulnerability[];
  newViolations: PolicyViolation[];
  fixedViolations: PolicyViolation[];
  healthDelta: number | null;
}

const packageOf = (key: string): string => key.slice(0, key.lastIndexOf('@'));

function subtract<T>(items: readonly T[], other: readonly T[], identity: (item: T) => string): T[] {
  const known = new Set(other.map(identity));
  return items.filter((item) => !known.has(identity(item)));
}

/**
 * What changed between two reports. Problems are matched by package rather
 * than version: bumping a package without fixing its advisory is not news.
 */
export function diffReports(before: ScanReport, after: ScanReport): ReportDiff {
  const group = (report: ScanReport) => Map.groupBy(report.dependencies, (d) => packageOf(d.key));
  const old = group(before);
  const current = group(after);
  const changes: DependencyChange[] = [];
  for (const id of new Set([...old.keys(), ...current.keys()])) {
    const a = old.get(id) ?? [];
    const b = current.get(id) ?? [];
    const from = subtract(a, b, (d) => d.version);
    const introduced = subtract(b, a, (d) => d.version);
    if (from.length + introduced.length === 0) continue;
    const { ecosystem, name } = (b[0] ?? a[0])!;
    const { versioning } = getEcosystem(ecosystem);
    let kind: DependencyChange['kind'] = 'changed';
    if (a.length === 0) kind = 'added';
    else if (b.length === 0) kind = 'removed';
    else if (from.length === 1 && introduced.length === 1) {
      const order = versioning.compare(introduced[0]!.version, from[0]!.version);
      kind = order > 0 ? 'upgraded' : order < 0 ? 'downgraded' : 'changed';
    }
    changes.push({
      ecosystem,
      name,
      from: from.map((d) => d.version),
      to: introduced.map((d) => d.version),
      kind,
      direct: [...a, ...b].some((d) => d.direct),
      introduced,
    });
  }
  changes.sort((a, b) => Number(b.direct) - Number(a.direct) || (a.name < b.name ? -1 : 1));

  const vulnerability = (v: Vulnerability) => `${packageOf(v.dependency)}|${v.id}`;
  const violation = (v: PolicyViolation) => {
    const subject = v.findingId?.split('|').slice(2).join('|') ?? '';
    return `${v.rule}|${v.level}|${v.dependency ? packageOf(v.dependency) : v.message}|${subject}`;
  };
  const scores = [before.summary.healthScore, after.summary.healthScore] as const;
  return {
    changes,
    newVulnerabilities: subtract(after.vulnerabilities, before.vulnerabilities, vulnerability),
    fixedVulnerabilities: subtract(before.vulnerabilities, after.vulnerabilities, vulnerability),
    newViolations: subtract(after.policy.violations, before.policy.violations, violation),
    fixedViolations: subtract(before.policy.violations, after.policy.violations, violation),
    healthDelta: scores[0] === null || scores[1] === null ? null : scores[1] - scores[0],
  };
}
