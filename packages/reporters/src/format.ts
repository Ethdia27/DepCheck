import type { DependencyReport, ScanReport, Severity } from '@depcheck/core';

export const SEVERITY_LABELS: Record<Severity, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  unknown: 'Unrated',
};

export const plural = (count: number, one: string, many = `${one}s`): string =>
  `${count} ${count === 1 ? one : many}`;

export function indexDependencies(report: ScanReport): Map<string, DependencyReport> {
  return new Map(report.dependencies.map((d) => [d.key, d]));
}

/** `name@version` for a graph node id. */
export const displayName = (id: string): string =>
  id.startsWith('project:') ? id.slice(8) : id.slice(id.indexOf(':') + 1);

/** `my-app › express › qs` */
export function describePath(report: ScanReport, path: readonly string[]): string {
  const names = new Map(report.snapshots.flatMap((s) => s.importers.map((i) => [i.id, i.name])));
  return path.map((id) => names.get(id) ?? displayName(id)).join(' › ');
}

/** Sources that left something unchecked. */
export function incompleteSources(report: ScanReport) {
  return report.sources.filter((s) => s.status === 'failed' || s.status === 'partial');
}

/** Advisory sources that failed, which means that "no advisories" is unproven. */
export function advisoryFailures(report: ScanReport) {
  return report.sources.filter(
    (s) =>
      /^osv|advisor|audit|vulnerabilit/.test(s.source) &&
      (s.status === 'failed' || (s.status === 'partial' && s.detail?.includes('not checked'))),
  );
}

/** Only web links may leave a report. */
export const safeUrl = (url: string | null | undefined): string | null =>
  url && /^https?:\/\//i.test(url) ? url : null;
