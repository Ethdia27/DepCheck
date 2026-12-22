import type { DependencyReport, ScanReport, Severity, SourceStatus } from '@depcheck/core';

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

/** Why "no advisories" is unproven: sources that failed and versions nobody knows. */
export function advisoryGaps(
  report: ScanReport,
): Pick<SourceStatus, 'source' | 'status' | 'detail'>[] {
  const failed = report.sources.filter(
    (s) =>
      /^osv|advisor|audit|vulnerabilit/.test(s.source) &&
      (s.status === 'failed' || (s.status === 'partial' && s.detail?.includes('not checked'))),
  );
  const unresolved = report.snapshots.reduce((sum, s) => sum + s.unresolved.length, 0);
  if (unresolved === 0) return failed;
  const detail = `${plural(unresolved, 'requirement')} without a known version not checked`;
  return [...failed, { source: 'unresolved requirements', status: 'partial', detail }];
}

/** Only web links may leave a report. */
export const safeUrl = (url: string | null | undefined): string | null =>
  url && /^https?:\/\//i.test(url) ? url : null;

/** The file in which a developer would act on a dependency. */
export function manifestOf(
  report: ScanReport,
  dependency: DependencyReport | undefined,
): string | undefined {
  const project = dependency?.path[0];
  const snapshot =
    report.snapshots.find(
      (s) => s.ecosystem === dependency?.ecosystem && s.importers.some((i) => i.id === project),
    ) ?? report.snapshots[0];
  const importer = snapshot?.importers.find((i) => i.id === project);
  const directory = importer && importer.path !== '.' ? `${importer.path}/` : '';
  const files = snapshot?.files ?? [];
  const own = files.filter(
    (f) => f.path.startsWith(directory) && !f.path.slice(directory.length).includes('/'),
  );
  return (own.find((f) => f.kind === 'manifest') ?? own[0] ?? files[0])?.path;
}
