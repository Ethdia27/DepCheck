import {
  type DataGap,
  type DependencyReport,
  type Ecosystem,
  findVersion,
  groupBy,
  mapConcurrent,
  type PackageProfile,
  packageKey,
  type ResolvedDependency,
} from '@depcheck/core';
import type { DependencyGraph } from '@depcheck/graph';
import { toGap } from '@depcheck/ingestion';
import { normalizeRepositoryUrl } from '@depcheck/registries';
import type { ScanContext } from './context.js';

const CONCURRENCY = 32;

const emptyProfile = (ecosystem: Ecosystem, name: string, gap: DataGap): PackageProfile => ({
  ecosystem,
  name,
  gaps: [gap],
});

/** Gathers registry, download and repository data for every package once. */
export async function collectProfiles(
  dependencies: readonly ResolvedDependency[],
  graph: DependencyGraph,
  context: ScanContext,
): Promise<Map<string, PackageProfile>> {
  const { config, onProgress } = context;
  const { registry: registryMode, repository: repositoryMode, downloads } = config.sources;
  const packages = [
    ...groupBy(
      dependencies.filter((d) => d.source.type === 'registry'),
      packageKey,
    ),
  ].map(([key, versions]) => ({
    key,
    ecosystem: versions[0]!.ecosystem,
    name: versions[0]!.name,
    installed: versions.map((v) => v.version),
    direct: versions.some((v) => graph.depth(v.key) === 1),
  }));

  if (downloads && registryMode !== 'off') {
    for (const [ecosystem, group] of groupBy(
      packages.filter((p) => p.direct),
      (p) => p.ecosystem,
    )) {
      context.registries.get(ecosystem)?.planDownloads?.(group.map((p) => p.name));
    }
  }

  let completed = 0;
  const profiles = new Map<string, PackageProfile>();
  await mapConcurrent(packages, CONCURRENCY, async (p) => {
    profiles.set(p.key, await fetchProfile(p));
    onProgress({ stage: 'registry', completed: ++completed, total: packages.length });
  });

  async function fetchProfile(p: (typeof packages)[number]): Promise<PackageProfile> {
    const adapter = context.registries.get(p.ecosystem);
    if (!adapter) {
      const source = `${p.ecosystem}-registry`;
      return emptyProfile(p.ecosystem, p.name, {
        field: 'registry',
        source,
        reason: 'not-supported',
      });
    }
    if (registryMode === 'off' || (registryMode === 'direct' && !p.direct)) {
      return emptyProfile(p.ecosystem, p.name, {
        field: 'registry',
        source: adapter.source,
        reason: 'disabled',
      });
    }
    let profile: PackageProfile;
    try {
      profile = await adapter.fetchProfile(p.name, {
        detail: p.direct ? 'full' : 'basic',
        installed: p.installed,
      });
    } catch (error) {
      return emptyProfile(p.ecosystem, p.name, toGap('registry', adapter.source, error));
    }
    // Per-package download endpoints are the easiest to exhaust, so nested
    // packages go without.
    if (p.direct && !profile.downloads) {
      const gap = { field: 'downloads', source: adapter.source };
      if (!downloads) profile.gaps.push({ ...gap, reason: 'disabled' });
      else if (!adapter.fetchDownloads) profile.gaps.push({ ...gap, reason: 'not-supported' });
      else {
        try {
          profile.downloads = await adapter.fetchDownloads(p.name);
        } catch (error) {
          profile.gaps.push(toGap('downloads', adapter.source, error));
        }
      }
    }
    return profile;
  }

  // Many packages share one repository; ask about each only once.
  const repositories = new Map<string, PackageProfile[]>();
  for (const p of packages) {
    const profile = profiles.get(p.key)!;
    if (repositoryMode === 'off' || (repositoryMode === 'direct' && !p.direct)) {
      profile.gaps.push({ field: 'activity', source: 'repository', reason: 'disabled' });
      continue;
    }
    const url = profile.repository && normalizeRepositoryUrl(profile.repository.value);
    if (!url) {
      profile.gaps.push({ field: 'activity', source: 'repository', reason: 'not-provided' });
      continue;
    }
    const sharing = repositories.get(url);
    if (sharing) sharing.push(profile);
    else repositories.set(url, [profile]);
  }
  const wanted = [...repositories];
  let inspected = 0;
  await mapConcurrent(wanted, 8, async ([url, sharing], index) => {
    if (index >= config.sources.maxRepositories) {
      for (const p of sharing) {
        p.gaps.push({ field: 'activity', source: 'repository', reason: 'limit-reached' });
      }
      return;
    }
    try {
      const activity = await context.repositories.collect(url, context.now);
      for (const p of sharing) p.activity = activity;
    } catch (error) {
      const host = new URL(url).hostname;
      for (const p of sharing) p.gaps.push(toGap('activity', host, error));
    }
    onProgress({ stage: 'repositories', completed: ++inspected, total: wanted.length });
  });
  return profiles;
}

/** Flat, sourced facts for display. */
export function metricsOf(
  profile: PackageProfile | undefined,
  version: string,
): DependencyReport['metrics'] {
  const metrics: DependencyReport['metrics'] = [];
  if (!profile) return metrics;
  const { versions, maintainers, downloads, activity } = profile;
  if (versions) {
    const { provenance } = versions;
    const dated = versions.value.flatMap((v) => v.publishedAt ?? []).sort();
    metrics.push({
      id: 'releases',
      label: 'Published versions',
      value: versions.value.length,
      provenance,
    });
    if (dated.length > 0) {
      metrics.push({ id: 'last-release', label: 'Last release', value: dated.at(-1)!, provenance });
      metrics.push({ id: 'first-release', label: 'First release', value: dated[0]!, provenance });
      const yearAgo = Date.parse(provenance.fetchedAt) - 365 * 86_400_000;
      metrics.push({
        id: 'releases-last-year',
        label: 'Releases in the last year',
        value: dated.filter((d) => Date.parse(d) >= yearAgo).length,
        provenance,
      });
    }
    const count = findVersion(profile, version)?.dependencyCount;
    if (count !== undefined) {
      metrics.push({
        id: 'declared-dependencies',
        label: 'Declared dependencies',
        value: count,
        provenance,
      });
    }
  }
  if (maintainers) {
    metrics.push({
      id: 'maintainers',
      label: 'Registry maintainers',
      value: maintainers.value.length,
      provenance: maintainers.provenance,
    });
  }
  if (downloads) {
    const { value, provenance } = downloads;
    metrics.push({
      id: 'downloads',
      label: `Downloads in ${value.periodDays} days`,
      value: value.recent,
      provenance,
    });
    if (value.trend !== undefined) {
      metrics.push({
        id: 'download-trend',
        label: 'Change in downloads (%)',
        value: Math.round(value.trend * 100),
        provenance,
      });
    }
  }
  if (activity) {
    const { value: a, provenance } = activity;
    const days = `(${a.windowDays} days)`;
    const rows: [string, string, string | number | boolean | null | undefined][] = [
      ['last-commit', 'Last commit', a.lastCommitAt],
      ['commits', `Commits ${days}`, a.commits],
      ['active-contributors', `Active contributors ${days}`, a.activeContributors],
      ['issues-opened', `Issues opened ${days}`, a.issuesOpened],
      ['issues-closed', `Issues closed ${days}`, a.issuesClosed],
      ['pull-requests-opened', `Pull requests opened ${days}`, a.pullRequestsOpened],
      ['pull-requests-merged', `Pull requests merged ${days}`, a.pullRequestsMerged],
      ['open-issues', 'Open issues', a.openIssues],
      ['stars', 'Stars', a.stars],
      ['archived', 'Repository archived', a.archived],
    ];
    for (const [id, label, value] of rows) {
      if (value !== undefined && value !== null) metrics.push({ id, label, value, provenance });
    }
  }
  return metrics;
}
