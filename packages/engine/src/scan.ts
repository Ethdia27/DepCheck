import { randomUUID } from 'node:crypto';
import {
  assessLicense,
  DepCheckError,
  type DependencyReport,
  errorMessage,
  type Finding,
  findVersion,
  getEcosystem,
  groupBy,
  mapConcurrent,
  type PackageProfile,
  packageKey,
  REPORT_SCHEMA_VERSION,
  type ResolvedDependency,
  type ScanReport,
  type SourceStatus,
  toPurl,
  type Vulnerability,
  versionChange,
} from '@depcheck/core';
import { DependencyGraph, findConflicts } from '@depcheck/graph';
import { findIssues, type HealthInput, latestCompatible, scoreHealth } from '@depcheck/health';
import { evaluatePolicy } from '@depcheck/policy';
import {
  type AlternativeInfo,
  type AnalysisInput,
  alternativeNames,
  planUpgrades,
  recommend,
} from '@depcheck/recommendations';
import { findUnusedNpmDependencies, type ProjectFiles } from '@depcheck/scanner';
import { collectAdvisories, type EndOfLifeStatus, type SecurityResult } from '@depcheck/security';
import { attributionsFor } from './attributions.js';
import { collectProfiles, metricsOf } from './collect.js';
import type { ScanContext } from './context.js';
import { type Inventory, takeInventory } from './inventory.js';
import { summarize } from './summary.js';
import { VERSION } from './version.js';

/** Paths stored per vulnerability; popular packages can have thousands. */
const MAX_PATHS = 5;

export interface ScanOptions {
  /** Limit the scan to the project that contains this file. */
  only?: string;
}

/** Runs the whole pipeline: files in, report out. */
export async function scan(
  files: ProjectFiles,
  context: ScanContext,
  options: ScanOptions = {},
): Promise<ScanReport> {
  const started = performance.now();
  const { config, now, onProgress } = context;
  const inventory = await takeInventory(files, options.only, context);
  if (inventory.snapshots.length === 0) {
    const reasons = inventory.warnings.map((w) => `\n  ${w.file ?? ''}: ${w.message}`).join('');
    throw new DepCheckError(
      'NO_MANIFESTS',
      `No supported manifest or lockfile with dependencies was found.${reasons}`,
    );
  }

  const structure = new DependencyGraph(inventory);
  const registryDependencies = inventory.dependencies.filter((d) => d.source.type === 'registry');
  const profilesPending = collectProfiles(inventory.dependencies, structure, context);
  const securityPending = collectSecurity(registryDependencies, structure, context);
  const [profiles, security, endOfLife] = await Promise.all([
    profilesPending,
    securityPending,
    collectEndOfLife(registryDependencies, context),
  ]);

  onProgress({ stage: 'analysis', completed: 0, total: 1 });
  const { dependencies, findings, graph } = analyse(
    inventory,
    structure,
    profiles,
    security,
    endOfLife.statuses,
    context,
  );
  onProgress({ stage: 'analysis', completed: 1, total: 1 });

  const input: AnalysisInput = {
    dependencies,
    profiles,
    vulnerabilities: security.vulnerabilities,
    findings,
    graph,
    now,
  };
  const recommendations = await advise(input, inventory, files, context);
  const policy = evaluatePolicy(
    { dependencies, vulnerabilities: security.vulnerabilities, findings, now },
    config,
  );

  const ecosystems = new Set(registryDependencies.map((d) => d.ecosystem));
  const sources = sourceStatuses(context, ecosystems, security, endOfLife.errors);
  const used = new Set([
    ...sources.filter((s) => s.status !== 'failed' && s.status !== 'disabled').map((s) => s.source),
    ...security.vulnerabilities.flatMap((v) => v.sources.map((s) => s.source)),
    ...recommendations.flatMap((r) => r.evidence.flatMap((e) => e.provenance?.source ?? [])),
  ]);
  const root = inventory.importers.find((i) => i.path === '.') ?? inventory.importers[0];
  const version = root?.version;
  return {
    schemaVersion: REPORT_SCHEMA_VERSION,
    id: randomUUID(),
    generatedAt: now.toISOString(),
    durationMs: Math.round(performance.now() - started),
    tool: { name: 'depcheck', version: VERSION },
    project: {
      name: config.projectName ?? root?.name ?? 'project',
      ...(version ? { version } : {}),
    },
    snapshots: inventory.snapshots.map((s, index) => ({
      ecosystem: s.ecosystem,
      packageManager: s.packageManager,
      resolution: s.resolution,
      importers: s.importers,
      files: s.files,
      unresolved: s.unresolved,
      warnings: index === 0 ? [...inventory.warnings, ...s.warnings] : s.warnings,
    })),
    summary: summarize(dependencies, security.vulnerabilities, findings),
    dependencies,
    edges: inventory.edges,
    vulnerabilities: security.vulnerabilities,
    findings,
    recommendations,
    policy,
    sources,
    attributions: attributionsFor(used),
  };
}

async function collectSecurity(
  dependencies: readonly ResolvedDependency[],
  graph: DependencyGraph,
  context: ScanContext,
): Promise<SecurityResult> {
  const { config, onProgress } = context;
  onProgress({ stage: 'advisories', completed: 0, total: 1 });
  let result = await collectAdvisories(dependencies, context.advisorySources);
  if (config.sources.advisories.nvd && !config.http.offline) {
    const enriched = await context.nvd.enrich(result.vulnerabilities);
    result = {
      ...result,
      vulnerabilities: enriched.vulnerabilities,
      failures: [
        ...result.failures,
        ...enriched.errors.slice(0, 1).map((message) => ({ source: 'nvd', message, packages: [] })),
      ],
    };
  }
  const vulnerabilities = result.vulnerabilities.map(
    (v): Vulnerability => ({ ...v, paths: graph.paths(v.dependency, MAX_PATHS) }),
  );
  onProgress({ stage: 'advisories', completed: 1, total: 1 });
  return { ...result, vulnerabilities };
}

async function collectEndOfLife(
  dependencies: readonly ResolvedDependency[],
  context: ScanContext,
): Promise<{ statuses: Map<string, EndOfLifeStatus>; errors: string[] }> {
  const statuses = new Map<string, EndOfLifeStatus>();
  const errors: string[] = [];
  if (!context.config.sources.endOfLife) return { statuses, errors };
  await mapConcurrent(
    dependencies.filter((d) => context.endOfLife.productFor(d)),
    8,
    async (d) => {
      try {
        const status = await context.endOfLife.lookup(d, context.now);
        if (status) statuses.set(d.key, status);
      } catch (error) {
        errors.push(errorMessage(error));
      }
    },
  );
  return { statuses, errors };
}

function analyse(
  inventory: Inventory,
  structure: DependencyGraph,
  profiles: ReadonlyMap<string, PackageProfile>,
  security: SecurityResult,
  endOfLife: ReadonlyMap<string, EndOfLifeStatus>,
  { config, now }: ScanContext,
) {
  const vulnerabilities = groupBy(security.vulnerabilities, (v) => v.dependency);
  const notices = groupBy(security.notices, (n) => n.dependency);
  const conflicts = groupBy(
    findConflicts(inventory.dependencies, inventory.edges),
    (c) => c.dependency,
  );
  const dependencies: DependencyReport[] = [];
  const findings: Finding[] = [];

  for (const d of inventory.dependencies) {
    const { key, ecosystem, name, version } = d;
    const profile = profiles.get(packageKey(d));
    const published = findVersion(profile, version);
    const license = assessLicense(published?.license ?? profile?.license?.value ?? null);
    const incoming = structure.dependentsOf(key);
    const depth = structure.depth(key);
    const input: HealthInput = {
      key,
      ecosystem,
      name,
      version,
      source: d.source,
      license,
      ...(profile ? { profile } : {}),
      ...(d.hasInstallScript === undefined ? {} : { hasInstallScript: d.hasInstallScript }),
      vulnerabilities: vulnerabilities.get(key) ?? [],
      securityChecked: security.checked.has(key),
      notices: (notices.get(key) ?? []).map(({ kind, advisory }) => ({
        kind,
        id: advisory.id,
        summary: advisory.summary,
        provenance: advisory.provenance,
      })),
      ...(endOfLife.has(key) ? { endOfLife: endOfLife.get(key)! } : {}),
      conflicts: conflicts.get(key) ?? [],
      dependencyCount: structure.dependencyCount(key),
      now,
    };
    // Code that lives in the project itself is not a third-party risk.
    const internal = d.source.type === 'workspace' || d.source.type === 'path';
    if (!internal) findings.push(...findIssues(input, config.health));

    const { versioning } = getEcosystem(ecosystem);
    const latest = profile?.latest?.value ?? null;
    const behind = latest !== null && versioning.compare(version, latest) < 0;
    dependencies.push({
      key,
      purl: toPurl(d),
      ecosystem,
      name,
      version,
      source: d.source,
      direct: depth === 1,
      depth,
      scopes: [...new Set(incoming.map((e) => e.scope))],
      devOnly: !structure.isProduction(key),
      importers: incoming.filter((e) => e.from.startsWith('project:')).map((e) => e.from),
      path: structure.paths(key, 1)[0] ?? [],
      dependencyCount: input.dependencyCount,
      dependentCount: structure.dependentCount(key),
      latest,
      latestCompatible: latestCompatible(input),
      updateType:
        latest === null ? 'unknown' : behind ? versionChange(versioning, version, latest) : 'none',
      publishedAt: published?.publishedAt ?? null,
      license,
      maintainers: profile?.maintainers?.value ?? [],
      repository: profile?.repository?.value ?? null,
      metrics: metricsOf(profile, version),
      health: internal
        ? {
            overall: null,
            confidence: 0,
            confidenceLevel: 'insufficient',
            categories: [],
            adjustments: [],
          }
        : scoreHealth(input, config.health),
      gaps: profile?.gaps ?? [],
    });
  }

  const attributes = <T>(of: (d: DependencyReport) => T[]) =>
    new Map(dependencies.map((d) => [d.key, of(d)] as const));
  const graph = new DependencyGraph({
    ...inventory,
    vulnerabilities: attributes((d) => (vulnerabilities.get(d.key) ?? []).map((v) => v.id)),
    maintainers: attributes((d) => d.maintainers),
    licenses: attributes((d) => d.license.ids),
  });
  return { dependencies, findings, graph };
}

async function advise(
  input: AnalysisInput,
  inventory: Inventory,
  files: ProjectFiles,
  context: ScanContext,
) {
  const { config, onProgress, registries } = context;
  onProgress({ stage: 'recommendations', completed: 0, total: 1 });
  // A version is only suggested after the same advisory check as an installed one.
  const { targets, chains } = await planUpgrades(
    input,
    (refs) => collectAdvisories(refs, context.advisorySources),
    async (ecosystem, name, version) =>
      config.sources.registry === 'off' || !registries.has(ecosystem)
        ? null
        : registries.get(ecosystem)!.fetchRequirements(name, version),
  );
  const alternatives = new Map<string, AlternativeInfo>();
  if (config.sources.registry !== 'off') {
    await mapConcurrent(alternativeNames(input).slice(0, 40), 8, async (ref) => {
      const info = await assessAlternative(ref, context);
      if (info) alternatives.set(packageKey(ref), info);
    });
  }
  const recommendations = recommend({
    ...input,
    targets,
    chains,
    alternatives,
    unused: config.scan.detectUnused ? findUnusedNpmDependencies(files) : [],
    packageManagers: inventory.packageManagers,
  });
  onProgress({ stage: 'recommendations', completed: 1, total: 1 });
  return recommendations;
}

/** Scores the current release of a possible replacement. */
async function assessAlternative(
  ref: { ecosystem: string; name: string },
  context: ScanContext,
): Promise<AlternativeInfo | null> {
  const adapter = context.registries.get(ref.ecosystem);
  if (!adapter) return null;
  try {
    const profile = await adapter.fetchProfile(ref.name, { detail: 'basic', installed: [] });
    const version = profile.latest?.value;
    if (!version) return { exists: true };
    const { vulnerabilities, checked } = await collectAdvisories(
      [{ ...ref, version }],
      context.advisorySources,
    );
    const published = findVersion(profile, version);
    const health = scoreHealth(
      {
        ...ref,
        key: `${ref.ecosystem}:${ref.name}@${version}`,
        version,
        source: { type: 'registry' },
        profile,
        license: assessLicense(published?.license ?? profile.license?.value ?? null),
        vulnerabilities,
        securityChecked: checked.size > 0,
        notices: [],
        conflicts: [],
        dependencyCount: published?.dependencyCount ?? 0,
        now: context.now,
      },
      context.config.health,
    );
    return { exists: true, health };
  } catch (error) {
    return error instanceof DepCheckError && error.code === 'NOT_FOUND' ? { exists: false } : null;
  }
}

function sourceStatuses(
  context: ScanContext,
  ecosystems: ReadonlySet<string>,
  security: SecurityResult,
  endOfLifeErrors: string[],
): SourceStatus[] {
  const statuses = new Map(context.http.statistics().map((s) => [s.source, s]));
  const { sources, http } = context.config;
  for (const source of context.advisorySources) {
    if (statuses.has(source.source) || ![...ecosystems].some((e) => source.supports(e))) continue;
    statuses.set(source.source, {
      source: source.source,
      status: 'ok',
      requests: 0,
      cacheHits: 0,
      detail: 'Answered from the offline database',
    });
  }
  // Some sources ask for one package at a time and fail once for each.
  for (const [source, failures] of Map.groupBy(security.failures, (f) => f.source)) {
    const existing = statuses.get(source);
    const { message } = failures[0]!;
    const unchecked = new Set(failures.flatMap((f) => f.packages)).size;
    statuses.set(source, {
      source,
      requests: existing?.requests ?? 0,
      cacheHits: existing?.cacheHits ?? 0,
      status: existing?.status === 'partial' ? 'partial' : 'failed',
      detail:
        unchecked > 0
          ? `${message} (${unchecked} ${unchecked === 1 ? 'package' : 'packages'} not checked)`
          : message,
    });
  }
  const disabled: [boolean, string][] = [
    [sources.advisories.osv === 'off', 'osv'],
    [!sources.advisories.github, 'github-advisories'],
    [!sources.advisories.nvd || http.offline, 'nvd'],
    [!sources.endOfLife, 'endoflife.date'],
  ];
  for (const [off, source] of disabled) {
    if (off && !statuses.has(source)) {
      statuses.set(source, { source, status: 'disabled', requests: 0, cacheHits: 0 });
    }
  }
  if (endOfLifeErrors.length > 0 && !statuses.has('endoflife.date')) {
    statuses.set('endoflife.date', {
      source: 'endoflife.date',
      status: 'failed',
      requests: 0,
      cacheHits: 0,
      detail: endOfLifeErrors[0]!,
    });
  }
  return [...statuses.values()].sort((a, b) => (a.source < b.source ? -1 : 1));
}
