import { z } from 'zod';
import { DataGapSchema, EvidenceSchema, ProvenanceSchema } from './evidence.js';
import { LICENSE_CATEGORIES } from './licenses.js';
import {
  DEPENDENCY_SCOPES,
  DependencySourceSchema,
  EdgeSchema,
  ImporterSchema,
  RESOLUTIONS,
  ScanWarningSchema,
  SourceFileSchema,
  UnresolvedSchema,
} from './snapshot.js';

/**
 * The report contract between analysis and presentation. Additive changes keep
 * the version; anything that breaks a consumer increments it.
 */
export const REPORT_SCHEMA_VERSION = 1;

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'unknown'] as const;
export type Severity = (typeof SEVERITIES)[number];
/** Higher is worse. Unknown ranks above none because it needs a human look. */
export const severityRank = (s: Severity): number => SEVERITIES.length - SEVERITIES.indexOf(s);
/** True when `s` is at least as severe as `threshold`. */
export const atLeast = (s: Severity, threshold: Severity): boolean =>
  severityRank(s) >= severityRank(threshold);

export const HEALTH_CATEGORIES = [
  'security',
  'maintenance',
  'reliability',
  'compatibility',
  'license',
  'ecosystem',
] as const;
export type HealthCategory = (typeof HEALTH_CATEGORIES)[number];

export const CONFIDENCE_LEVELS = ['high', 'medium', 'low', 'insufficient'] as const;
export type ConfidenceLevel = (typeof CONFIDENCE_LEVELS)[number];

export const SignalResultSchema = z.object({
  id: z.string(),
  label: z.string(),
  /** 0–100, or null when there was no data to judge. */
  score: z.number().min(0).max(100).nullable(),
  weight: z.number().min(0),
  explanation: z.string(),
  evidence: z.array(EvidenceSchema),
});
export type SignalResult = z.infer<typeof SignalResultSchema>;

export const CategoryScoreSchema = z.object({
  category: z.enum(HEALTH_CATEGORIES),
  score: z.number().min(0).max(100).nullable(),
  /** Share of this category's signal weight that was backed by data, 0–1. */
  confidence: z.number().min(0).max(1),
  weight: z.number().min(0),
  signals: z.array(SignalResultSchema),
});
export type CategoryScore = z.infer<typeof CategoryScoreSchema>;

export const HealthScoreSchema = z.object({
  overall: z.number().min(0).max(100).nullable(),
  confidence: z.number().min(0).max(1),
  confidenceLevel: z.enum(CONFIDENCE_LEVELS),
  categories: z.array(CategoryScoreSchema),
  /** Caps that lowered the weighted mean, with the reason. */
  adjustments: z.array(z.object({ reason: z.string(), cap: z.number() })),
});
export type HealthScore = z.infer<typeof HealthScoreSchema>;

export const VulnerabilitySchema = z.object({
  /** Preferred identifier: GHSA, then CVE, then the source's own. */
  id: z.string(),
  aliases: z.array(z.string()),
  summary: z.string(),
  details: z.string().optional(),
  severity: z.enum(SEVERITIES),
  cvss: z.object({ score: z.number(), vector: z.string(), version: z.string() }).optional(),
  cwes: z.array(z.string()),
  /** The advisory states that the package itself is malicious. */
  malicious: z.boolean(),
  publishedAt: z.string().optional(),
  modifiedAt: z.string().optional(),
  /** Dependency key of the affected package version. */
  dependency: z.string(),
  affectedRanges: z.array(z.string()),
  /** Every published fix that is newer than the installed version. */
  fixedVersions: z.array(z.string()),
  /** Smallest listed fix above the installed version, or null when none exists. */
  recommendedVersion: z.string().nullable(),
  references: z.array(z.string()),
  /** Example routes from a project to the package, shortest first. */
  paths: z.array(z.array(z.string())),
  sources: z.array(ProvenanceSchema).min(1),
});
export type Vulnerability = z.infer<typeof VulnerabilitySchema>;

export const FINDING_TYPES = [
  'vulnerability',
  'malicious',
  'deprecated',
  'yanked',
  'unmaintained',
  'inactive',
  'outdated',
  'end-of-life',
  'license',
  'conflict',
  'suspicious-release',
  'install-script',
  'non-registry-source',
] as const;
export type FindingType = (typeof FINDING_TYPES)[number];

export const FindingSchema = z.object({
  /** Stable across scans of the same project, used for diffing. */
  id: z.string(),
  type: z.enum(FINDING_TYPES),
  /**
   * `verified`: stated by an authoritative source.
   * `heuristic`: a pattern worth reviewing; not proof of a problem.
   */
  basis: z.enum(['verified', 'heuristic']),
  severity: z.enum(SEVERITIES),
  title: z.string(),
  description: z.string(),
  dependency: z.string(),
  /** Advisory id, licence id or signal name the finding refers to. */
  subject: z.string().optional(),
  evidence: z.array(EvidenceSchema),
});
export type Finding = z.infer<typeof FindingSchema>;

export const RECOMMENDATION_TYPES = [
  'upgrade',
  'parent-upgrade',
  'refresh-lockfile',
  'override',
  'replace',
  'remove',
  'deduplicate',
] as const;
export type RecommendationType = (typeof RECOMMENDATION_TYPES)[number];

export const RecommendationSchema = z.object({
  id: z.string(),
  type: z.enum(RECOMMENDATION_TYPES),
  priority: z.enum(['urgent', 'high', 'medium', 'low']),
  dependency: z.string(),
  title: z.string(),
  rationale: z.string(),
  from: z.string().optional(),
  to: z.string().optional(),
  /** Candidate packages, for replacements. */
  alternatives: z
    .array(z.object({ name: z.string(), note: z.string().optional(), url: z.string().optional() }))
    .default([]),
  /** Packages to change, in order, for upgrades that span several levels. */
  steps: z.array(z.string()).default([]),
  /** Whether version conventions suggest a breaking change. */
  breaking: z.enum(['unlikely', 'possible', 'likely', 'unknown']),
  /** Finding ids addressed by following this recommendation. */
  resolves: z.array(z.string()),
  confidence: z.enum(['high', 'medium', 'low']),
  evidence: z.array(EvidenceSchema).min(1),
  /** Always true: DepCheck never changes dependencies by itself. */
  requiresApproval: z.literal(true),
});
export type Recommendation = z.infer<typeof RecommendationSchema>;

export const MetricSchema = z.object({
  id: z.string(),
  label: z.string(),
  value: z.union([z.string(), z.number(), z.boolean(), z.null()]),
  provenance: ProvenanceSchema,
});
export type Metric = z.infer<typeof MetricSchema>;

export const DependencyReportSchema = z.object({
  key: z.string(),
  purl: z.string(),
  ecosystem: z.string(),
  name: z.string(),
  version: z.string(),
  source: DependencySourceSchema,
  direct: z.boolean(),
  /** Shortest distance from any project; direct dependencies are 1. */
  depth: z.number().int(),
  scopes: z.array(z.enum(DEPENDENCY_SCOPES)),
  /** True when nothing reaches this package through production edges. */
  devOnly: z.boolean(),
  importers: z.array(z.string()),
  path: z.array(z.string()),
  dependencyCount: z.number().int(),
  dependentCount: z.number().int(),
  latest: z.string().nullable(),
  /** Newest release on the same compatibility line. */
  latestCompatible: z.string().nullable(),
  updateType: z.enum(['none', 'prerelease', 'patch', 'minor', 'major', 'unknown']),
  publishedAt: z.string().nullable(),
  license: z.object({
    declared: z.string().nullable(),
    expression: z.string().nullable(),
    ids: z.array(z.string()),
    category: z.enum(LICENSE_CATEGORIES),
    normalized: z.boolean(),
  }),
  maintainers: z.array(z.string()),
  repository: z.string().nullable(),
  metrics: z.array(MetricSchema),
  health: HealthScoreSchema,
  gaps: z.array(DataGapSchema),
});
export type DependencyReport = z.infer<typeof DependencyReportSchema>;

export const PolicyViolationSchema = z.object({
  rule: z.string(),
  level: z.enum(['error', 'warn', 'info']),
  message: z.string(),
  dependency: z.string().optional(),
  findingId: z.string().optional(),
});
export type PolicyViolation = z.infer<typeof PolicyViolationSchema>;

export const PolicyResultSchema = z.object({
  status: z.enum(['pass', 'warn', 'fail']),
  violations: z.array(PolicyViolationSchema),
  /** Violations silenced by an approved exception, kept for auditability. */
  suppressed: z.array(
    PolicyViolationSchema.extend({ reason: z.string(), expires: z.string().optional() }),
  ),
  /** Exceptions that expired or matched nothing. */
  notices: z.array(z.string()),
});
export type PolicyResult = z.infer<typeof PolicyResultSchema>;

export const SourceStatusSchema = z.object({
  source: z.string(),
  status: z.enum(['ok', 'partial', 'failed', 'disabled']),
  requests: z.number().int().default(0),
  cacheHits: z.number().int().default(0),
  detail: z.string().optional(),
});
export type SourceStatus = z.infer<typeof SourceStatusSchema>;

export const ReportSummarySchema = z.object({
  dependencies: z.number().int(),
  direct: z.number().int(),
  transitive: z.number().int(),
  vulnerabilities: z.object({
    critical: z.number().int(),
    high: z.number().int(),
    medium: z.number().int(),
    low: z.number().int(),
    unknown: z.number().int(),
  }),
  vulnerableDependencies: z.number().int(),
  malicious: z.number().int(),
  /** Direct dependencies with a newer release. */
  outdated: z.number().int(),
  deprecated: z.number().int(),
  unmaintained: z.number().int(),
  licenseIssues: z.number().int(),
  /** Mean health of direct dependencies, null when nothing could be scored. */
  healthScore: z.number().nullable(),
  healthConfidence: z.number(),
});
export type ReportSummary = z.infer<typeof ReportSummarySchema>;

export const ScanReportSchema = z.object({
  schemaVersion: z.literal(REPORT_SCHEMA_VERSION),
  id: z.string(),
  generatedAt: z.string(),
  durationMs: z.number(),
  tool: z.object({ name: z.string(), version: z.string() }),
  project: z.object({ name: z.string(), version: z.string().optional() }),
  snapshots: z.array(
    z.object({
      ecosystem: z.string(),
      packageManager: z.string(),
      resolution: z.enum(RESOLUTIONS),
      importers: z.array(ImporterSchema),
      files: z.array(SourceFileSchema),
      unresolved: z.array(UnresolvedSchema),
      warnings: z.array(ScanWarningSchema),
    }),
  ),
  summary: ReportSummarySchema,
  dependencies: z.array(DependencyReportSchema),
  edges: z.array(EdgeSchema),
  vulnerabilities: z.array(VulnerabilitySchema),
  findings: z.array(FindingSchema),
  recommendations: z.array(RecommendationSchema),
  policy: PolicyResultSchema,
  sources: z.array(SourceStatusSchema),
  /** Credits required by the licences of the data sources that were used. */
  attributions: z.array(z.object({ source: z.string(), license: z.string(), url: z.string() })),
});
export type ScanReport = z.infer<typeof ScanReportSchema>;
