import { z } from 'zod';
import { DepCheckError } from './errors.js';
import { LICENSE_CATEGORIES } from './licenses.js';
import { HEALTH_CATEGORIES, SEVERITIES } from './report.js';

const level = (fallback: 'error' | 'warn' | 'info' | 'off') =>
  z.enum(['error', 'warn', 'info', 'off']).default(fallback);
const days = z.number().int().positive();
const score = z.number().min(0).max(100);

export const RulesSchema = z.strictObject({
  /** Published advisories at or above `minSeverity`. */
  vulnerabilities: z
    .strictObject({
      level: level('error'),
      minSeverity: z.enum(SEVERITIES).default('high'),
      /** Level for advisories below `minSeverity`. */
      belowThreshold: level('warn'),
      /** Only fail when a fixed version exists. */
      onlyFixable: z.boolean().default(false),
      ignoreDevelopment: z.boolean().default(false),
    })
    .prefault({}),
  /** Packages that an advisory database lists as malware. */
  malicious: z.strictObject({ level: level('error') }).prefault({}),
  deprecated: z
    .strictObject({ level: level('warn'), directOnly: z.boolean().default(false) })
    .prefault({}),
  yanked: z.strictObject({ level: level('warn') }).prefault({}),
  unmaintained: z.strictObject({ level: level('warn') }).prefault({}),
  /** Flags packages without a release in `maxAgeDays`. */
  staleRelease: z
    .strictObject({
      level: level('info'),
      maxAgeDays: days.default(730),
      directOnly: z.boolean().default(true),
    })
    .prefault({}),
  outdated: z
    .strictObject({
      level: level('info'),
      minChange: z.enum(['patch', 'minor', 'major']).default('major'),
      directOnly: z.boolean().default(true),
    })
    .prefault({}),
  endOfLife: z.strictObject({ level: level('warn') }).prefault({}),
  licenses: z
    .strictObject({
      level: level('warn'),
      /** When set, every expression must be satisfiable from this list. */
      allow: z.array(z.string()).optional(),
      /** SPDX identifiers that always violate. */
      deny: z.array(z.string()).default([]),
      restrictedCategories: z
        .array(z.enum(LICENSE_CATEGORIES))
        .default(['strong-copyleft', 'network-copyleft', 'source-available', 'proprietary']),
      unknown: level('info'),
      ignoreDevelopment: z.boolean().default(true),
    })
    .prefault({}),
  conflicts: z.strictObject({ level: level('warn') }).prefault({}),
  suspiciousReleases: z.strictObject({ level: level('warn') }).prefault({}),
  installScripts: z.strictObject({ level: level('off') }).prefault({}),
  nonRegistrySources: z.strictObject({ level: level('info') }).prefault({}),
  minimumHealth: z
    .strictObject({
      level: level('warn'),
      overall: score.default(40),
      categories: z.partialRecord(z.enum(HEALTH_CATEGORIES), score).default({}),
      /** Scores with less evidence than this are reported but not enforced. */
      minConfidence: z.number().min(0).max(1).default(0.5),
      directOnly: z.boolean().default(true),
    })
    .prefault({}),
});
export type RulesConfig = z.infer<typeof RulesSchema>;

export const PolicyExceptionSchema = z
  .strictObject({
    /** `name`, `ecosystem:name`, optionally followed by `@<version range>`. `*` globs. */
    package: z.string().min(1).optional(),
    /** Advisory id or any of its aliases. */
    advisory: z.string().min(1).optional(),
    /** Rule names; omitted means every rule. */
    rules: z.array(z.string()).optional(),
    reason: z.string().min(1, 'Exceptions need a reason'),
    approvedBy: z.string().optional(),
    /** ISO date after which the exception stops applying. */
    expires: z.iso.date().optional(),
  })
  .refine((e) => e.package !== undefined || e.advisory !== undefined, {
    message: 'An exception must name a package or an advisory',
  });
export type PolicyException = z.infer<typeof PolicyExceptionSchema>;

export const HealthConfigSchema = z.strictObject({
  /** Relative weights; they do not need to add up to anything. */
  weights: z
    .strictObject({
      security: z.number().min(0).default(30),
      maintenance: z.number().min(0).default(25),
      reliability: z.number().min(0).default(15),
      compatibility: z.number().min(0).default(10),
      license: z.number().min(0).default(10),
      ecosystem: z.number().min(0).default(10),
    })
    .prefault({}),
  /** Overrides for individual signals by id. 0 disables a signal. */
  signalWeights: z.record(z.string(), z.number().min(0)).default({}),
  /** Upper bound on the overall score while an advisory of that severity applies. */
  caps: z
    .strictObject({
      malicious: score.default(0),
      critical: score.default(30),
      high: score.default(55),
    })
    .prefault({}),
  thresholds: z
    .strictObject({
      /** A release within this many days counts as fully active. */
      freshReleaseDays: days.default(180),
      /** Beyond this the release-age signal bottoms out. */
      staleReleaseDays: days.default(1095),
    })
    .prefault({}),
});
export type HealthConfig = z.infer<typeof HealthConfigSchema>;

const registry = z.strictObject({
  url: z.url().optional(),
  /** Environment variable that holds the token. Never put the token itself here. */
  tokenEnv: z.string().optional(),
});

export const ConfigSchema = z.strictObject({
  projectName: z.string().optional(),
  scan: z
    .strictObject({
      /** Glob patterns relative to the scan root that discovery skips. */
      exclude: z.array(z.string()).default([]),
      includeDevelopment: z.boolean().default(true),
      /** Estimate transitive versions from registries when there is no lockfile. */
      resolveWithoutLockfile: z.boolean().default(true),
      /** Look for imports of direct npm dependencies to suggest removals. */
      detectUnused: z.boolean().default(true),
    })
    .prefault({}),
  sources: z
    .strictObject({
      advisories: z
        .strictObject({
          /** `auto` uses the offline database when present, else the network. */
          osv: z.enum(['auto', 'online', 'offline', 'off']).default('auto'),
          github: z.boolean().default(false),
          ecosystem: z.boolean().default(true),
          nvd: z.boolean().default(false),
        })
        .prefault({}),
      endOfLife: z.boolean().default(true),
      downloads: z.boolean().default(true),
      registry: z.enum(['all', 'direct', 'off']).default('all'),
      repository: z.enum(['all', 'direct', 'off']).default('direct'),
      /** Upper bound on repositories inspected per scan. */
      maxRepositories: z.number().int().min(0).default(100),
    })
    .prefault({}),
  registries: z
    .strictObject({
      npm: registry.prefault({}),
      pypi: registry.prefault({}),
      cargo: registry.prefault({}),
      maven: registry.prefault({}),
      nuget: registry.prefault({}),
    })
    .prefault({}),
  http: z
    .strictObject({
      offline: z.boolean().default(false),
      timeoutMs: z.number().int().positive().default(20_000),
      retries: z.number().int().min(0).max(10).default(3),
      /** Some providers ask for a contact address here; see docs/data-sources.md. */
      userAgent: z.string().optional(),
      cacheDir: z.string().optional(),
      cacheTtlHours: z.number().positive().default(24),
    })
    .prefault({}),
  health: HealthConfigSchema.prefault({}),
  rules: RulesSchema.prefault({}),
  exceptions: z.array(PolicyExceptionSchema).default([]),
});

/** Fully resolved configuration. */
export type Config = z.infer<typeof ConfigSchema>;
/** What users write: everything is optional. */
export type UserConfig = z.input<typeof ConfigSchema>;

/** The part of the configuration that is safe to accept over the network. */
export const PolicyDocumentSchema = ConfigSchema.pick({
  health: true,
  rules: true,
  exceptions: true,
});
export type PolicyDocument = z.infer<typeof PolicyDocumentSchema>;

/** Identity helper that gives `depcheck.config.ts` files type checking. */
export function defineConfig(config: UserConfig): UserConfig {
  return config;
}

export function parseConfig(input: unknown, origin = 'configuration'): Config {
  const result = ConfigSchema.safeParse(input ?? {});
  if (!result.success) {
    throw new DepCheckError(
      'CONFIG_INVALID',
      `Invalid ${origin}:\n${z.prettifyError(result.error)}`,
    );
  }
  return result.data;
}
