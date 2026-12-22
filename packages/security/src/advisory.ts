import type { Interval, PackageVersionRef, Provenance, Severity } from '@depcheck/core';

/** One contiguous span of affected versions. */
export interface AffectedInterval extends Interval {
  /** `upper` is a release that contains the fix, not just the end of the data. */
  fixed: boolean;
}

/**
 * An advisory as it applies to a single package, normalised across sources.
 * Whether a version is affected is always decided by `isAffected`, never by
 * the source's say-so.
 */
export interface Advisory {
  id: string;
  aliases: string[];
  summary: string;
  details?: string;
  severity: Severity;
  cvss?: { score: number; vector: string; version: string };
  cwes: string[];
  malicious: boolean;
  /** RustSec publishes maintenance notices next to vulnerabilities. */
  informational?: string;
  publishedAt?: string;
  modifiedAt?: string;
  references: string[];
  intervals: AffectedInterval[];
  /** Explicitly enumerated affected versions. */
  versions: string[];
  provenance: Provenance;
}

export interface SourceFailure {
  source: string;
  message: string;
  /** Package keys that could not be checked. */
  packages: string[];
}

export interface AdvisoryQueryResult {
  /** Candidates by `versionKey`. */
  advisories: Map<string, Advisory[]>;
  failures: SourceFailure[];
}

export interface AdvisorySource {
  readonly source: string;
  supports(ecosystem: string): boolean;
  /** Must not reject for provider errors; report them as `failures`. */
  query(packages: readonly PackageVersionRef[]): Promise<AdvisoryQueryResult>;
}
