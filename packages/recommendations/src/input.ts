import type {
  DependencyReport,
  Finding,
  HealthScore,
  PackageProfile,
  VersionRequirement,
  Vulnerability,
} from '@depcheck/core';
import type { DependencyGraph } from '@depcheck/graph';

export interface AnalysisInput {
  dependencies: readonly DependencyReport[];
  /** By `packageKey`. */
  profiles: ReadonlyMap<string, PackageProfile>;
  vulnerabilities: readonly Vulnerability[];
  findings: readonly Finding[];
  graph: DependencyGraph;
  now: Date;
}

/** Looks up what a published version requires. Null when it cannot be known. */
export type RequirementLookup = (
  ecosystem: string,
  name: string,
  version: string,
) => Promise<readonly VersionRequirement[] | null>;

export interface UnusedPackage {
  name: string;
  /** Directory of the manifest that declares it; empty for the root. */
  directory: string;
  filesSearched: number;
}

export interface AlternativeInfo {
  exists: boolean;
  health?: HealthScore;
}
