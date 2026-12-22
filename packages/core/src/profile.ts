import type { DataGap, Sourced } from './evidence.js';
import type { DependencyScope } from './snapshot.js';

/** Normalised registry view of one published version. */
export interface PublishedVersion {
  version: string;
  publishedAt?: string;
  /** Deprecation or yank message; empty string when flagged without a reason. */
  deprecated?: string;
  yanked?: boolean;
  license?: string;
  hasInstallScript?: boolean;
  publisher?: string;
  /** Build provenance or trusted-publishing attestation is attached. */
  hasAttestation?: boolean;
  dependencyCount?: number;
}

export interface VersionRequirement {
  name: string;
  range: string;
  scope: DependencyScope;
  optional?: boolean;
}

export interface DownloadStats {
  /** Downloads in the most recent complete period. */
  recent: number;
  periodDays: number;
  /** Relative change against the preceding period of equal length, e.g. -0.2. */
  trend?: number;
}

export interface RepositoryActivity {
  url: string;
  archived: boolean;
  stars: number;
  forks: number;
  lastCommitAt?: string;
  /** Activity inside the observation window. `null` means not collected. */
  windowDays: number;
  commits: number | null;
  /** True when `commits` hit the page limit and is a lower bound. */
  commitsCapped: boolean;
  activeContributors: number | null;
  issuesOpened: number | null;
  issuesClosed: number | null;
  pullRequestsOpened: number | null;
  pullRequestsMerged: number | null;
  openIssues: number | null;
  openPullRequests: number | null;
}

/**
 * Everything known about a package. Each field carries its own provenance;
 * anything missing is explained by an entry in `gaps`.
 */
export interface PackageProfile {
  ecosystem: string;
  name: string;
  description?: string;
  versions?: Sourced<PublishedVersion[]>;
  latest?: Sourced<string>;
  license?: Sourced<string>;
  maintainers?: Sourced<string[]>;
  repository?: Sourced<string>;
  /** Whole-package deprecation or archival notice from the registry. */
  deprecated?: Sourced<string>;
  downloads?: Sourced<DownloadStats>;
  activity?: Sourced<RepositoryActivity>;
  gaps: DataGap[];
}

export function findVersion(
  profile: PackageProfile | undefined,
  version: string,
): PublishedVersion | undefined {
  return profile?.versions?.value.find((v) => v.version === version);
}
