import { getEcosystem, maxVersion, type PublishedVersion } from '@depcheck/core';
import type { HealthInput } from './input.js';

export interface DatedRelease extends PublishedVersion {
  publishedAt: string;
}

/** Releases with a known date, oldest first. */
export function datedReleases(input: Pick<HealthInput, 'profile'>): DatedRelease[] {
  return (input.profile?.versions?.value ?? [])
    .filter((v): v is DatedRelease => v.publishedAt !== undefined)
    .sort((a, b) => (a.publishedAt < b.publishedAt ? -1 : a.publishedAt > b.publishedAt ? 1 : 0));
}

/** Newest usable release on the line that conventions call compatible. */
export function latestCompatible(input: HealthInput): string | null {
  const { versioning } = getEcosystem(input.ecosystem);
  const own = versioning.release(input.version);
  if (!own) return null;
  const candidates = (input.profile?.versions?.value ?? []).filter((v) => {
    if (v.yanked || versioning.isPrerelease(v.version)) return false;
    const release = versioning.release(v.version);
    return (
      release !== null &&
      release[0] === own[0] &&
      (own[0] !== 0 || (release[1] ?? 0) === (own[1] ?? 0)) &&
      versioning.compare(v.version, input.version) >= 0
    );
  });
  return maxVersion(
    versioning,
    candidates.map((v) => v.version),
  );
}
