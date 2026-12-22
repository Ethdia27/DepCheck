import { daysBetween, type Evidence, formatAge, getEcosystem, type Severity } from '@depcheck/core';
import { evidence, type HealthInput } from './input.js';
import { imitatedPackage } from './popular.js';
import { datedReleases } from './releases.js';

export interface SuspiciousSignal {
  id: string;
  severity: Severity;
  title: string;
  description: string;
  evidence: Evidence[];
}

/**
 * Release anomalies matter while a release is young. After half a year without
 * an advisory, a change of publisher is history and not a warning.
 */
const RELEVANT_DAYS = 180;

/**
 * Looks for patterns seen in past supply-chain attacks. Every pattern also has
 * innocent explanations, so results are phrased as questions for a reviewer.
 */
export function findSuspiciousSignals(input: HealthInput): SuspiciousSignal[] {
  const found: SuspiciousSignal[] = [];
  const provenance = input.profile?.versions?.provenance;
  const releases = datedReleases(input);
  const position = releases.findIndex((r) => r.version === input.version);
  const release = releases[position];

  if (release) {
    const age = daysBetween(release.publishedAt, input.now);
    // Other lines may be patched in parallel; compare with what came before in time.
    const earlier = releases.slice(0, position);
    const previous = earlier.at(-1);
    if (age <= RELEVANT_DAYS && previous) {
      const recent = earlier.slice(-5);
      if (release.hasInstallScript && recent.every((r) => r.hasInstallScript === false)) {
        found.push({
          id: 'new-install-script',
          severity: 'medium',
          title: 'Install script appeared in this release',
          description: `The ${recent.length} releases before ${input.version} ran no install script. Check what the new script does.`,
          evidence: [
            evidence(`${input.version} has an install script`, true, provenance),
            evidence(`${previous.version} has an install script`, false, provenance),
          ],
        });
      }
      const publishers = new Set(earlier.flatMap((r) => r.publisher ?? []));
      if (
        release.publisher &&
        earlier.length >= 5 &&
        publishers.size > 0 &&
        !publishers.has(release.publisher)
      ) {
        found.push({
          id: 'new-publisher',
          severity: 'low',
          title: 'Published by an account that had not released this package before',
          description:
            'New maintainers are normal. Confirm the handover if you rely on this package heavily.',
          evidence: [
            evidence('Publisher of this version', release.publisher, provenance),
            evidence('Earlier publishers', [...publishers].slice(0, 10).join(', '), provenance),
          ],
        });
      }
      const attested = recent.filter((r) => r.hasAttestation).length;
      if (release.hasAttestation === false && attested >= 3 && attested === recent.length) {
        found.push({
          id: 'lost-provenance',
          severity: 'medium',
          title: 'Published without the provenance that earlier releases had',
          description:
            'Previous releases came from CI. This one may have been published by hand, or with a stolen token.',
          evidence: [
            evidence(`${input.version} has provenance`, false, provenance),
            evidence('Preceding releases with provenance', attested, provenance),
          ],
        });
      }
      const gap = daysBetween(previous.publishedAt, release.publishedAt);
      if (gap > 730) {
        found.push({
          id: 'revived-package',
          severity: 'low',
          title: `First release after ${formatAge(gap)} of silence`,
          description:
            'Dormant packages are attractive takeover targets. A maintainer returning looks the same.',
          evidence: [
            evidence(`${previous.version} was published`, previous.publishedAt, provenance),
            evidence(`${input.version} was published`, release.publishedAt, provenance),
          ],
        });
      }
      const burst = releases.filter(
        (r) => Math.abs(daysBetween(r.publishedAt, release.publishedAt)) <= 0.5,
      ).length;
      if (burst >= 15) {
        found.push({
          id: 'release-burst',
          severity: 'low',
          title: `${burst} releases within a day`,
          description: 'Often an automation mishap, sometimes a sign of an account being abused.',
          evidence: [evidence('Releases within 24 hours', burst, provenance)],
        });
      }
    }
    if (age < 3) {
      found.push({
        id: 'very-recent-release',
        severity: 'low',
        title: `Released ${age < 1 ? 'less than a day' : formatAge(age)} ago`,
        description:
          'Most malicious releases are found within days. Waiting a little lets others find problems first.',
        evidence: [evidence(`${input.version} was published`, release.publishedAt, provenance)],
      });
    }
    const { versioning } = getEcosystem(input.ecosystem);
    const majors = earlier.flatMap((r) => versioning.release(r.version)?.[0] ?? []);
    const major = versioning.release(input.version)?.[0] ?? 0;
    const highest = Math.max(0, ...majors);
    // Dependency confusion relies on a public version outranking private ones.
    if (
      age <= RELEVANT_DAYS &&
      majors.length > 0 &&
      major >= 90 &&
      major < 1900 &&
      major > highest + 10
    ) {
      found.push({
        id: 'version-jump',
        severity: 'medium',
        title: `Major version jumped from ${highest} to ${major}`,
        description:
          'Inflated versions are used to outrank internal packages of the same name (dependency confusion).',
        evidence: [
          evidence('Highest earlier major version', highest, provenance),
          evidence('Installed major version', major),
        ],
      });
    }
  }

  const imitated = imitatedPackage(input.ecosystem, input.name);
  const downloads = input.profile?.downloads?.value;
  const established =
    (downloads && downloads.recent / downloads.periodDays > 1000) ||
    (releases.length >= 10 && daysBetween(releases[0]!.publishedAt, input.now) > 1095);
  if (imitated && input.profile?.versions && !established) {
    found.push({
      id: 'similar-name',
      severity: 'medium',
      title: `Name is very close to the popular package "${imitated}"`,
      description: `Make sure that ${input.name} is what you meant to install and not ${imitated}.`,
      evidence: [
        evidence('Similar popular package', imitated),
        ...(downloads
          ? [
              evidence(
                `Downloads in ${downloads.periodDays} days`,
                downloads.recent,
                input.profile.downloads!.provenance,
              ),
            ]
          : [evidence('Published releases', releases.length, provenance)]),
      ],
    });
  }
  return found;
}
