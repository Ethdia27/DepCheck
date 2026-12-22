import {
  daysBetween,
  type Evidence,
  findVersion,
  formatAge,
  getEcosystem,
  type HealthCategory,
  type HealthConfig,
  type Severity,
  severityRank,
  versionChange,
} from '@depcheck/core';
import { evidence, type HealthInput } from './input.js';
import { datedReleases } from './releases.js';

export interface SignalOutcome {
  /** Null means that data was expected but is missing. */
  score: number | null;
  explanation: string;
  evidence: Evidence[];
}

export interface SignalDefinition {
  id: string;
  category: HealthCategory;
  label: string;
  /** Relative weight inside the category. */
  weight: number;
  /** Returns undefined when the signal does not apply to this package. */
  evaluate(input: HealthInput, config: HealthConfig): SignalOutcome | undefined;
}

const missing = (explanation: string): SignalOutcome => ({
  score: null,
  explanation,
  evidence: [],
});
const clamp = (value: number, low = 0, high = 100): number => Math.min(high, Math.max(low, value));
/** Linear interpolation through sorted `[x, y]` points, flat outside of them. */
export function curve(x: number, points: readonly (readonly [number, number])[]): number {
  if (x <= points[0]![0]) return points[0]![1];
  for (let i = 1; i < points.length; i++) {
    const [x0, y0] = points[i - 1]!;
    const [x1, y1] = points[i]!;
    if (x <= x1) return y0 + ((x - x0) / (x1 - x0)) * (y1 - y0);
  }
  return points.at(-1)![1];
}

const SEVERITY_SCORE: Record<Severity, number> = {
  critical: 0,
  high: 20,
  medium: 50,
  low: 75,
  unknown: 50,
};

const knownVulnerabilities: SignalDefinition = {
  id: 'known-vulnerabilities',
  category: 'security',
  label: 'Known vulnerabilities',
  weight: 80,
  evaluate({ vulnerabilities, securityChecked, version }) {
    if (vulnerabilities.length === 0) {
      return securityChecked
        ? { score: 100, explanation: `No published advisory affects ${version}.`, evidence: [] }
        : missing('No advisory source could be reached for this package.');
    }
    const worst = [...vulnerabilities].sort(
      (a, b) => severityRank(b.severity) - severityRank(a.severity),
    )[0]!;
    const malicious = vulnerabilities.some((v) => v.malicious);
    const extra = Math.min(15, (vulnerabilities.length - 1) * 5);
    return {
      score: malicious ? 0 : clamp(SEVERITY_SCORE[worst.severity] - extra),
      explanation: malicious
        ? 'An advisory database lists this version as malicious.'
        : `${vulnerabilities.length} published ${vulnerabilities.length === 1 ? 'advisory affects' : 'advisories affect'} ${version}; the worst is ${worst.severity}.`,
      evidence: vulnerabilities.map((v) =>
        evidence(`${v.id}: ${v.summary}`, v.severity, v.sources[0]),
      ),
    };
  },
};

const installScript: SignalDefinition = {
  id: 'install-script',
  category: 'security',
  label: 'Install-time code execution',
  weight: 10,
  evaluate(input) {
    if (input.ecosystem !== 'npm') return undefined;
    const published = findVersion(input.profile, input.version);
    const runs = input.hasInstallScript || published?.hasInstallScript;
    if (runs === undefined) return missing('The registry entry for this version is unavailable.');
    return {
      score: runs ? 65 : 100,
      explanation: runs
        ? 'Runs a script during installation. Many legitimate packages do; it widens what a compromised release could do.'
        : 'Does not run scripts during installation.',
      evidence: [evidence('Has an install script', runs, input.profile?.versions?.provenance)],
    };
  },
};

const buildProvenance: SignalDefinition = {
  id: 'build-provenance',
  category: 'security',
  label: 'Build provenance',
  weight: 10,
  evaluate(input) {
    if (input.ecosystem !== 'npm' && input.ecosystem !== 'cargo') return undefined;
    const attested = findVersion(input.profile, input.version)?.hasAttestation;
    if (attested === undefined) return missing('Provenance information was not collected.');
    return {
      score: attested ? 100 : 70,
      explanation: attested
        ? 'Published from CI with verifiable provenance.'
        : 'Published without provenance, which is still common.',
      evidence: [
        evidence(
          'Has provenance or trusted publishing',
          attested,
          input.profile?.versions?.provenance,
        ),
      ],
    };
  },
};

const deprecation: SignalDefinition = {
  id: 'deprecation',
  category: 'maintenance',
  label: 'Deprecation status',
  weight: 30,
  evaluate(input) {
    const { profile, notices } = input;
    if (!profile?.versions && notices.length === 0)
      return missing('Registry metadata is unavailable.');
    const unmaintained = notices.find((n) => n.kind === 'unmaintained');
    if (unmaintained) {
      return {
        score: 0,
        explanation: `${unmaintained.id} reports the package as unmaintained.`,
        evidence: [evidence(unmaintained.summary, unmaintained.id, unmaintained.provenance)],
      };
    }
    if (profile?.deprecated) {
      return {
        score: 0,
        explanation: 'The maintainers deprecated the package.',
        evidence: [evidence(profile.deprecated.value, true, profile.deprecated.provenance)],
      };
    }
    const published = findVersion(profile, input.version);
    if (published?.deprecated && !published.yanked) {
      return {
        score: 40,
        explanation: 'This version is deprecated, but newer ones are not.',
        evidence: [evidence(published.deprecated, true, profile?.versions?.provenance)],
      };
    }
    return { score: 100, explanation: 'Not marked as deprecated or unmaintained.', evidence: [] };
  },
};

const releaseRecency: SignalDefinition = {
  id: 'release-recency',
  category: 'maintenance',
  label: 'Last release',
  weight: 25,
  evaluate(input, { thresholds }) {
    const last = datedReleases(input).at(-1);
    if (!last) return missing('Release dates are not available.');
    const age = daysBetween(last.publishedAt, input.now);
    const { freshReleaseDays: fresh, staleReleaseDays: stale } = thresholds;
    let score = curve(age, [
      [fresh, 100],
      [Math.max(stale, fresh + 1), 25],
    ]);
    let explanation = `The latest release is ${formatAge(age)} old.`;
    const activity = input.profile?.activity?.value;
    if (score < 60 && activity && !activity.archived && activity.commits > 0) {
      score = 60;
      explanation +=
        ' The repository is still active, so a quiet release history may just mean a stable package.';
    }
    return {
      score,
      explanation,
      evidence: [
        evidence(
          `${last.version} was published`,
          last.publishedAt,
          input.profile?.versions?.provenance,
        ),
      ],
    };
  },
};

const repositoryActivity: SignalDefinition = {
  id: 'repository-activity',
  category: 'maintenance',
  label: 'Repository activity',
  weight: 20,
  evaluate(input) {
    const activity = input.profile?.activity;
    if (!activity) return missing('Repository activity was not collected.');
    const { archived, commits, activeContributors, windowDays, pullRequestsMerged, capped } =
      activity.value;
    if (archived) {
      return {
        score: 0,
        explanation: 'The source repository is archived and accepts no changes.',
        evidence: [evidence('Repository is archived', true, activity.provenance)],
      };
    }
    return {
      // Silence is a weak signal, so an idle repository keeps a third of the points.
      score: curve(commits, [
        [0, 35],
        [1, 60],
        [10, 90],
        [30, 100],
      ]),
      explanation:
        commits === 0
          ? `No commits in ${windowDays} days. Small, finished packages often look like this.`
          : `${commits}${capped ? '+' : ''} commits by ${activeContributors} people in ${windowDays} days.`,
      evidence: [
        evidence('Commits in the window', commits, activity.provenance),
        evidence('Active contributors', activeContributors, activity.provenance),
        evidence('Merged pull requests', pullRequestsMerged, activity.provenance),
      ],
    };
  },
};

const maintainers: SignalDefinition = {
  id: 'maintainers',
  category: 'maintenance',
  label: 'Number of maintainers',
  weight: 15,
  evaluate(input) {
    if (
      input.profile?.gaps.some((g) => g.field === 'maintainers' && g.reason === 'not-supported')
    ) {
      return undefined;
    }
    const people = input.profile?.maintainers;
    if (!people) return missing('The registry did not provide a list of maintainers.');
    const count = people.value.length;
    return {
      score:
        count === 0
          ? 40
          : curve(count, [
              [1, 60],
              [2, 85],
              [3, 100],
            ]),
      explanation:
        count === 1
          ? 'One account can publish releases, so continuity depends on one person.'
          : `${count} accounts can publish releases.`,
      evidence: [evidence('Registry maintainers', count, people.provenance)],
    };
  },
};

const issueHandling: SignalDefinition = {
  id: 'issue-handling',
  category: 'maintenance',
  label: 'Issue and pull request handling',
  weight: 10,
  evaluate(input) {
    const activity = input.profile?.activity;
    if (!activity) return missing('Repository activity was not collected.');
    const { issuesOpened, issuesClosed, pullRequestsOpened, pullRequestsMerged, windowDays } =
      activity.value;
    const incoming = issuesOpened + pullRequestsOpened;
    // Ratios of a handful of events say nothing.
    if (incoming < 5) return undefined;
    const ratio = (issuesClosed + pullRequestsMerged) / incoming;
    return {
      score: curve(ratio, [
        [0, 20],
        [0.5, 75],
        [0.9, 100],
      ]),
      explanation: `${issuesClosed + pullRequestsMerged} issues and pull requests were completed while ${incoming} were opened in ${windowDays} days.`,
      evidence: [
        evidence(
          'Issues opened / closed',
          `${issuesOpened} / ${issuesClosed}`,
          activity.provenance,
        ),
        evidence(
          'Pull requests opened / merged',
          `${pullRequestsOpened} / ${pullRequestsMerged}`,
          activity.provenance,
        ),
      ],
    };
  },
};

const supportWindow: SignalDefinition = {
  id: 'support-window',
  category: 'maintenance',
  label: 'Support window',
  weight: 30,
  evaluate({ endOfLife, now }) {
    if (!endOfLife) return undefined;
    const { product, cycle, endsAt, ended, provenance } = endOfLife;
    const remaining = endsAt ? daysBetween(now, endsAt) : 0;
    return {
      score: ended
        ? 0
        : curve(remaining, [
            [0, 30],
            [180, 60],
            [365, 100],
          ]),
      explanation: ended
        ? `Support for ${product} ${cycle} has ended${endsAt ? ` on ${endsAt}` : ''}.`
        : `${product} ${cycle} is supported until ${endsAt}.`,
      evidence: [evidence(`${product} ${cycle} end of life`, endsAt ?? 'ended', provenance)],
    };
  },
};

const releaseConsistency: SignalDefinition = {
  id: 'release-consistency',
  category: 'reliability',
  label: 'Release consistency',
  weight: 25,
  evaluate(input) {
    const releases = datedReleases(input).slice(-20);
    if (releases.length === 0) return missing('Release dates are not available.');
    if (releases.length < 5) return undefined;
    const gaps = releases
      .slice(1)
      .map((r, i) => daysBetween(releases[i]!.publishedAt, r.publishedAt));
    const mean = gaps.reduce((a, b) => a + b, 0) / gaps.length;
    const deviation = Math.sqrt(gaps.reduce((a, g) => a + (g - mean) ** 2, 0) / gaps.length);
    const variation = mean === 0 ? 0 : deviation / mean;
    return {
      score: curve(variation, [
        [1, 100],
        [2, 80],
        [4, 50],
      ]),
      explanation: `The last ${releases.length} releases came ${formatAge(mean)} apart on average${variation > 2 ? ', in irregular bursts' : ''}.`,
      evidence: [
        evidence(
          'Average days between releases',
          Math.round(mean * 10) / 10,
          input.profile?.versions?.provenance,
        ),
        evidence('Coefficient of variation', Math.round(variation * 100) / 100),
      ],
    };
  },
};

const versionMaturity: SignalDefinition = {
  id: 'version-maturity',
  category: 'reliability',
  label: 'Version maturity',
  weight: 25,
  evaluate({ ecosystem, version }) {
    const { versioning } = getEcosystem(ecosystem);
    const release = versioning.release(version);
    if (!release) return missing('The version does not follow the conventions of its ecosystem.');
    const prerelease = versioning.isPrerelease(version);
    return {
      score: prerelease ? 35 : release[0] === 0 ? 70 : 100,
      explanation: prerelease
        ? 'A prerelease is installed.'
        : release[0] === 0
          ? 'The package has not declared a stable 1.0 interface.'
          : 'A stable release is installed.',
      evidence: [evidence('Installed version', version)],
    };
  },
};

const withdrawn: SignalDefinition = {
  id: 'withdrawn-release',
  category: 'reliability',
  label: 'Withdrawn release',
  weight: 25,
  evaluate(input) {
    if (!input.profile?.versions) return missing('Registry metadata is unavailable.');
    const published = findVersion(input.profile, input.version);
    if (!published) {
      return input.source.type === 'registry'
        ? missing('The registry does not list the installed version.')
        : undefined;
    }
    return {
      score: published.yanked ? 0 : 100,
      explanation: published.yanked
        ? `This version was withdrawn from the registry${published.deprecated ? `: ${published.deprecated}` : '.'}`
        : 'The version is available from the registry.',
      evidence: [
        evidence('Withdrawn', published.yanked === true, input.profile.versions.provenance),
      ],
    };
  },
};

const trackRecord: SignalDefinition = {
  id: 'track-record',
  category: 'reliability',
  label: 'Track record',
  weight: 25,
  evaluate(input) {
    const releases = datedReleases(input);
    if (releases.length === 0) return missing('Release dates are not available.');
    const age = daysBetween(releases[0]!.publishedAt, input.now);
    const byAge = curve(age, [
      [0, 20],
      [90, 40],
      [365, 75],
      [1095, 100],
    ]);
    const byCount = curve(releases.length, [
      [1, 50],
      [5, 80],
      [15, 100],
    ]);
    return {
      score: byAge * 0.7 + byCount * 0.3,
      explanation: `${releases.length} releases over ${formatAge(age)}.`,
      evidence: [
        evidence('First release', releases[0]!.publishedAt, input.profile?.versions?.provenance),
        evidence('Number of releases', releases.length, input.profile?.versions?.provenance),
      ],
    };
  },
};

const freshness: SignalDefinition = {
  id: 'freshness',
  category: 'compatibility',
  label: 'Distance to latest version',
  weight: 50,
  evaluate(input) {
    const latest = input.profile?.latest;
    if (!latest) return missing('The latest version is unknown.');
    const { versioning } = getEcosystem(input.ecosystem);
    if (versioning.compare(input.version, latest.value) >= 0) {
      return {
        score: 100,
        explanation: 'The latest version is installed.',
        evidence: [evidence('Latest version', latest.value, latest.provenance)],
      };
    }
    const change = versionChange(versioning, input.version, latest.value);
    const majors =
      (versioning.release(latest.value)?.[0] ?? 0) - (versioning.release(input.version)?.[0] ?? 0);
    const score =
      change === 'major'
        ? curve(majors, [
            [1, 55],
            [2, 35],
            [4, 15],
          ])
        : { none: 100, prerelease: 95, patch: 92, minor: 80 }[change];
    return {
      score,
      explanation: `${latest.value} is available, a ${change} update from ${input.version}.`,
      evidence: [evidence('Latest version', latest.value, latest.provenance)],
    };
  },
};

const conflictFree: SignalDefinition = {
  id: 'conflicts',
  category: 'compatibility',
  label: 'Version conflicts',
  weight: 30,
  evaluate({ conflicts }) {
    const hard = conflicts.filter((c) => c.type !== 'duplicate-majors');
    const score = hard.length > 0 ? 30 : conflicts.length > 0 ? 75 : 100;
    return {
      score,
      explanation:
        conflicts.length === 0
          ? 'Satisfies every recorded requirement in this project.'
          : `Conflicts found: ${conflicts.map((c) => c.message).join('; ')}.`,
      evidence: conflicts.map((c) => evidence(c.message)),
    };
  },
};

const footprint: SignalDefinition = {
  id: 'footprint',
  category: 'compatibility',
  label: 'Transitive footprint',
  weight: 20,
  evaluate({ dependencyCount }) {
    return {
      score: curve(dependencyCount, [
        [5, 100],
        [50, 75],
        [200, 45],
        [600, 20],
      ]),
      explanation:
        dependencyCount === 0
          ? 'Brings in no other packages.'
          : `Brings in ${dependencyCount} other package${dependencyCount === 1 ? '' : 's'}.`,
      evidence: [evidence('Transitive dependencies in this project', dependencyCount)],
    };
  },
};

const LICENSE_SCORE = {
  'public-domain': 100,
  permissive: 100,
  'weak-copyleft': 80,
  'strong-copyleft': 40,
  'network-copyleft': 25,
  'source-available': 25,
  proprietary: 20,
} as const;

const licenseTerms: SignalDefinition = {
  id: 'license-terms',
  category: 'license',
  label: 'Licence terms',
  weight: 100,
  evaluate({ license, profile }) {
    const provenance = profile?.license?.provenance ?? profile?.versions?.provenance;
    if (license.category !== 'unknown') {
      return {
        score: LICENSE_SCORE[license.category],
        explanation: `${license.expression ?? license.declared} is classified as ${license.category.replace('-', ' ')}. This is a summary of common obligations and not legal advice.`,
        evidence: [
          evidence('Declared licence', license.declared, provenance),
          ...(license.normalized ? [evidence('Interpreted as', license.expression)] : []),
        ],
      };
    }
    if (license.declared) {
      return missing(
        `The declared licence "${license.declared.slice(0, 80)}" is not a known SPDX licence.`,
      );
    }
    const collected =
      profile?.versions &&
      !profile.gaps.some((g) => g.field === 'license' && g.reason !== 'not-provided');
    return collected
      ? {
          score: 20,
          explanation: 'The package declares no licence. Without one, default copyright applies.',
          evidence: [evidence('Declared licence', null, provenance)],
        }
      : missing('Licence information was not collected.');
  },
};

const adoption: SignalDefinition = {
  id: 'adoption',
  category: 'ecosystem',
  label: 'Adoption',
  weight: 35,
  evaluate(input) {
    if (input.profile?.gaps.some((g) => g.field === 'downloads' && g.reason === 'not-supported')) {
      return undefined;
    }
    const downloads = input.profile?.downloads;
    if (!downloads) return missing('Download numbers were not collected.');
    const { recent, periodDays } = downloads.value;
    return {
      // Niche packages are legitimate, so the scale bottoms out at a neutral 50.
      score: curve(Math.log10(Math.max(1, recent)), [
        [2, 50],
        [4, 75],
        [6, 100],
      ]),
      explanation: `${recent.toLocaleString('en-US')} downloads in ${periodDays} days. Low numbers alone do not make a package unsafe.`,
      evidence: [evidence(`Downloads in ${periodDays} days`, recent, downloads.provenance)],
    };
  },
};

const downloadTrend: SignalDefinition = {
  id: 'download-trend',
  category: 'ecosystem',
  label: 'Download trend',
  weight: 15,
  evaluate(input) {
    const downloads = input.profile?.downloads;
    if (downloads?.value.trend === undefined || downloads.value.recent < 1000) return undefined;
    const { trend } = downloads.value;
    return {
      score: curve(trend, [
        [-0.6, 40],
        [-0.1, 100],
      ]),
      explanation: `Downloads ${trend >= 0 ? 'grew' : 'fell'} by ${Math.abs(Math.round(trend * 100))}% against the previous period.`,
      evidence: [
        evidence('Relative change', Math.round(trend * 1000) / 1000, downloads.provenance),
      ],
    };
  },
};

const sourceAvailable: SignalDefinition = {
  id: 'source-repository',
  category: 'ecosystem',
  label: 'Source repository',
  weight: 30,
  evaluate(input) {
    const { profile } = input;
    if (profile?.repository) {
      return {
        score: 100,
        explanation: 'Links to a public source repository.',
        evidence: [evidence('Repository', profile.repository.value, profile.repository.provenance)],
      };
    }
    const gap = profile?.gaps.find((g) => g.field === 'repository');
    if (!profile?.versions || (gap && gap.reason !== 'not-provided')) {
      return missing('Repository information was not collected.');
    }
    return {
      score: 40,
      explanation:
        'Links to no source repository on a known forge, which makes releases harder to review.',
      evidence: [evidence('Repository', null, profile.versions.provenance)],
    };
  },
};

const community: SignalDefinition = {
  id: 'community',
  category: 'ecosystem',
  label: 'Community',
  weight: 20,
  evaluate(input) {
    const activity = input.profile?.activity;
    if (!activity) return missing('Repository activity was not collected.');
    const { stars, forks } = activity.value;
    return {
      score: curve(Math.log10(Math.max(1, stars)), [
        [0, 50],
        [2, 75],
        [3.5, 100],
      ]),
      explanation: `${stars.toLocaleString('en-US')} stars and ${forks.toLocaleString('en-US')} forks.`,
      evidence: [
        evidence('Stars', stars, activity.provenance),
        evidence('Forks', forks, activity.provenance),
      ],
    };
  },
};

const signals: SignalDefinition[] = [
  knownVulnerabilities,
  installScript,
  buildProvenance,
  deprecation,
  releaseRecency,
  repositoryActivity,
  maintainers,
  issueHandling,
  supportWindow,
  releaseConsistency,
  versionMaturity,
  withdrawn,
  trackRecord,
  freshness,
  conflictFree,
  footprint,
  licenseTerms,
  adoption,
  downloadTrend,
  sourceAvailable,
  community,
];

/** Adds an organisation-specific signal, or replaces one with the same id. */
export function registerSignal(signal: SignalDefinition): void {
  const index = signals.findIndex((s) => s.id === signal.id);
  if (index === -1) signals.push(signal);
  else signals[index] = signal;
}

export function listSignals(): readonly SignalDefinition[] {
  return signals;
}
