import {
  daysBetween,
  type Finding,
  findVersion,
  formatAge,
  getEcosystem,
  type HealthConfig,
  versionChange,
} from '@depcheck/core';
import { evidence, type HealthInput } from './input.js';
import { datedReleases } from './releases.js';
import { findSuspiciousSignals } from './suspicious.js';

/** Turns the profile of one dependency into reviewable findings. */
export function findIssues(input: HealthInput, config: HealthConfig): Finding[] {
  const findings: Finding[] = [];
  const { profile, version, key } = input;
  const label = `${input.name}@${version}`;
  const add = (finding: Omit<Finding, 'id' | 'dependency'>) => {
    findings.push({
      id: [finding.type, key, finding.subject].filter(Boolean).join('|'),
      dependency: key,
      ...finding,
    });
  };

  for (const v of input.vulnerabilities) {
    add({
      type: v.malicious ? 'malicious' : 'vulnerability',
      basis: 'verified',
      severity: v.severity,
      subject: v.id,
      title: v.malicious
        ? `${label} is reported as malicious (${v.id})`
        : `${v.id} affects ${label}`,
      description: v.summary,
      evidence: v.sources.map((s) =>
        evidence(`Affected versions: ${v.affectedRanges.join(' or ') || version}`, v.id, s),
      ),
    });
  }

  const published = findVersion(profile, version);
  if (profile?.deprecated) {
    add({
      type: 'deprecated',
      basis: 'verified',
      severity: 'medium',
      title: `${input.name} is deprecated`,
      description: profile.deprecated.value,
      evidence: [evidence(profile.deprecated.value, true, profile.deprecated.provenance)],
    });
  } else if (published?.deprecated && !published.yanked) {
    add({
      type: 'deprecated',
      basis: 'verified',
      severity: 'low',
      title: `${label} is deprecated`,
      description: published.deprecated,
      evidence: [evidence(published.deprecated, true, profile?.versions?.provenance)],
    });
  }
  if (published?.yanked) {
    add({
      type: 'yanked',
      basis: 'verified',
      severity: 'medium',
      title: `${label} was withdrawn from the registry`,
      description: published.deprecated || 'The registry gives no reason.',
      evidence: [evidence('Withdrawn', true, profile?.versions?.provenance)],
    });
  }

  for (const notice of input.notices.filter((n) => n.kind === 'unmaintained')) {
    add({
      type: 'unmaintained',
      basis: 'verified',
      severity: 'medium',
      subject: notice.id,
      title: `${input.name} is unmaintained (${notice.id})`,
      description: notice.summary,
      evidence: [evidence(notice.summary, notice.id, notice.provenance)],
    });
  }
  const activity = profile?.activity;
  if (activity?.value.archived) {
    add({
      type: 'unmaintained',
      basis: 'verified',
      severity: 'medium',
      subject: 'archived',
      title: `The repository of ${input.name} is archived`,
      description:
        'Archived repositories are read-only: issues, fixes and releases can no longer be made there.',
      evidence: [evidence('Repository is archived', activity.value.url, activity.provenance)],
    });
  } else {
    const last = datedReleases(input).at(-1);
    const age = last ? daysBetween(last.publishedAt, input.now) : 0;
    const quiet = !activity || activity.value.commits === 0;
    if (last && age > config.thresholds.staleReleaseDays && quiet) {
      add({
        type: 'inactive',
        basis: 'heuristic',
        severity: 'low',
        title: `${input.name} has had no release for ${formatAge(age)}`,
        description:
          'The project may be abandoned, or simply finished. Check whether open issues are still answered before relying on it for something critical.',
        evidence: [
          evidence(
            `${last.version} was published`,
            last.publishedAt,
            profile?.versions?.provenance,
          ),
          ...(activity
            ? [
                evidence(
                  `Commits in ${activity.value.windowDays} days`,
                  activity.value.commits,
                  activity.provenance,
                ),
              ]
            : [evidence('Repository activity was not collected')]),
        ],
      });
    }
  }

  if (input.endOfLife) {
    const { product, cycle, endsAt, ended, provenance } = input.endOfLife;
    const remaining = endsAt ? daysBetween(input.now, endsAt) : 0;
    if (ended || remaining <= 180) {
      add({
        type: 'end-of-life',
        basis: 'verified',
        severity: ended ? 'medium' : 'low',
        subject: `${product} ${cycle}`,
        title: ended
          ? `${product} ${cycle} is no longer supported`
          : `${product} ${cycle} reaches end of life on ${endsAt}`,
        description: ended
          ? 'This release line gets no further fixes, including security fixes.'
          : `Support ends in ${formatAge(remaining)}. Plan the upgrade before then.`,
        evidence: [evidence('End of life', endsAt ?? 'reached', provenance)],
      });
    }
  }

  const latest = profile?.latest;
  const { versioning } = getEcosystem(input.ecosystem);
  if (latest && versioning.compare(version, latest.value) < 0) {
    const change = versionChange(versioning, version, latest.value);
    add({
      type: 'outdated',
      basis: 'verified',
      severity: 'low',
      subject: change,
      title: `${label} is behind ${latest.value}`,
      description: `A ${change} update is available.`,
      evidence: [evidence('Latest version', latest.value, latest.provenance)],
    });
  }

  const { license } = input;
  const licenseProvenance = profile?.license?.provenance ?? profile?.versions?.provenance;
  if (
    ['strong-copyleft', 'network-copyleft', 'source-available', 'proprietary'].includes(
      license.category,
    )
  ) {
    add({
      type: 'license',
      basis: 'verified',
      severity: 'medium',
      subject: license.expression ?? license.declared ?? undefined,
      title: `${label} uses a ${license.category.replace('-', ' ')} licence`,
      description: `${license.expression ?? license.declared} places conditions on use or distribution. Whether they matter depends on how you ship; this is not legal advice.`,
      evidence: [evidence('Declared licence', license.declared, licenseProvenance)],
    });
  } else if (
    license.category === 'unknown' &&
    profile?.versions &&
    !profile.gaps.some((g) => g.field === 'license' && g.reason !== 'not-provided')
  ) {
    add({
      type: 'license',
      basis: 'verified',
      severity: 'low',
      subject: 'unknown',
      title: license.declared
        ? `${label} has an unrecognised licence`
        : `${label} declares no licence`,
      description: license.declared
        ? `"${license.declared.slice(0, 200)}" is not an SPDX licence. Read the terms to find out what applies.`
        : 'Without a licence, default copyright law applies and use may not be permitted.',
      evidence: [
        evidence('Declared licence', license.declared?.slice(0, 200) ?? null, licenseProvenance),
      ],
    });
  }

  for (const conflict of input.conflicts) {
    add({
      type: 'conflict',
      basis: 'verified',
      severity: conflict.type === 'duplicate-majors' ? 'low' : 'medium',
      subject: `${conflict.type}:${conflict.message}`,
      title:
        conflict.type === 'duplicate-majors'
          ? `Several major versions of ${input.name} are installed`
          : `${label} does not meet a requirement`,
      description: `${label} ${conflict.type === 'duplicate-majors' ? conflict.message : `was selected although a dependent ${conflict.message}`}.`,
      evidence: [evidence(conflict.message)],
    });
  }

  for (const signal of findSuspiciousSignals(input)) {
    add({
      type: 'suspicious-release',
      basis: 'heuristic',
      severity: signal.severity,
      subject: signal.id,
      title: `${label}: ${signal.title}`,
      description: signal.description,
      evidence: signal.evidence,
    });
  }

  if (input.hasInstallScript ?? published?.hasInstallScript) {
    add({
      type: 'install-script',
      basis: 'verified',
      severity: 'low',
      title: `${label} runs a script when installed`,
      description:
        'Common for packages with native code. Package managers can block or allow-list such scripts.',
      evidence: [evidence('Has an install script', true, profile?.versions?.provenance)],
    });
  }
  if (input.source.type === 'git' || input.source.type === 'url') {
    add({
      type: 'non-registry-source',
      basis: 'verified',
      severity: 'low',
      title: `${label} is installed from ${input.source.type === 'git' ? 'a Git repository' : 'a URL'}`,
      description:
        'It bypasses the registry, so advisories, integrity guarantees and metadata may not apply to it.',
      evidence: [evidence('Source', input.source.url ?? null)],
    });
  }
  return findings;
}
