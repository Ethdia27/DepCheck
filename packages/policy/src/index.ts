import {
  atLeast,
  type DependencyReport,
  daysBetween,
  type Finding,
  formatAge,
  getEcosystem,
  hasEcosystem,
  licenseSatisfies,
  type PolicyDocument,
  type PolicyException,
  type PolicyResult,
  type PolicyViolation,
  type RulesConfig,
  type Vulnerability,
  wildcardMatch,
} from '@depcheck/core';

export interface PolicyInput {
  dependencies: readonly DependencyReport[];
  vulnerabilities: readonly Vulnerability[];
  findings: readonly Finding[];
  now: Date;
}

export type RuleName = keyof RulesConfig;

interface Candidate extends PolicyViolation {
  rule: RuleName;
  dependency: string;
  /** Advisory ids an exception may name. */
  advisories?: string[];
}

type Level = 'error' | 'warn' | 'info' | 'off';
const CHANGE_RANK = { none: 0, unknown: 0, prerelease: 1, patch: 1, minor: 2, major: 3 } as const;

/** Applies organisation rules to a finished analysis. Pure and synchronous. */
export function evaluatePolicy(
  input: PolicyInput,
  policy: Pick<PolicyDocument, 'rules' | 'exceptions'>,
): PolicyResult {
  const candidates = collect(input, policy.rules);
  const byKey = new Map(input.dependencies.map((d) => [d.key, d]));
  const matched = new Set<PolicyException>();
  const notices: string[] = [];
  const active = policy.exceptions.filter((e) => {
    // Valid through the whole expiry day.
    if (e.expires && input.now.getTime() >= Date.parse(e.expires) + 86_400_000) {
      notices.push(`The exception for ${describe(e)} expired on ${e.expires} and was not applied.`);
      return false;
    }
    return true;
  });

  const violations: PolicyViolation[] = [];
  const suppressed: PolicyResult['suppressed'] = [];
  for (const { advisories, ...violation } of candidates) {
    const dependency = byKey.get(violation.dependency);
    const exception = active.find((e) => applies(e, violation.rule, dependency, advisories ?? []));
    if (exception) {
      matched.add(exception);
      suppressed.push({
        ...violation,
        reason: exception.reason,
        ...(exception.expires ? { expires: exception.expires } : {}),
      });
    } else violations.push(violation);
  }
  for (const e of active) {
    if (!matched.has(e))
      notices.push(`The exception for ${describe(e)} matched nothing and can be removed.`);
  }
  const rank = { error: 0, warn: 1, info: 2 };
  violations.sort((a, b) => rank[a.level] - rank[b.level]);
  return {
    status: violations.some((v) => v.level === 'error')
      ? 'fail'
      : violations.some((v) => v.level === 'warn')
        ? 'warn'
        : 'pass',
    violations,
    suppressed,
    notices,
  };
}

const describe = (e: PolicyException): string =>
  [e.package, e.advisory].filter(Boolean).join(' / ');

export interface PackagePattern {
  ecosystem?: string;
  name: string;
  range?: string;
}

/** Parses `lodash`, `npm:@acme/*`, `maven:g:a@[1,2)` or `lodash@<4.17.21`. */
export function parsePackagePattern(text: string): PackagePattern {
  const colon = text.indexOf(':');
  const prefix = text.slice(0, colon);
  const ecosystem = colon > 0 && hasEcosystem(prefix) ? prefix : undefined;
  const rest = ecosystem ? text.slice(colon + 1) : text;
  const at = rest.indexOf('@', 1);
  return {
    ...(ecosystem ? { ecosystem } : {}),
    name: at === -1 ? rest : rest.slice(0, at),
    ...(at === -1 ? {} : { range: rest.slice(at + 1) }),
  };
}

export function matchesPackage(
  pattern: PackagePattern,
  d: Pick<DependencyReport, 'ecosystem' | 'name' | 'version'>,
): boolean {
  if (pattern.ecosystem && pattern.ecosystem !== d.ecosystem) return false;
  const { normalizeName, versioning } = getEcosystem(d.ecosystem);
  const name = pattern.name.includes('*') ? pattern.name : normalizeName(pattern.name);
  if (!wildcardMatch(name, d.name)) return false;
  if (!pattern.range) return true;
  // A bare version in an exception means exactly that version.
  if (versioning.isValid(pattern.range)) return versioning.compare(d.version, pattern.range) === 0;
  return versioning.satisfies(d.version, pattern.range);
}

function applies(
  e: PolicyException,
  rule: RuleName,
  dependency: DependencyReport | undefined,
  advisories: string[],
): boolean {
  if (e.rules && !e.rules.includes(rule)) return false;
  // Silencing malware has to be deliberate.
  if (rule === 'malicious' && !e.advisory && !e.rules?.includes('malicious')) return false;
  if (e.advisory && !advisories.includes(e.advisory)) return false;
  if (e.package) {
    return dependency !== undefined && matchesPackage(parsePackagePattern(e.package), dependency);
  }
  return true;
}

function collect(input: PolicyInput, rules: RulesConfig): Candidate[] {
  const result: Candidate[] = [];
  const byKey = new Map(input.dependencies.map((d) => [d.key, d]));
  const add = (
    level: Level,
    rule: RuleName,
    dependency: string,
    message: string,
    extra: Partial<Candidate> = {},
  ) => {
    if (level !== 'off') result.push({ rule, level, dependency, message, ...extra });
  };

  for (const v of input.vulnerabilities) {
    const d = byKey.get(v.dependency);
    const name = d ? `${d.name}@${d.version}` : v.dependency;
    const advisories = [v.id, ...v.aliases];
    const type = v.malicious ? 'malicious' : 'vulnerability';
    const extra = { advisories, findingId: `${type}|${v.dependency}|${v.id}` };
    if (v.malicious) {
      add(
        rules.malicious.level,
        'malicious',
        v.dependency,
        `${name} is reported as malicious (${v.id})`,
        extra,
      );
      continue;
    }
    const rule = rules.vulnerabilities;
    if (rule.level === 'off' || (rule.ignoreDevelopment && d?.devOnly)) continue;
    const severe = atLeast(v.severity, rule.minSeverity);
    const enforced = severe && !(rule.onlyFixable && v.recommendedVersion === null);
    const fix = v.recommendedVersion ? `fixed in ${v.recommendedVersion}` : 'no fix published';
    add(
      enforced ? rule.level : rule.belowThreshold,
      'vulnerabilities',
      v.dependency,
      `${name} has a ${v.severity} severity advisory ${v.id}: ${v.summary} (${fix})`,
      extra,
    );
  }

  /** Findings that translate one to one into a rule. */
  const direct: Partial<Record<Finding['type'], RuleName>> = {
    deprecated: 'deprecated',
    yanked: 'yanked',
    unmaintained: 'unmaintained',
    'end-of-life': 'endOfLife',
    conflict: 'conflicts',
    'suspicious-release': 'suspiciousReleases',
    'install-script': 'installScripts',
    'non-registry-source': 'nonRegistrySources',
  };
  for (const finding of input.findings) {
    const rule = direct[finding.type];
    if (!rule) continue;
    if (
      rule === 'deprecated' &&
      rules.deprecated.directOnly &&
      !byKey.get(finding.dependency)?.direct
    )
      continue;
    // Several majors side by side are normal in npm and Cargo, and a single weak
    // release signal is worth a note rather than a warning.
    const minor =
      finding.severity === 'low' && (rule === 'conflicts' || rule === 'suspiciousReleases');
    const level = minor && rules[rule].level !== 'off' ? 'info' : rules[rule].level;
    add(level, rule, finding.dependency, finding.title, { findingId: finding.id });
  }

  for (const d of input.dependencies) {
    const name = `${d.name}@${d.version}`;
    if (d.source.type !== 'workspace') checkLicense(d, name, rules.licenses, add);

    const { staleRelease, outdated, minimumHealth } = rules;
    const last = d.metrics.find((m) => m.id === 'last-release')?.value;
    if (typeof last === 'string' && (d.direct || !staleRelease.directOnly)) {
      const age = daysBetween(last, input.now);
      if (age > staleRelease.maxAgeDays) {
        add(
          staleRelease.level,
          'staleRelease',
          d.key,
          `${d.name} was last released ${formatAge(age)} ago`,
        );
      }
    }
    if (
      (d.direct || !outdated.directOnly) &&
      CHANGE_RANK[d.updateType] >= CHANGE_RANK[outdated.minChange] &&
      d.latest
    ) {
      add(
        outdated.level,
        'outdated',
        d.key,
        `${name} is a ${d.updateType} version behind ${d.latest}`,
      );
    }
    if (d.direct || !minimumHealth.directOnly) {
      const { health } = d;
      if (
        health.overall !== null &&
        health.confidence >= minimumHealth.minConfidence &&
        health.overall < minimumHealth.overall
      ) {
        add(
          minimumHealth.level,
          'minimumHealth',
          d.key,
          `${name} has a health score of ${health.overall}, below ${minimumHealth.overall}`,
        );
      }
      for (const [category, threshold] of Object.entries(minimumHealth.categories)) {
        const score = health.categories.find((c) => c.category === category);
        if (
          score?.score != null &&
          threshold !== undefined &&
          score.confidence >= minimumHealth.minConfidence &&
          score.score < threshold
        ) {
          add(
            minimumHealth.level,
            'minimumHealth',
            d.key,
            `${name} scores ${score.score} for ${category}, below ${threshold}`,
          );
        }
      }
    }
  }
  return result;
}

function checkLicense(
  d: DependencyReport,
  name: string,
  rule: RulesConfig['licenses'],
  add: (level: Level, rule: RuleName, dependency: string, message: string) => void,
): void {
  if (rule.level === 'off' || (rule.ignoreDevelopment && d.devOnly)) return;
  const { expression, declared, category, ids } = d.license;
  if (category === 'unknown') {
    // Do not blame a package for data we chose not to collect.
    const uncollected = d.gaps.some(
      (g) => (g.field === 'license' || g.field === 'registry') && g.reason !== 'not-provided',
    );
    if (!uncollected) {
      add(
        rule.unknown,
        'licenses',
        d.key,
        declared
          ? `${name} has an unrecognised licence: ${declared.slice(0, 80)}`
          : `${name} declares no licence`,
      );
    }
    return;
  }
  const label = expression ?? declared ?? category;
  if (rule.allow) {
    if (!expression || !licenseSatisfies(expression, new Set(rule.allow))) {
      add(rule.level, 'licenses', d.key, `${name} uses ${label}, which is not on the allow list`);
    }
    return;
  }
  const denied = new Set(rule.deny);
  // "MIT OR GPL-3.0" is fine when only the GPL is denied.
  const permitted = new Set(ids.filter((id) => !denied.has(id)));
  if (denied.size > 0 && expression && !licenseSatisfies(expression, permitted)) {
    add(rule.level, 'licenses', d.key, `${name} uses ${label}, which is on the deny list`);
  } else if (rule.restrictedCategories.includes(category)) {
    add(rule.level, 'licenses', d.key, `${name} uses ${label} (${category.replace('-', ' ')})`);
  }
}
