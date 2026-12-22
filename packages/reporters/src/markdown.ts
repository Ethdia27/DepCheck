import {
  type DependencyReport,
  diffReports,
  type ReportDiff,
  type ScanReport,
  SEVERITIES,
} from '@depcheck/core';
import {
  advisoryFailures,
  describePath,
  incompleteSources,
  indexDependencies,
  plural,
  SEVERITY_LABELS,
  safeUrl,
} from './format.js';

export interface MarkdownOptions {
  /** Report of the target branch; limits the output to what changed. */
  baseline?: ScanReport;
  /** Shown instead of the policy result, e.g. when only changes count. */
  verdict?: ScanReport['policy']['status'];
  /** Rows shown per table. */
  limit?: number;
}

/** GitHub rejects comments above 65,536 characters. */
const MAX_LENGTH = 60_000;
const STATUS = { pass: '✅ Passed', warn: '⚠️ Passed with warnings', fail: '❌ Failed' } as const;

/**
 * Package data is untrusted: neutralise table breaks, HTML, links and
 * mentions so a package description cannot ping people or inject content.
 */
export const escapeMarkdown = (text: string): string =>
  text
    .replace(/\s+/g, ' ')
    .replace(/[\\`*_{}[\]<>|~#]/g, '\\$&')
    .replace(/@(?=\w)/g, '@\u200b')
    .replace(/(https?):\/\//gi, '$1:\u200b//');
const e = escapeMarkdown;
const code = (text: string): string => `\`${text.replace(/[`\s|]+/g, ' ').trim()}\``;

const table = (head: string[], rows: string[][], limit: number): string[] => [
  `| ${head.join(' | ')} |`,
  `| ${head.map(() => '---').join(' | ')} |`,
  ...rows.slice(0, limit).map((r) => `| ${r.join(' | ')} |`),
  ...(rows.length > limit ? ['', `_…and ${rows.length - limit} more in the full report._`] : []),
  '',
];

/** Summary for pull request comments and CI job summaries. */
export function renderMarkdown(report: ScanReport, options: MarkdownOptions = {}): string {
  const { baseline, limit = 20 } = options;
  const diff = baseline ? diffReports(baseline, report) : null;
  const byKey = indexDependencies(report);
  const { summary, policy } = report;
  const counts = SEVERITIES.filter((s) => summary.vulnerabilities[s] > 0).map(
    (s) => `${summary.vulnerabilities[s]} ${SEVERITY_LABELS[s].toLowerCase()}`,
  );
  const delta = diff?.healthDelta
    ? ` (${diff.healthDelta > 0 ? '+' : '−'}${Math.abs(diff.healthDelta)})`
    : '';
  const lines = [
    `## DepCheck: ${STATUS[options.verdict ?? policy.status]}`,
    '',
    ...table(
      ['Dependencies', 'Advisories', 'Health', 'Policy'],
      [
        [
          `${summary.dependencies} (${summary.direct} direct)`,
          counts.length > 0 ? counts.join(', ') : 'none found',
          summary.healthScore === null ? 'not enough data' : `${summary.healthScore}/100${delta}`,
          `${plural(policy.violations.filter((v) => v.level === 'error').length, 'error')}, ${plural(policy.violations.filter((v) => v.level === 'warn').length, 'warning')}`,
        ],
      ],
      1,
    ),
  ];

  const unchecked = advisoryFailures(report);
  if (unchecked.length > 0) {
    lines.push(
      '> [!WARNING]',
      `> Advisories could not be fully checked (${unchecked.map((s) => e(s.source)).join(', ')}). Missing results do not mean that there are no vulnerabilities.`,
      '',
    );
  }
  if (diff) lines.push(...renderChanges(diff, byKey, limit));

  const vulnerabilities = diff ? diff.newVulnerabilities : report.vulnerabilities;
  if (vulnerabilities.length > 0) {
    lines.push(
      `### ${diff ? 'New advisories' : 'Advisories'}`,
      '',
      ...table(
        ['Severity', 'Package', 'Advisory', 'Fixed in', 'Path'],
        vulnerabilities.map((v) => {
          const d = byKey.get(v.dependency);
          const url = safeUrl(
            v.references.find((r) => r.includes(v.id)) ??
              `https://osv.dev/vulnerability/${encodeURIComponent(v.id)}`,
          );
          return [
            v.malicious ? '**Malicious**' : SEVERITY_LABELS[v.severity],
            code(`${d?.name}@${d?.version}`),
            `[${e(v.id)}](${url}) ${e(v.summary.slice(0, 120))}`,
            v.recommendedVersion ? code(v.recommendedVersion) : 'no fix yet',
            code(describePath(report, v.paths[0] ?? [])),
          ];
        }),
        limit,
      ),
    );
  }

  const violations = (diff ? diff.newViolations : policy.violations).filter(
    (v) => v.level !== 'info' && v.rule !== 'vulnerabilities',
  );
  if (violations.length > 0) {
    lines.push(
      `### ${diff ? 'New policy findings' : 'Policy findings'}`,
      '',
      ...table(
        ['Level', 'Rule', 'Details'],
        violations.map((v) => [
          v.level === 'error' ? '❌ error' : '⚠️ warning',
          code(v.rule),
          e(v.message),
        ]),
        limit,
      ),
    );
  }

  const introduced = new Set(diff?.changes.flatMap((c) => c.introduced.map((d) => d.key)));
  const recommendations = report.recommendations.filter(
    (r) => r.priority !== 'low' && (!diff || introduced.has(r.dependency)),
  );
  if (recommendations.length > 0) {
    lines.push('### Recommendations', '');
    for (const r of recommendations.slice(0, 10)) {
      lines.push(
        `<details><summary><b>${html(r.title)}</b> · ${r.priority} priority · breaking change ${r.breaking}</summary>`,
        '',
        e(r.rationale),
        '',
        ...r.steps.map((s, i) => `${i + 1}. ${e(s)}`),
        ...r.alternatives.map((a) => `- ${code(a.name)}${a.note ? ` ${e(a.note)}` : ''}`),
        '',
        '</details>',
        '',
      );
    }
    if (recommendations.length > 10) {
      lines.push(`_…and ${recommendations.length - 10} more in the full report._`, '');
    }
  }
  if (diff && vulnerabilities.length + violations.length + diff.changes.length === 0) {
    lines.push('No dependency changes.', '');
  }
  if (diff) {
    const known = policy.violations.filter((v) => v.level !== 'info').length;
    const added = diff.newViolations.filter((v) => v.level !== 'info').length;
    if (known > added) {
      lines.push(
        `_${plural(known - added, 'policy finding')} existed before and are not listed._`,
        '',
      );
    }
  }
  if (policy.suppressed.length > 0) {
    lines.push(
      `_${plural(policy.suppressed.length, 'finding')} covered by approved exceptions._`,
      '',
    );
  }
  const incomplete = incompleteSources(report).map((s) => `${e(s.source)} (${s.status})`);
  if (incomplete.length > 0) lines.push(`<sub>Incomplete sources: ${incomplete.join(', ')}</sub>`);
  lines.push('<sub>DepCheck suggests changes; it never makes them.</sub>');

  const text = `${lines.join('\n')}\n`;
  return text.length <= MAX_LENGTH
    ? text
    : `${text.slice(0, text.lastIndexOf('\n', MAX_LENGTH))}\n\n_Shortened; see the full report._\n`;
}

const html = (text: string): string =>
  text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/@(?=\w)/g, '@\u200b');

function renderChanges(
  diff: ReportDiff,
  byKey: Map<string, DependencyReport>,
  limit: number,
): string[] {
  const lines: string[] = [];
  if (diff.fixedVulnerabilities.length > 0) {
    lines.push(
      `🎉 Resolves ${plural(diff.fixedVulnerabilities.length, 'advisory', 'advisories')}: ${diff.fixedVulnerabilities
        .slice(0, 10)
        .map((v) => e(v.id))
        .join(', ')}`,
      '',
    );
  }
  const direct = diff.changes.filter((c) => c.direct);
  const nested = diff.changes.length - direct.length;
  if (direct.length > 0) {
    lines.push(
      '### Changed dependencies',
      '',
      ...table(
        ['Package', 'Change', 'Health', 'Licence'],
        direct.map((c) => {
          const d = c.introduced[0] && byKey.get(c.introduced[0].key);
          return [
            code(c.name),
            [c.from.join(', '), c.to.join(', ')]
              .map((v) => (v ? code(v) : c.kind === 'added' ? 'new' : 'removed'))
              .join(' → '),
            d?.health.overall == null
              ? '–'
              : `${d.health.overall}/100 (${d.health.confidenceLevel} confidence)`,
            d ? e(d.license.expression ?? d.license.declared ?? 'unknown') : '–',
          ];
        }),
        limit,
      ),
    );
  }
  if (nested > 0) lines.push(`${plural(nested, 'transitive package')} changed as well.`, '');
  return lines;
}
