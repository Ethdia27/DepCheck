import { type ScanReport, SEVERITIES, type Severity } from '@depcheck/core';
import pc from 'picocolors';
import {
  advisoryFailures,
  describePath,
  incompleteSources,
  indexDependencies,
  plural,
  SEVERITY_LABELS,
} from './format.js';

export interface TerminalOptions {
  color?: boolean;
  /** Show every entry and the evidence behind scores. */
  verbose?: boolean;
  /** Rows per section unless verbose. */
  limit?: number;
}

/** Strips control characters: package data must not steer the terminal. */
// biome-ignore lint/suspicious/noControlCharactersInRegex: removing them is the point
const clean = (text: string): string => text.replace(/[\u0000-\u001f\u007f-\u009f]+/g, ' ');

export function renderTerminal(report: ScanReport, options: TerminalOptions = {}): string {
  const { verbose = false, limit = verbose ? Number.POSITIVE_INFINITY : 10 } = options;
  const c = pc.createColors(options.color ?? pc.isColorSupported);
  const paint: Record<Severity, (s: string) => string> = {
    critical: (s) => c.bold(c.red(s)),
    high: c.red,
    medium: c.yellow,
    low: c.cyan,
    unknown: c.dim,
  };
  const byKey = indexDependencies(report);
  const { summary, policy } = report;
  const lines: string[] = [];
  const heading = (text: string) => lines.push('', c.bold(text));
  const more = (total: number) => {
    if (total > limit) lines.push(c.dim(`  …and ${total - limit} more (use --verbose)`));
  };

  lines.push(
    `${c.bold(clean(report.project.name))}${report.project.version ? ` ${clean(report.project.version)}` : ''}  ${c.dim(
      report.snapshots.map((s) => `${s.packageManager} (${s.resolution})`).join(', '),
    )}`,
    `${plural(summary.dependencies, 'dependency', 'dependencies')}: ${summary.direct} direct, ${summary.transitive} transitive`,
  );
  const score = summary.healthScore;
  if (score !== null) {
    const tone = score >= 70 ? c.green : score >= 40 ? c.yellow : c.red;
    lines.push(
      `Health of direct dependencies: ${tone(`${score}/100`)} ${c.dim(`(${Math.round(summary.healthConfidence * 100)}% of evidence available)`)}`,
    );
  }

  const unchecked = advisoryFailures(report);
  if (unchecked.length > 0) {
    lines.push('', c.yellow('Advisories could not be fully checked, so results may be missing:'));
    for (const s of unchecked) lines.push(`  ${s.source}: ${clean(s.detail ?? s.status)}`);
  }

  if (report.vulnerabilities.length > 0) {
    const counts = SEVERITIES.filter((s) => summary.vulnerabilities[s] > 0).map((s) =>
      paint[s](`${summary.vulnerabilities[s]} ${SEVERITY_LABELS[s].toLowerCase()}`),
    );
    if (summary.malicious > 0) counts.unshift(c.bold(c.red(`${summary.malicious} malicious`)));
    heading(`Advisories: ${counts.join(', ')}`);
    for (const v of report.vulnerabilities.slice(0, limit)) {
      const d = byKey.get(v.dependency);
      const label = v.malicious ? 'MALICIOUS' : SEVERITY_LABELS[v.severity].toUpperCase();
      lines.push(
        `  ${paint[v.severity](label.padEnd(9))} ${c.bold(`${d?.name}@${d?.version}`)} ${v.id} ${clean(v.summary).slice(0, 100)}`,
        c.dim(
          `            ${v.recommendedVersion ? `fixed in ${v.recommendedVersion}` : 'no fix published'} · ${clean(describePath(report, v.paths[0] ?? []))}`,
        ),
      );
    }
    more(report.vulnerabilities.length);
  } else if (unchecked.length === 0) lines.push('', c.green('No known advisories.'));

  const rest = policy.violations.filter(
    (v) =>
      v.rule !== 'vulnerabilities' && v.rule !== 'malicious' && (verbose || v.level !== 'info'),
  );
  if (rest.length > 0) {
    heading('Policy findings');
    for (const v of rest.slice(0, limit)) {
      const tag =
        v.level === 'error'
          ? c.red('error')
          : v.level === 'warn'
            ? c.yellow('warn ')
            : c.dim('info ');
      lines.push(`  ${tag} ${clean(v.message)} ${c.dim(v.rule)}`);
    }
    more(rest.length);
  }

  const advice = report.recommendations.filter((r) => verbose || r.priority !== 'low');
  if (advice.length > 0) {
    heading('Recommendations');
    for (const r of advice.slice(0, limit)) {
      lines.push(
        `  ${c.bold(clean(r.title))} ${c.dim(`${r.priority} priority, breaking change ${r.breaking}, ${r.confidence} confidence`)}`,
        ...(verbose ? [`    ${clean(r.rationale)}`] : []),
        ...r.steps.slice(0, verbose ? 50 : 4).map((s) => `    ${c.dim('-')} ${clean(s)}`),
      );
    }
    more(advice.length);
  }

  const weakest = report.dependencies
    .filter((d) => d.direct && d.health.overall !== null)
    .sort((a, b) => a.health.overall! - b.health.overall!);
  if (weakest.length > 0) {
    heading('Direct dependencies, weakest first');
    for (const d of weakest.slice(0, limit)) {
      const overall = d.health.overall!;
      const tone = overall >= 70 ? c.green : overall >= 40 ? c.yellow : c.red;
      const behind = d.updateType === 'none' || !d.latest ? '' : ` (latest ${d.latest})`;
      lines.push(
        `  ${tone(String(overall).padStart(3))} ${clean(d.name)}@${d.version}${c.dim(`${behind} · ${d.health.confidenceLevel} confidence`)}`,
      );
      if (!verbose) continue;
      for (const category of d.health.categories) {
        for (const s of category.signals) {
          if (s.score !== null)
            lines.push(
              c.dim(
                `        ${category.category}/${s.id} ${Math.round(s.score)}: ${clean(s.explanation)}`,
              ),
            );
        }
      }
    }
    more(weakest.length);
  }

  const warnings = report.snapshots.flatMap((s) => s.warnings);
  const unresolved = report.snapshots.flatMap((s) => s.unresolved);
  const incomplete = incompleteSources(report).filter((s) => !unchecked.includes(s));
  if (warnings.length + unresolved.length + incomplete.length > 0) {
    heading('Notes');
    for (const w of warnings.slice(0, limit))
      lines.push(`  ${w.file ? `${clean(w.file)}: ` : ''}${clean(w.message)}`);
    if (unresolved.length > 0) {
      lines.push(
        `  ${plural(unresolved.length, 'requirement')} could not be resolved, for example ${clean(unresolved[0]!.name)}: ${clean(unresolved[0]!.reason)}`,
      );
    }
    for (const s of incomplete) lines.push(`  ${s.source}: ${clean(s.detail ?? s.status)}`);
  }
  for (const n of policy.notices) lines.push(`  ${clean(n)}`);

  const verdict = {
    pass: c.green('Policy passed'),
    warn: c.yellow('Policy passed with warnings'),
    fail: c.red('Policy failed'),
  }[policy.status];
  const errors = policy.violations.filter((v) => v.level === 'error').length;
  lines.push(
    '',
    `${c.bold(verdict)}${errors > 0 ? `: ${plural(errors, 'error')}` : ''}${policy.suppressed.length > 0 ? c.dim(` (${policy.suppressed.length} covered by exceptions)`) : ''}`,
  );
  return `${lines.join('\n')}\n`;
}
