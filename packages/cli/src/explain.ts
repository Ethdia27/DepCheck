import { DepCheckError, type ScanReport } from '@depcheck/core';
import pc from 'picocolors';

/** Everything the report knows about one package, with sources. */
export function explain(report: ScanReport, query: string, color: boolean): string {
  const c = pc.createColors(color);
  const at = query.indexOf('@', 1);
  const name = (at === -1 ? query : query.slice(0, at)).toLowerCase();
  const version = at === -1 ? undefined : query.slice(at + 1);
  const matches = report.dependencies.filter(
    (d) => d.name.toLowerCase() === name && (!version || d.version === version),
  );
  if (matches.length === 0) {
    const similar = report.dependencies.filter((d) => d.name.toLowerCase().includes(name));
    const hint =
      similar.length > 0
        ? ` Did you mean ${similar
            .slice(0, 5)
            .map((d) => d.name)
            .join(', ')}?`
        : '';
    throw new DepCheckError(
      'NOT_FOUND',
      `${query} is not a dependency of ${report.project.name}.${hint}`,
    );
  }
  // biome-ignore lint/suspicious/noControlCharactersInRegex: package data must not steer the terminal
  const clean = (text: unknown) => String(text).replace(/[\u0000-\u001f\u007f-\u009f]+/g, ' ');
  const lines: string[] = [];
  for (const d of matches) {
    const { health } = d;
    lines.push(
      c.bold(`${d.name}@${d.version}`),
      `  via ${[report.project.name, ...d.path.slice(1).map((p) => p.slice(p.indexOf(':') + 1))].join(' › ')}`,
      `  score ${health.overall ?? 'unavailable'}, ${health.confidenceLevel} confidence (${Math.round(health.confidence * 100)}% of evidence available)`,
      ...health.adjustments.map((a) => `  limited to ${a.cap}: ${clean(a.reason)}`),
    );
    for (const category of health.categories) {
      lines.push(
        '',
        `  ${c.bold(category.category)} ${category.score === null ? 'no data' : Math.round(category.score)} ${c.dim(`weight ${category.weight}`)}`,
      );
      for (const s of category.signals) {
        lines.push(
          `    ${s.score === null ? '  –' : String(Math.round(s.score)).padStart(3)}  ${s.label}: ${clean(s.explanation)}`,
        );
        for (const e of s.evidence) {
          const source = e.provenance
            ? ` [${e.provenance.source}, ${e.provenance.fetchedAt.slice(0, 10)}]`
            : '';
          const value = e.value === undefined || e.value === null ? '' : `: ${clean(e.value)}`;
          lines.push(c.dim(`           ${clean(e.statement)}${value}${source}`));
        }
      }
    }
    const findings = report.findings.filter((f) => f.dependency === d.key);
    if (findings.length > 0) {
      lines.push('', `  ${c.bold('findings')}`);
      for (const f of findings) lines.push(`    ${clean(f.title)} ${c.dim(`(${f.basis})`)}`);
    }
    if (d.gaps.length > 0) {
      lines.push('', `  ${c.bold('not available')}`);
      for (const g of d.gaps)
        lines.push(`    ${g.field}: ${g.reason.replaceAll('-', ' ')} (${g.source})`);
    }
    lines.push('');
  }
  return `${lines.join('\n')}\n`;
}
