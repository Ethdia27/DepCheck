import {
  type DependencyReport,
  type Evidence,
  LICENSE_CATEGORIES,
  type ScanReport,
  SEVERITIES,
  type Severity,
} from '@depcheck/core';
import {
  advisoryFailures,
  describePath,
  indexDependencies,
  plural,
  SEVERITY_LABELS,
  safeUrl,
} from './format.js';
import { SCRIPT, STYLE } from './html-assets.js';

const ENTITIES: Record<string, string> = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
};

/** Markup that is already safe. */
class Html {
  constructor(readonly text: string) {}
  toString(): string {
    return this.text;
  }
}
type Content = Html | string | number | null | undefined | false | Content[];

function render(value: Content): string {
  if (value === null || value === undefined || value === false) return '';
  if (Array.isArray(value)) return value.map(render).join('');
  if (value instanceof Html) return value.text;
  return String(value).replace(/[&<>"']/g, (c) => ENTITIES[c]!);
}

/** Tagged template that escapes every interpolation. */
const html = (strings: TemplateStringsArray, ...values: Content[]): Html =>
  new Html(
    strings.reduce((out, s, i) => out + s + (i < values.length ? render(values[i]) : ''), ''),
  );

const SYMBOLS: Record<Severity, string> = {
  critical: '▲▲',
  high: '▲',
  medium: '◆',
  low: '●',
  unknown: '?',
};
const severityBadge = (severity: Severity, malicious = false): Html =>
  malicious
    ? html`<span class="badge critical"><i aria-hidden="true">✕</i>Malicious</span>`
    : html`<span class="badge ${severity}"><i aria-hidden="true">${SYMBOLS[severity]}</i>${SEVERITY_LABELS[severity]}</span>`;

const link = (url: string | null | undefined, text: string): Html => {
  const href = safeUrl(url);
  return href ? html`<a href="${href}" rel="noreferrer noopener">${text}</a>` : html`${text}`;
};

const evidenceList = (items: readonly Evidence[]): Content =>
  items.length > 0 &&
  html`<ul class="evidence">${items.map(
    (e) =>
      html`<li>${e.statement}${
        e.value !== undefined &&
        e.value !== null &&
        !e.statement.includes(String(e.value)) &&
        typeof e.value !== 'boolean'
          ? `: ${e.value}`
          : ''
      } ${e.provenance && html`<span class="source">${link(e.provenance.url, e.provenance.source)}, ${e.provenance.fetchedAt.slice(0, 10)}</span>`}</li>`,
  )}</ul>`;

const scoreTone = (score: number): string => (score >= 70 ? 'good' : score >= 40 ? 'fair' : 'poor');
const scoreCell = (d: DependencyReport): Html =>
  d.health.overall === null
    ? html`<span class="muted">no data</span>`
    : html`<span class="score ${scoreTone(d.health.overall)}"><b>${d.health.overall}</b><span class="track"><span style="width:${d.health.overall}%"></span></span></span>`;

/** One self-contained page: no external scripts, styles, fonts or requests. */
export function renderHtml(report: ScanReport): string {
  const byKey = indexDependencies(report);
  const { summary, policy } = report;
  const totalAdvisories = Object.values(summary.vulnerabilities).reduce((a, b) => a + b, 0);
  const unchecked = advisoryFailures(report);
  const verdict = { pass: 'Policy passed', warn: 'Passed with warnings', fail: 'Policy failed' }[
    policy.status
  ];
  const byDependency = Map.groupBy(report.vulnerabilities, (v) => v.dependency);

  const details = Object.fromEntries(
    report.dependencies.map((d) => [
      d.key,
      {
        path: describePath(report, d.path),
        purl: d.purl,
        repository: safeUrl(d.repository),
        confidence: d.health.confidence,
        confidenceLevel: d.health.confidenceLevel,
        adjustments: d.health.adjustments,
        categories: d.health.categories.map((c) => ({
          category: c.category,
          score: c.score,
          signals: c.signals.map((s) => [s.label, s.score, s.explanation]),
        })),
        metrics: d.metrics.map((m) => [
          m.label,
          m.value,
          m.provenance.source,
          safeUrl(m.provenance.url),
          m.provenance.fetchedAt.slice(0, 10),
        ]),
        gaps: d.gaps.map((g) => [g.field, g.reason, g.source]),
      },
    ]),
  );
  const licenses = [...Map.groupBy(report.dependencies, (d) => d.license.category)]
    .map(([category, list]) => ({ category, list }))
    .sort(
      (a, b) => LICENSE_CATEGORIES.indexOf(a.category) - LICENSE_CATEGORIES.indexOf(b.category),
    );
  const mostLicenses = Math.max(1, ...licenses.map((l) => l.list.length));

  const page = html`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:">
<title>${report.project.name} dependency report</title>
<style>${new Html(STYLE)}</style>
</head>
<body>
<header>
  <div>
    <h1>${report.project.name}${report.project.version && html` <small>${report.project.version}</small>`}</h1>
    <p class="muted">${report.snapshots.map((s) => `${s.packageManager}, ${s.resolution === 'lockfile' ? 'from lockfile' : s.resolution === 'resolved' ? 'versions estimated' : 'manifest only'}`).join(' · ')} · <time datetime="${report.generatedAt}">${report.generatedAt.slice(0, 16).replace('T', ' ')} UTC</time></p>
  </div>
  <p class="verdict ${policy.status}"><i aria-hidden="true">${{ pass: '✓', warn: '!', fail: '✕' }[policy.status]}</i>${verdict}</p>
</header>
<nav aria-label="Sections">
  <a href="#advisories">Advisories</a><a href="#recommendations">Recommendations</a><a href="#policy">Policy</a><a href="#dependencies">Dependencies</a><a href="#licences">Licences</a><a href="#sources">Sources</a>
</nav>
<main>
${
  unchecked.length > 0 &&
  html`<p class="notice"><b>Advisories could not be fully checked.</b> ${unchecked.map((s) => `${s.source}: ${s.detail ?? s.status}`).join('; ')}. Missing results do not mean that there are no vulnerabilities.</p>`
}
<section class="tiles" aria-label="Summary">
  <div><span>Dependencies</span><strong>${summary.dependencies}</strong><small>${summary.direct} direct, ${summary.transitive} transitive</small></div>
  <div><span>Known advisories</span><strong>${totalAdvisories + summary.malicious}</strong><small>${totalAdvisories + summary.malicious > 0 ? `in ${plural(summary.vulnerableDependencies + summary.malicious, 'package')}` : unchecked.length > 0 ? 'check incomplete' : 'none found'}</small></div>
  <div><span>Health, direct dependencies</span><strong>${summary.healthScore ?? '–'}</strong><small>${Math.round(summary.healthConfidence * 100)}% of evidence available</small></div>
  <div><span>Outdated, direct</span><strong>${summary.outdated}</strong><small>of ${summary.direct}</small></div>
  <div><span>Deprecated or unmaintained</span><strong>${summary.deprecated + summary.unmaintained}</strong><small>packages</small></div>
  <div><span>Licences to review</span><strong>${summary.licenseIssues}</strong><small>packages</small></div>
</section>

<section id="advisories"><h2>Advisories</h2>
${
  report.vulnerabilities.length === 0
    ? html`<p class="empty">${unchecked.length > 0 ? 'Nothing found, but the check is incomplete.' : 'No published advisory applies to the installed versions.'}</p>`
    : html`<p class="chips">${SEVERITIES.filter((s) => summary.vulnerabilities[s] > 0).map((s) => html`${severityBadge(s)} <b>${summary.vulnerabilities[s]}</b> `)}</p>
${report.vulnerabilities.map((v) => {
  const d = byKey.get(v.dependency);
  return html`<details class="row"><summary>${severityBadge(v.severity, v.malicious)}<b>${d?.name}@${d?.version}</b><span class="grow">${v.summary}</span><span class="muted">${v.recommendedVersion ? `fixed in ${v.recommendedVersion}` : 'no fix published'}</span></summary>
<div class="body"><dl>
<dt>Advisory</dt><dd>${[v.id, ...v.aliases].join(', ')}</dd>
${v.cvss && html`<dt>CVSS ${v.cvss.version}</dt><dd>${v.cvss.score} <code>${v.cvss.vector}</code></dd>`}
${v.cwes.length > 0 && html`<dt>Weakness</dt><dd>${v.cwes.join(', ')}</dd>`}
<dt>Affected</dt><dd>${v.affectedRanges.join(' or ') || d?.version}</dd>
<dt>Fixed in</dt><dd>${v.fixedVersions.join(', ') || 'no fix published'}</dd>
<dt>Reached through</dt><dd>${v.paths.map((p) => html`<div>${describePath(report, p)}</div>`)}</dd>
<dt>Sources</dt><dd>${v.sources.map((s, i) => html`${i > 0 && ', '}${link(s.url, s.source)}`)}</dd>
${v.references.length > 0 && html`<dt>References</dt><dd>${v.references.slice(0, 6).map((r) => html`<div>${link(r, r)}</div>`)}</dd>`}
</dl></div></details>`;
})}`
}</section>

<section id="recommendations"><h2>Recommendations</h2>
<p class="muted">Suggestions only. DepCheck never changes your dependencies.</p>
${
  report.recommendations.length === 0
    ? html`<p class="empty">Nothing to suggest.</p>`
    : report.recommendations.map(
        (
          r,
        ) => html`<details class="row"><summary><span class="badge priority ${r.priority}">${r.priority}</span><b class="grow">${r.title}</b><span class="muted">breaking change ${r.breaking}</span></summary>
<div class="body"><p>${r.rationale}</p>
${r.steps.length > 0 && html`<ol>${r.steps.map((s) => html`<li>${s}</li>`)}</ol>`}
${r.alternatives.length > 0 && html`<ul>${r.alternatives.map((a) => html`<li><b>${link(a.url, a.name)}</b> ${a.note}</li>`)}</ul>`}
<h4>Evidence</h4>${evidenceList(r.evidence)}<p class="muted">Confidence: ${r.confidence}</p></div></details>`,
      )
}</section>

<section id="policy"><h2>Policy</h2>
${
  policy.violations.length === 0
    ? html`<p class="empty">No rule was broken.</p>`
    : html`<table><thead><tr><th>Level</th><th>Rule</th><th>Details</th></tr></thead><tbody>${policy.violations.map(
        (v) =>
          html`<tr><td><span class="level ${v.level}">${{ error: '✕ Error', warn: '! Warning', info: 'i Info' }[v.level]}</span></td><td><code>${v.rule}</code></td><td>${v.message}</td></tr>`,
      )}</tbody></table>`
}
${policy.suppressed.length > 0 && html`<details><summary>${plural(policy.suppressed.length, 'finding')} covered by exceptions</summary><ul>${policy.suppressed.map((s) => html`<li>${s.message} <span class="muted">${s.reason}${s.expires && ` (until ${s.expires})`}</span></li>`)}</ul></details>`}
${policy.notices.map((n) => html`<p class="muted">${n}</p>`)}
</section>

<section id="dependencies"><h2>Dependencies</h2>
<form class="filters" hidden><input type="search" name="q" placeholder="Filter by name" aria-label="Filter by name">
<label><input type="checkbox" name="direct"> Direct only</label><label><input type="checkbox" name="vulnerable"> With advisories</label><label><input type="checkbox" name="outdated"> Outdated</label><output></output></form>
<table class="inventory"><thead><tr><th data-sort="name">Package</th><th data-sort="health">Health</th><th>Confidence</th><th data-sort="vulnerabilities">Advisories</th><th>Latest</th><th data-sort="license">Licence</th><th data-sort="depth">Depth</th></tr></thead><tbody>${report.dependencies
    .toSorted((a, b) => a.depth - b.depth || (a.health.overall ?? 101) - (b.health.overall ?? 101))
    .map((d) => {
      const found = byDependency.get(d.key) ?? [];
      const outdated = d.updateType !== 'none' && d.updateType !== 'unknown';
      return html`<tr data-key="${d.key}" data-name="${d.name}" data-health="${d.health.overall ?? -1}" data-vulnerabilities="${found.length}" data-license="${d.license.category}" data-depth="${d.depth}" data-outdated="${outdated ? 1 : 0}"><td><button type="button">${d.name}</button> <span class="muted">${d.version}</span>${d.devOnly && html` <span class="tag">dev</span>`}</td><td>${scoreCell(d)}</td><td>${d.health.confidenceLevel}</td><td>${found.length > 0 ? html`${severityBadge(found[0]!.severity, found[0]!.malicious)}${found.length > 1 && ` +${found.length - 1}`}` : html`<span class="muted">–</span>`}</td><td>${outdated ? html`${d.latest} <span class="tag">${d.updateType}</span>` : html`<span class="muted">${d.latest ? 'current' : 'unknown'}</span>`}</td><td>${(d.license.expression ?? d.license.declared ?? 'none declared').slice(0, 60)}</td><td class="num">${d.depth}</td></tr>`;
    })}</tbody></table>
<dialog aria-label="Dependency details"><form method="dialog"><button aria-label="Close">✕</button></form><div></div></dialog>
</section>

<section id="licences"><h2>Licences</h2>
<table class="bars"><thead><tr><th>Category</th><th>Packages</th><th>Licences</th></tr></thead><tbody>${licenses.map(
    ({ category, list }) => {
      const names = [
        ...Map.groupBy(list, (d) =>
          (d.license.expression ?? d.license.declared ?? 'none declared').slice(0, 40),
        ),
      ].sort((a, b) => b[1].length - a[1].length);
      return html`<tr><td>${category.replaceAll('-', ' ')}</td><td><span class="bar" style="width:${Math.max(1, Math.round((list.length / mostLicenses) * 160))}px"></span> ${list.length}</td><td class="muted">${names
        .slice(0, 8)
        .map(([n, l]) => `${n} (${l.length})`)
        .join(', ')}${names.length > 8 && ` and ${names.length - 8} more`}</td></tr>`;
    },
  )}</tbody></table>
<p class="muted">Based on what packages declare. This is not legal advice.</p></section>

<section id="sources"><h2>Sources</h2>
<table><thead><tr><th>Source</th><th>Status</th><th>Requests</th><th>From cache</th><th>Notes</th></tr></thead><tbody>${report.sources.map((s) => html`<tr><td>${s.source}</td><td>${s.status}</td><td class="num">${s.requests}</td><td class="num">${s.cacheHits}</td><td class="muted">${s.detail}</td></tr>`)}</tbody></table>
${report.snapshots.flatMap((s) => s.warnings).length > 0 && html`<h3>Notes on the scan</h3><ul>${report.snapshots.flatMap((s) => s.warnings.map((w) => html`<li>${w.file && html`<code>${w.file}</code> `}${w.message}</li>`))}</ul>`}
${report.attributions.length > 0 && html`<p class="muted">Data from ${report.attributions.map((a, i) => html`${i > 0 && '; '}${link(a.url, a.source)} (${a.license})`)}.</p>`}
<p class="muted">DepCheck ${report.tool.version}, report ${report.id}</p></section>
</main>
<script type="application/json" id="details">${new Html(
    JSON.stringify(details)
      .replace(/</g, '\\u003c')
      .replace(/\u2028/g, '\\u2028')
      .replace(/\u2029/g, '\\u2029'),
  )}</script>
<script>${new Html(SCRIPT)}</script>
</body></html>
`;
  return page.text;
}
