import { useMemo } from 'react';
import { Link } from 'wouter';
import { date, type Loaded, plural } from '../api.js';
import { Drawer, EvidenceList, External, Score, SeverityBadge } from '../ui.js';
import { CATEGORY_LABELS, FINDING_LABELS, GAP_REASONS, LICENSE_LABELS } from './labels.js';

/** Everything known about one package version, with where it came from. */
export function DependencyDrawer({
  loaded: { report, byKey, describe },
  id,
  projectId,
  onClose,
}: {
  loaded: Loaded;
  id: string;
  projectId: string;
  onClose: () => void;
}) {
  const d = byKey.get(id)!;
  const findings = useMemo(() => report.findings.filter((f) => f.dependency === id), [report, id]);
  const advisories = useMemo(
    () => report.vulnerabilities.filter((v) => v.dependency === id),
    [report, id],
  );
  const advice = useMemo(
    () => report.recommendations.filter((r) => r.dependency === id),
    [report, id],
  );
  return (
    <Drawer onClose={onClose} label={`${d.name} ${d.version}`}>
      <h1>
        {d.name} <span className="muted">{d.version}</span>
      </h1>
      <p className="muted path">{describe(d.path)}</p>
      <p className="row">
        <Link href={`/projects/${projectId}/graph?focus=${encodeURIComponent(id)}`}>
          Show in graph
        </Link>
        {d.repository && <External href={d.repository}>Repository</External>}
      </p>
      <dl>
        <dt>Latest</dt>
        <dd>
          {d.latest ?? 'unknown'}
          {d.latestCompatible && d.latestCompatible !== d.latest && (
            <span className="muted">, compatible: {d.latestCompatible}</span>
          )}
        </dd>
        <dt>Released</dt>
        <dd>{date(d.publishedAt)}</dd>
        <dt>Licence</dt>
        <dd>
          {d.license.expression ?? d.license.declared ?? 'unknown'}{' '}
          <span className="muted">({LICENSE_LABELS[d.license.category].toLowerCase()})</span>
        </dd>
        <dt>Used as</dt>
        <dd>
          {d.direct ? 'direct' : 'transitive'} {d.devOnly ? 'development' : 'production'} dependency
        </dd>
        <dt>Brings in</dt>
        <dd>
          {plural(d.dependencyCount, 'package')}, needed by {d.dependentCount.toLocaleString()}
        </dd>
        {d.maintainers.length > 0 && (
          <>
            <dt>Maintainers</dt>
            <dd>
              {d.maintainers.slice(0, 12).join(', ')}
              {d.maintainers.length > 12 && ` and ${d.maintainers.length - 12} more`}
            </dd>
          </>
        )}
        <dt>Identifier</dt>
        <dd>
          <code>{d.purl}</code>
        </dd>
      </dl>

      {advice.length > 0 && (
        <>
          <h2>Recommended</h2>
          <ul className="plain">
            {advice.map((r) => (
              <li key={r.id}>
                <strong>{r.title}</strong>
                <p>{r.rationale}</p>
              </li>
            ))}
          </ul>
        </>
      )}

      {advisories.length > 0 && (
        <>
          <h2>Advisories</h2>
          <ul className="plain">
            {advisories.map((v) => (
              <li key={v.id}>
                <div className="row">
                  <SeverityBadge severity={v.severity} />{' '}
                  <External href={v.sources[0]?.url ?? v.references[0]}>{v.id}</External>{' '}
                  <span className="muted">
                    {v.recommendedVersion
                      ? `fixed in ${v.recommendedVersion}`
                      : 'no fixed release known'}
                  </span>
                </div>
                {v.summary}
              </li>
            ))}
          </ul>
        </>
      )}
      {findings.some((f) => f.type !== 'vulnerability') && (
        <>
          <h2>Other findings</h2>
          <ul className="plain">
            {findings
              .filter((f) => f.type !== 'vulnerability')
              .map((f) => (
                <li key={f.id}>
                  <div className="row">
                    <SeverityBadge severity={f.severity} /> <strong>{f.title}</strong>{' '}
                    <span className="tag">{FINDING_LABELS[f.type]}</span>
                    {f.basis === 'heuristic' && <span className="tag">needs review</span>}
                  </div>
                  {f.description}
                  <EvidenceList items={f.evidence} />
                </li>
              ))}
          </ul>
        </>
      )}

      <h2>
        Health <Score value={d.health.overall} />
      </h2>
      <p className="muted">
        {Math.round(d.health.confidence * 100)}% of the evidence was available (
        {d.health.confidenceLevel} confidence). Missing data lowers confidence, not the score.
      </p>
      {d.health.adjustments.map((a) => (
        <p key={a.reason}>
          {a.reason}: limited to {a.cap}.
        </p>
      ))}
      {d.health.categories.map((c) => (
        <details key={c.category} className="item" style={{ margin: '0 -16px' }}>
          <summary>
            <span className="grow">
              {CATEGORY_LABELS[c.category]} <span className="muted small">weight {c.weight}</span>
            </span>
            <Score value={c.score} confidence={c.confidence} />
          </summary>
          <div className="body">
            <ul className="plain">
              {c.signals.map((s) => (
                <li key={s.id}>
                  <div className="row">
                    <span className="grow">
                      <strong>{s.label}</strong>
                    </span>
                    <Score value={s.score} />
                  </div>
                  {s.explanation}
                  <EvidenceList items={s.evidence} />
                </li>
              ))}
            </ul>
          </div>
        </details>
      ))}

      {d.metrics.length > 0 && (
        <>
          <h2>Collected facts</h2>
          <table>
            <tbody>
              {d.metrics.map((m) => (
                <tr key={m.id}>
                  <td>{m.label}</td>
                  <td className="num">
                    {typeof m.value === 'number'
                      ? m.value.toLocaleString()
                      : String(m.value ?? '–')}
                  </td>
                  <td className="muted small">
                    <External href={m.provenance.url}>{m.provenance.source}</External>,{' '}
                    {m.provenance.fetchedAt.slice(0, 10)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
      {d.gaps.length > 0 && (
        <>
          <h2>Not known</h2>
          <ul className="evidence">
            {d.gaps.map((g) => (
              <li key={`${g.field}${g.source}`}>
                {g.field}{' '}
                <span className="muted">
                  ({g.source}: {GAP_REASONS[g.reason]})
                </span>
              </li>
            ))}
          </ul>
        </>
      )}
    </Drawer>
  );
}
