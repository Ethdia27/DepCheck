import { type Ecosystem, getEcosystem, type Provenance } from '@depcheck/core';
import type { Advisory, AffectedInterval } from './advisory.js';
import { scoreVector, severityFromLabel, severityFromScore } from './severity.js';

/** The parts of the OSV schema that DepCheck reads. https://ossf.github.io/osv-schema/ */
export interface OsvRecord {
  id: string;
  modified?: string;
  published?: string;
  withdrawn?: string;
  aliases?: string[];
  summary?: string;
  details?: string;
  severity?: { type: string; score: string }[];
  affected?: OsvAffected[];
  references?: { type: string; url: string }[];
  database_specific?: Record<string, unknown>;
}
export interface OsvAffected {
  package?: { ecosystem: string; name: string };
  ranges?: { type: string; events: Record<string, string>[] }[];
  versions?: string[];
  severity?: { type: string; score: string }[];
  database_specific?: Record<string, unknown>;
}

const MAX_DETAILS = 2000;

/** Turns introduced/fixed/last_affected events into intervals, per the OSV algorithm. */
export function eventsToIntervals(
  ecosystem: Ecosystem,
  events: readonly Record<string, string>[],
): AffectedInterval[] {
  const { versioning } = getEcosystem(ecosystem);
  const sorted = events
    .flatMap((event) => Object.entries(event).map(([type, version]) => ({ type, version })))
    .sort((a, b) => {
      if (a.version === b.version) return 0;
      if (a.version === '0') return -1;
      if (b.version === '0') return 1;
      return versioning.compare(a.version, b.version);
    });
  const intervals: AffectedInterval[] = [];
  let open: { lower: string | null } | null = null;
  const close = (upper: string | null, upperInclusive: boolean, fixed: boolean) => {
    if (!open) return;
    intervals.push({ lower: open.lower, lowerInclusive: true, upper, upperInclusive, fixed });
    open = null;
  };
  for (const { type, version } of sorted) {
    if (type === 'introduced') {
      // A second "introduced" inside an open interval changes nothing.
      open ??= { lower: version === '0' || version === '0.0.0-0' ? null : version };
    } else if (type === 'fixed') close(version, false, true);
    else if (type === 'last_affected') close(version, true, false);
    else if (type === 'limit' && version !== '*') close(version, false, false);
  }
  close(null, false, false);
  return intervals;
}

export function osvAppliesTo(record: OsvRecord, ecosystem: Ecosystem, name: string): OsvAffected[] {
  const definition = getEcosystem(ecosystem);
  const wanted = definition.normalizeName(name);
  return (record.affected ?? []).filter(
    (a) =>
      a.package?.ecosystem === definition.osvEcosystem &&
      definition.normalizeName(a.package.name) === wanted,
  );
}

/** Projects an OSV record onto one package. Null when withdrawn or unrelated. */
export function osvToAdvisory(
  record: OsvRecord,
  ecosystem: Ecosystem,
  name: string,
  provenance: Provenance,
): Advisory | null {
  if (record.withdrawn) return null;
  const affected = osvAppliesTo(record, ecosystem, name);
  if (affected.length === 0) return null;

  const vectors = [...affected.flatMap((a) => a.severity ?? []), ...(record.severity ?? [])]
    .map((s) => scoreVector(s.score))
    .filter((s) => s !== null);
  // CVSS 3.1 stays the most widely understood; use 4.0 when it is all there is.
  const cvss = vectors.find((v) => v.version.startsWith('3.')) ?? vectors[0];
  const specific = record.database_specific ?? {};
  const malicious = record.id.startsWith('MAL-');
  const severity =
    severityFromLabel(specific.severity) ??
    (cvss ? severityFromScore(cvss.score) : malicious ? 'critical' : 'unknown');
  const informational = affected
    .map((a) => a.database_specific?.informational)
    .find((v): v is string => typeof v === 'string');
  const cwes = Array.isArray(specific.cwe_ids) ? specific.cwe_ids.map(String) : [];
  const details = record.details?.trim();

  return {
    id: record.id,
    aliases: record.aliases ?? [],
    summary:
      record.summary ||
      details
        ?.split('\n')
        .find((l) => l.trim() !== '')
        ?.slice(0, 200) ||
      record.id,
    ...(details ? { details: details.slice(0, MAX_DETAILS) } : {}),
    severity,
    ...(cvss ? { cvss } : {}),
    cwes,
    malicious,
    ...(informational ? { informational } : {}),
    ...(record.published ? { publishedAt: record.published } : {}),
    ...(record.modified ? { modifiedAt: record.modified } : {}),
    references: [
      `https://osv.dev/vulnerability/${record.id}`,
      ...(record.references ?? []).map((r) => r.url),
    ].slice(0, 12),
    // GIT ranges name commits, which installed versions cannot be compared with.
    intervals: affected.flatMap((a) =>
      (a.ranges ?? [])
        .filter((r) => r.type === 'SEMVER' || r.type === 'ECOSYSTEM')
        .flatMap((r) => eventsToIntervals(ecosystem, r.events)),
    ),
    versions: affected.flatMap((a) => a.versions ?? []),
    provenance,
  };
}
