import {
  getEcosystem,
  type PackageVersionRef,
  type Severity,
  severityRank,
  type Vulnerability,
  versionKey,
} from '@depcheck/core';
import type { Advisory, AdvisorySource, SourceFailure } from './advisory.js';
import { fixesAfter, formatInterval, isAffected } from './match.js';

/** A maintenance notice from an advisory database, e.g. RustSec "unmaintained". */
export interface MaintenanceNotice {
  dependency: string;
  kind: string;
  advisory: Advisory;
}

export interface SecurityResult {
  /** `paths` is left empty; the graph fills it in. */
  vulnerabilities: Vulnerability[];
  notices: MaintenanceNotice[];
  failures: SourceFailure[];
  /** Package keys that at least one source answered for. */
  checked: Set<string>;
}

const idRank = (id: string): number =>
  id.startsWith('MAL-') ? 0 : id.startsWith('GHSA-') ? 1 : id.startsWith('CVE-') ? 2 : 3;

/** Groups advisories that share any identifier, however indirectly. */
function groupByAlias(advisories: Advisory[]): Advisory[][] {
  const parent = new Map<string, string>();
  const find = (id: string): string => {
    let root = id;
    while (parent.get(root) !== root) root = parent.get(root)!;
    parent.set(id, root);
    return root;
  };
  for (const { id, aliases } of advisories) {
    for (const each of [id, ...aliases]) if (!parent.has(each)) parent.set(each, each);
    for (const alias of aliases) parent.set(find(alias), find(id));
  }
  return [...Map.groupBy(advisories, (a) => find(a.id)).values()];
}

const best = (severities: Severity[]): Severity =>
  severities.filter((s) => s !== 'unknown').sort((a, b) => severityRank(b) - severityRank(a))[0] ??
  'unknown';

function merge(ref: PackageVersionRef, group: Advisory[]): Vulnerability {
  const { versioning } = getEcosystem(ref.ecosystem);
  const ids = [...new Set(group.flatMap((a) => [a.id, ...a.aliases]))].sort(
    (a, b) => idRank(a) - idRank(b) || (a < b ? -1 : 1),
  );
  // The richest record leads; the others fill in what it lacks.
  const ordered = [...group].sort(
    (a, b) =>
      idRank(a.id) - idRank(b.id) || Number(b.cvss !== undefined) - Number(a.cvss !== undefined),
  );
  const pick = <K extends keyof Advisory>(field: K): Advisory[K] | undefined =>
    ordered.find((a) => a[field] !== undefined)?.[field];
  const fixes = [...new Set(group.flatMap((a) => fixesAfter(ref.ecosystem, ref.version, a)))].sort(
    versioning.compare,
  );
  // A "fix" from one source is no fix when another still lists it as affected.
  const usable = fixes.filter((f) => !group.some((a) => isAffected(ref.ecosystem, f, a)));
  const cvss = pick('cvss');
  const details = pick('details');
  const publishedAt = pick('publishedAt');
  const modifiedAt = pick('modifiedAt');
  return {
    id: ids[0]!,
    aliases: ids.slice(1),
    summary: ordered[0]!.summary,
    ...(details ? { details } : {}),
    severity: best(group.map((a) => a.severity)),
    ...(cvss ? { cvss } : {}),
    cwes: [...new Set(group.flatMap((a) => a.cwes))],
    malicious: group.some((a) => a.malicious),
    ...(publishedAt ? { publishedAt } : {}),
    ...(modifiedAt ? { modifiedAt } : {}),
    dependency: versionKey(ref),
    affectedRanges: [
      ...new Set(
        group.flatMap((a) =>
          a.intervals
            .filter((i) => !(i.lower === i.upper && !i.lowerInclusive && i.lower))
            .map(formatInterval),
        ),
      ),
    ],
    fixedVersions: usable,
    recommendedVersion: usable[0] ?? null,
    references: [...new Set(ordered.flatMap((a) => a.references))].slice(0, 12),
    paths: [],
    sources: group.map((a) => a.provenance),
  };
}

/** Queries every source, verifies each match and merges duplicates. */
export async function collectAdvisories(
  packages: readonly PackageVersionRef[],
  sources: readonly AdvisorySource[],
): Promise<SecurityResult> {
  const results = await Promise.all(
    sources.map(async (source) => {
      const supported = packages.filter((p) => source.supports(p.ecosystem));
      return supported.length > 0 ? source.query(supported) : null;
    }),
  );
  const failures = results.flatMap((r) => r?.failures ?? []);
  const checked = new Set<string>();
  const vulnerabilities: Vulnerability[] = [];
  const notices: MaintenanceNotice[] = [];

  for (const ref of packages) {
    const key = versionKey(ref);
    const candidates: Advisory[] = [];
    for (const result of results) {
      const found = result?.advisories.get(key);
      if (!found) continue;
      checked.add(key);
      candidates.push(...found);
    }
    const affecting = candidates.filter((a) => isAffected(ref.ecosystem, ref.version, a));
    for (const group of groupByAlias(affecting)) {
      const kind = group.find((a) => a.informational)?.informational;
      if (kind)
        notices.push({ dependency: key, kind, advisory: group.find((a) => a.informational)! });
      // "unsound" describes a real defect; the other kinds are only notices.
      if (!kind || kind === 'unsound') vulnerabilities.push(merge(ref, group));
    }
  }
  vulnerabilities.sort(
    (a, b) =>
      Number(b.malicious) - Number(a.malicious) ||
      severityRank(b.severity) - severityRank(a.severity) ||
      (b.cvss?.score ?? 0) - (a.cvss?.score ?? 0) ||
      (a.id < b.id ? -1 : 1),
  );
  return { vulnerabilities, notices, failures, checked };
}
