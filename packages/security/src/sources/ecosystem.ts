import {
  errorMessage,
  getEcosystem,
  mapConcurrent,
  type PackageVersionRef,
  type Severity,
  type Sourced,
  versionKey,
} from '@depcheck/core';
import type { HttpClient } from '@depcheck/ingestion';
import type { Advisory, AdvisoryQueryResult, AdvisorySource } from '../advisory.js';
import { parseComparatorRange, parseNuGetRange } from '../match.js';
import { severityFromLabel } from '../severity.js';

const empty = (): AdvisoryQueryResult => ({ advisories: new Map(), failures: [] });
const ghsaFrom = (url: string): string | null => /GHSA(?:-[0-9a-z]{4}){3}/i.exec(url)?.[0] ?? null;

function chunk<T>(items: readonly T[], size: number): T[][] {
  const chunks: T[][] = [];
  for (let i = 0; i < items.length; i += size) chunks.push(items.slice(i, i + size));
  return chunks;
}

interface NpmAdvisory {
  id: number;
  url: string;
  title: string;
  severity: string;
  vulnerable_versions: string;
  cwe?: string[];
  cvss?: { score?: number; vectorString?: string | null };
}

/** The endpoint behind `npm audit`. */
export class NpmAuditSource implements AdvisorySource {
  readonly source = 'npm-audit';
  constructor(
    private readonly http: HttpClient,
    private readonly registry = 'https://registry.npmjs.org',
  ) {}

  supports(ecosystem: string): boolean {
    return ecosystem === 'npm';
  }

  async query(packages: readonly PackageVersionRef[]): Promise<AdvisoryQueryResult> {
    const result = empty();
    await mapConcurrent(chunk(packages, 250), 4, async (batch) => {
      const body: Record<string, string[]> = {};
      for (const { name, version } of batch) body[name] = [...(body[name] ?? []), version];
      try {
        const { value, provenance } = await this.http.postJson<Record<string, NpmAdvisory[]>>(
          `${this.registry}/-/npm/v1/security/advisories/bulk`,
          body,
          { source: this.source, ttlSeconds: 6 * 3600 },
        );
        for (const ref of batch) {
          const advisories = (value[ref.name] ?? []).flatMap((a): Advisory[] => {
            const intervals = parseComparatorRange(a.vulnerable_versions);
            if (!intervals) return [];
            const { score, vectorString } = a.cvss ?? {};
            return [
              {
                id: ghsaFrom(a.url) ?? `npm:${a.id}`,
                aliases: [],
                summary: a.title,
                severity: severityFromLabel(a.severity) ?? 'unknown',
                ...(score && vectorString
                  ? { cvss: { score, vector: vectorString, version: vectorString.slice(5, 8) } }
                  : {}),
                cwes: a.cwe ?? [],
                malicious: (a.cwe ?? []).includes('CWE-506') && /^malware|malicious/i.test(a.title),
                references: [a.url],
                intervals,
                versions: [],
                provenance,
              },
            ];
          });
          result.advisories.set(versionKey(ref), advisories);
        }
      } catch (error) {
        result.failures.push({
          source: this.source,
          message: errorMessage(error),
          packages: batch.map(versionKey),
        });
      }
    });
    return result;
  }
}

interface PyPiVulnerability {
  id: string;
  aliases?: string[];
  summary?: string | null;
  details?: string | null;
  fixed_in?: string[];
  link?: string;
  withdrawn?: string | null;
}

/** Advisories PyPI attaches to each release, from the PyPA database. */
export class PyPiAdvisorySource implements AdvisorySource {
  readonly source = 'pypi-advisories';
  constructor(
    private readonly http: HttpClient,
    private readonly registry = 'https://pypi.org',
  ) {}

  supports(ecosystem: string): boolean {
    return ecosystem === 'pypi';
  }

  async query(packages: readonly PackageVersionRef[]): Promise<AdvisoryQueryResult> {
    const result = empty();
    await mapConcurrent(packages, 8, async (ref) => {
      const key = versionKey(ref);
      const url = `${this.registry}/pypi/${encodeURIComponent(ref.name)}/${encodeURIComponent(ref.version)}/json`;
      try {
        const { value, provenance } = await this.http.getJson(url, {
          source: this.source,
          ttlSeconds: 6 * 3600,
          reduce: {
            id: 'pypi-vulnerabilities-1',
            fn: (body) =>
              (JSON.parse(body) as { vulnerabilities?: PyPiVulnerability[] }).vulnerabilities ?? [],
          },
        });
        const advisories = value
          .filter((v) => !v.withdrawn)
          .map((v): Advisory => {
            const details = v.details?.trim();
            return {
              id: v.id,
              aliases: v.aliases ?? [],
              summary: v.summary || details?.split('\n')[0]?.slice(0, 200) || v.id,
              ...(details ? { details: details.slice(0, 2000) } : {}),
              severity: 'unknown',
              cwes: [],
              malicious: v.id.startsWith('MAL-'),
              references: v.link ? [v.link] : [],
              // PyPI answers for exactly this version and lists fixes only.
              versions: [ref.version],
              intervals: (v.fixed_in ?? []).map((fixed) => ({
                lower: fixed,
                lowerInclusive: false,
                upper: fixed,
                upperInclusive: false,
                fixed: true,
              })),
              provenance,
            };
          });
        result.advisories.set(key, advisories);
      } catch (error) {
        result.failures.push({
          source: this.source,
          message: errorMessage(error),
          packages: [key],
        });
      }
    });
    return result;
  }
}

type NuGetPage = Record<string, { url: string; severity: number; versions: string }[]>;
const NUGET_SEVERITY: Severity[] = ['low', 'medium', 'high', 'critical'];

/** The vulnerability resource used by NuGet Audit; downloaded as a whole. */
export class NuGetVulnerabilitySource implements AdvisorySource {
  readonly source = 'nuget-vulnerabilities';
  constructor(
    private readonly http: HttpClient,
    private readonly registry = 'https://api.nuget.org',
  ) {}

  supports(ecosystem: string): boolean {
    return ecosystem === 'nuget';
  }

  async query(packages: readonly PackageVersionRef[]): Promise<AdvisoryQueryResult> {
    const result = empty();
    let pages: Sourced<NuGetPage>[];
    try {
      const options = { source: this.source, ttlSeconds: 6 * 3600 };
      const index = await this.http.getJson<{ '@id': string }[]>(
        `${this.registry}/v3/vulnerabilities/index.json`,
        options,
      );
      pages = await Promise.all(
        index.value.map((page) => this.http.getJson<NuGetPage>(page['@id'], options)),
      );
    } catch (error) {
      result.failures.push({
        source: this.source,
        message: errorMessage(error),
        packages: packages.map(versionKey),
      });
      return result;
    }
    const { normalizeName } = getEcosystem('nuget');
    for (const ref of packages) {
      const byId = new Map<string, Advisory>();
      for (const { value, provenance } of pages) {
        for (const entry of value[normalizeName(ref.name)] ?? []) {
          const intervals = parseNuGetRange(entry.versions);
          if (!intervals) continue;
          const id = ghsaFrom(entry.url) ?? entry.url;
          const existing = byId.get(id);
          if (existing) existing.intervals.push(...intervals);
          else {
            byId.set(id, {
              id,
              aliases: [],
              summary: `Known vulnerability in ${ref.name} (${id})`,
              severity: NUGET_SEVERITY[entry.severity] ?? 'unknown',
              cwes: [],
              malicious: false,
              references: [entry.url],
              intervals,
              versions: [],
              provenance,
            });
          }
        }
      }
      result.advisories.set(versionKey(ref), [...byId.values()]);
    }
    return result;
  }
}

interface GitHubAdvisory {
  ghsa_id: string;
  cve_id?: string | null;
  summary: string;
  description?: string | null;
  type: string;
  severity: string;
  html_url: string;
  published_at?: string;
  updated_at?: string;
  withdrawn_at?: string | null;
  cwes?: { cwe_id: string }[] | null;
  cvss?: { score?: number | null; vector_string?: string | null } | null;
  references?: string[] | null;
  vulnerabilities?:
    | {
        package: { ecosystem: string; name: string };
        vulnerable_version_range?: string | null;
        first_patched_version?: string | null;
      }[]
    | null;
}

/** GitHub's global advisory API, including its malware advisories. */
export class GitHubAdvisorySource implements AdvisorySource {
  readonly source = 'github-advisories';
  constructor(
    private readonly http: HttpClient,
    private readonly token?: string,
  ) {}

  supports(ecosystem: string): boolean {
    return getEcosystem(ecosystem).githubEcosystem !== undefined;
  }

  async query(packages: readonly PackageVersionRef[]): Promise<AdvisoryQueryResult> {
    const result = empty();
    const byEcosystem = Map.groupBy(packages, (p) => p.ecosystem);
    for (const [ecosystem, refs] of byEcosystem) {
      await mapConcurrent(chunk(refs, 30), 2, async (batch) => {
        for (const ref of batch) result.advisories.set(versionKey(ref), []);
        for (const type of ['reviewed', 'malware']) {
          await this.#collect(ecosystem, type, batch, result);
        }
      });
    }
    return result;
  }

  async #collect(
    ecosystem: string,
    type: string,
    batch: PackageVersionRef[],
    result: AdvisoryQueryResult,
  ): Promise<void> {
    const definition = getEcosystem(ecosystem);
    const affects = batch.map((p) => `${p.name}@${p.version}`).join(',');
    const query = new URLSearchParams({
      ecosystem: definition.githubEcosystem!,
      type,
      affects,
      per_page: '100',
    });
    try {
      const { value, provenance } = await this.http.getJson<GitHubAdvisory[]>(
        `https://api.github.com/advisories?${query}`,
        {
          source: this.source,
          ttlSeconds: 6 * 3600,
          headers: {
            accept: 'application/vnd.github+json',
            'x-github-api-version': '2022-11-28',
            ...(this.token ? { authorization: `Bearer ${this.token}` } : {}),
          },
        },
      );
      // A full page may be cut off. Halving the batch avoids cursor paging.
      if (value.length === 100 && batch.length > 1) {
        const middle = Math.ceil(batch.length / 2);
        await this.#collect(ecosystem, type, batch.slice(0, middle), result);
        await this.#collect(ecosystem, type, batch.slice(middle), result);
        return;
      }
      for (const ref of batch) {
        const wanted = definition.normalizeName(ref.name);
        for (const a of value) {
          if (a.withdrawn_at) continue;
          const intervals = (a.vulnerabilities ?? [])
            .filter(
              (v) =>
                v.package.ecosystem === definition.githubEcosystem &&
                definition.normalizeName(v.package.name) === wanted,
            )
            .flatMap(
              (v) =>
                parseComparatorRange(v.vulnerable_version_range ?? '', v.first_patched_version) ??
                [],
            );
          if (intervals.length === 0) continue;
          const { score, vector_string: vector } = a.cvss ?? {};
          result.advisories.get(versionKey(ref))!.push({
            id: a.ghsa_id,
            aliases: a.cve_id ? [a.cve_id] : [],
            summary: a.summary,
            ...(a.description ? { details: a.description.slice(0, 2000) } : {}),
            severity: severityFromLabel(a.severity) ?? 'unknown',
            ...(score && vector ? { cvss: { score, vector, version: vector.slice(5, 8) } } : {}),
            cwes: (a.cwes ?? []).map((c) => c.cwe_id),
            malicious: a.type === 'malware',
            ...(a.published_at ? { publishedAt: a.published_at } : {}),
            ...(a.updated_at ? { modifiedAt: a.updated_at } : {}),
            references: [a.html_url, ...(a.references ?? [])].slice(0, 12),
            intervals,
            versions: [],
            provenance,
          });
        }
      }
    } catch (error) {
      result.failures.push({
        source: this.source,
        message: errorMessage(error),
        packages: batch.map(versionKey),
      });
    }
  }
}
