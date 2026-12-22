import {
  daysBetween,
  type Ecosystem,
  errorMessage,
  getEcosystem,
  groupBy,
  hasEcosystem,
  mapConcurrent,
  type PackageVersionRef,
  versionKey,
} from '@depcheck/core';
import type { HttpClient } from '@depcheck/ingestion';
import type { Advisory, AdvisoryQueryResult, AdvisorySource } from '../advisory.js';
import type { OfflineDatabase } from '../database.js';
import { type OsvRecord, osvToAdvisory } from '../osv.js';

const API = 'https://api.osv.dev/v1';
const BATCH = 500;

interface BatchResponse {
  results: { vulns?: { id: string; modified: string }[]; next_page_token?: string }[];
}

/** The hosted OSV API. Package names and versions are sent to osv.dev. */
export class OsvApiSource implements AdvisorySource {
  readonly source = 'osv';
  constructor(private readonly http: HttpClient) {}

  supports(ecosystem: string): boolean {
    return hasEcosystem(ecosystem);
  }

  async query(packages: readonly PackageVersionRef[]): Promise<AdvisoryQueryResult> {
    const result: AdvisoryQueryResult = { advisories: new Map(), failures: [] };
    const batches: PackageVersionRef[][] = [];
    for (let i = 0; i < packages.length; i += BATCH) batches.push(packages.slice(i, i + BATCH));
    await mapConcurrent(batches, 4, async (batch) => {
      try {
        const matches = await this.#match(batch);
        const ids = [...new Set([...matches.values()].flat())];
        const records = new Map(
          await mapConcurrent(ids, 8, async (id) => {
            const url = `${API}/vulns/${encodeURIComponent(id)}`;
            return [id, await this.http.getJson<OsvRecord>(url, { source: this.source })] as const;
          }),
        );
        for (const ref of batch) {
          const key = versionKey(ref);
          const advisories = (matches.get(key) ?? []).flatMap((id): Advisory[] => {
            const record = records.get(id)!;
            const advisory = osvToAdvisory(
              record.value,
              ref.ecosystem,
              ref.name,
              record.provenance,
            );
            return advisory ? [advisory] : [];
          });
          result.advisories.set(key, advisories);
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

  async #match(batch: PackageVersionRef[]): Promise<Map<string, string[]>> {
    const matches = new Map<string, string[]>();
    let pending = batch.map((ref) => ({ ref, token: undefined as string | undefined }));
    while (pending.length > 0) {
      const { value } = await this.http.postJson<BatchResponse>(
        `${API}/querybatch`,
        {
          queries: pending.map(({ ref, token }) => ({
            package: { ecosystem: getEcosystem(ref.ecosystem).osvEcosystem, name: ref.name },
            version: ref.version,
            ...(token ? { page_token: token } : {}),
          })),
        },
        { source: this.source, ttlSeconds: 6 * 3600 },
      );
      const next: typeof pending = [];
      for (const [index, entry] of value.results.entries()) {
        const { ref } = pending[index]!;
        const key = versionKey(ref);
        matches.set(key, [...(matches.get(key) ?? []), ...(entry.vulns ?? []).map((v) => v.id)]);
        if (entry.next_page_token) next.push({ ref, token: entry.next_page_token });
      }
      pending = next;
    }
    return matches;
  }
}

/** Looks advisories up in the local copy of the OSV export. */
export class OsvOfflineSource implements AdvisorySource {
  readonly source = 'osv-offline';
  constructor(private readonly database: OfflineDatabase) {}

  supports(ecosystem: string): boolean {
    return hasEcosystem(ecosystem);
  }

  async query(packages: readonly PackageVersionRef[]): Promise<AdvisoryQueryResult> {
    const result: AdvisoryQueryResult = { advisories: new Map(), failures: [] };
    for (const [ecosystem, refs] of groupBy(packages, (p) => p.ecosystem)) {
      const info = await this.database.info(ecosystem);
      if (!info) {
        result.failures.push({
          source: this.source,
          message: `No offline database for ${ecosystem}; run "depcheck db update ${ecosystem}"`,
          packages: refs.map(versionKey),
        });
        continue;
      }
      await mapConcurrent(refs, 32, async (ref) => {
        const records = await this.database.lookup(ecosystem, ref.name);
        const advisories = records.flatMap((record): Advisory[] => {
          const advisory = osvToAdvisory(record, ecosystem, ref.name, {
            source: this.source,
            url: `https://osv.dev/vulnerability/${record.id}`,
            fetchedAt: info.updatedAt,
            cached: true,
          });
          return advisory ? [advisory] : [];
        });
        result.advisories.set(versionKey(ref), advisories);
      });
    }
    return result;
  }
}

/** After this many days `auto` prefers the API over the local copy. */
const FRESH_DAYS = 3;

/** Uses a fresh local copy, then the API, then whatever local copy exists. */
export class OsvAutoSource implements AdvisorySource {
  readonly source = 'osv';
  readonly #api: OsvApiSource;
  readonly #offline: OsvOfflineSource;
  constructor(
    http: HttpClient,
    private readonly database: OfflineDatabase,
  ) {
    this.#api = new OsvApiSource(http);
    this.#offline = new OsvOfflineSource(database);
  }

  supports(ecosystem: string): boolean {
    return hasEcosystem(ecosystem);
  }

  async query(packages: readonly PackageVersionRef[]): Promise<AdvisoryQueryResult> {
    const local: PackageVersionRef[] = [];
    const remote: PackageVersionRef[] = [];
    const available = new Set<Ecosystem>();
    for (const [ecosystem, refs] of groupBy(packages, (p) => p.ecosystem)) {
      const info = await this.database.info(ecosystem);
      if (info) available.add(ecosystem);
      const fresh = info && daysBetween(info.updatedAt, new Date()) <= FRESH_DAYS;
      (fresh ? local : remote).push(...refs);
    }
    const [fromLocal, fromApi] = await Promise.all([
      this.#offline.query(local),
      remote.length > 0 ? this.#api.query(remote) : { advisories: new Map(), failures: [] },
    ]);
    const failed = new Set(fromApi.failures.flatMap((f) => f.packages));
    const fallback = remote.filter((r) => failed.has(versionKey(r)) && available.has(r.ecosystem));
    const recovered = await this.#offline.query(fallback);
    const covered = new Set(fallback.map(versionKey));
    return {
      advisories: new Map([
        ...fromLocal.advisories,
        ...fromApi.advisories,
        ...recovered.advisories,
      ]),
      failures: [...fromLocal.failures, ...fromApi.failures]
        .map((f) => ({ ...f, packages: f.packages.filter((p) => !covered.has(p)) }))
        .filter((f) => f.packages.length > 0),
    };
  }
}
