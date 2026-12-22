import {
  type DependencyScope,
  type DownloadStats,
  getEcosystem,
  maxVersion,
  type PackageProfile,
  type PublishedVersion,
  type Sourced,
  sourced,
  type VersionRequirement,
} from '@depcheck/core';
import { type HttpClient, toGap } from '@depcheck/ingestion';
import { normalizeRepositoryUrl } from '../repositories/url.js';
import {
  authHeaders,
  baseUrl,
  isoDate,
  type RegistryAdapter,
  type RegistryOptions,
} from '../types.js';

interface IndexEntry {
  vers: string;
  yanked: boolean;
  deps: { name: string; req: string; optional: boolean; kind?: string; package?: string }[];
}

interface CrateDocument {
  crate: { description?: string; repository?: string; recent_downloads?: number };
  versions: {
    num: string;
    created_at: string;
    yanked: boolean;
    yank_message?: string | null;
    license?: string;
    published_by?: { login?: string } | null;
    trustpub_data?: unknown;
  }[];
}

/** Path layout of the sparse index: https://doc.rust-lang.org/cargo/reference/registry-index.html */
export function indexPath(name: string): string {
  const n = name.toLowerCase();
  if (n.length <= 2) return `${n.length}/${n}`;
  if (n.length === 3) return `3/${n[0]}/${n}`;
  return `${n.slice(0, 2)}/${n.slice(2, 4)}/${n}`;
}

const KINDS: Record<string, DependencyScope> = {
  normal: 'production',
  dev: 'development',
  build: 'build',
};

export class CargoRegistry implements RegistryAdapter {
  readonly ecosystem = 'cargo';
  readonly source = 'crates-index';
  readonly #index: string;
  readonly #api = 'https://crates.io/api/v1';

  constructor(
    private readonly http: HttpClient,
    private readonly options: RegistryOptions = {},
  ) {
    this.#index = baseUrl(options, 'https://index.crates.io');
  }

  #entries(name: string): Promise<Sourced<IndexEntry[]>> {
    return this.http.request(`${this.#index}/${indexPath(name)}`, {
      source: this.source,
      headers: authHeaders(this.options),
      reduce: {
        id: 'crates-index-1',
        fn: (body) =>
          body
            .split('\n')
            .filter(Boolean)
            .map((line) => {
              const { vers, yanked, deps } = JSON.parse(line) as IndexEntry;
              return {
                vers,
                yanked,
                deps: deps.map(({ name: n, req, optional, kind, package: renamed }) => ({
                  name: renamed ?? n,
                  req,
                  optional,
                  ...(kind ? { kind } : {}),
                })),
              };
            }),
      },
    });
  }

  async fetchProfile(
    name: string,
    { detail }: { detail: 'full' | 'basic' },
  ): Promise<PackageProfile> {
    const index = await this.#entries(name);
    const { versioning } = getEcosystem('cargo');
    const usable = index.value.filter((e) => !e.yanked).map((e) => e.vers);
    const stable = usable.filter((v) => !versioning.isPrerelease(v));
    const latest = maxVersion(versioning, stable.length > 0 ? stable : usable);
    const profile: PackageProfile = {
      ecosystem: 'cargo',
      name,
      versions: sourced(
        index.value.map((e) => ({
          version: e.vers,
          yanked: e.yanked,
          dependencyCount: e.deps.filter((d) => d.kind !== 'dev' && !d.optional).length,
        })),
        index.provenance,
      ),
      ...(latest ? { latest: sourced(latest, index.provenance) } : {}),
      gaps: [],
    };
    if (detail === 'basic' || this.options.url) {
      // The API allows one request per second, so it is reserved for direct
      // dependencies. The index alone has no dates, licences or owners.
      for (const field of ['license', 'maintainers', 'repository', 'release-dates']) {
        profile.gaps.push({
          field,
          source: 'crates.io',
          reason: 'limit-reached',
          detail: 'Collected for direct dependencies only, to respect the crates.io crawler policy',
        });
      }
      return profile;
    }
    await Promise.all([this.#addDetails(profile), this.#addOwners(profile)]);
    return profile;
  }

  async #crate(name: string): Promise<Sourced<CrateDocument>> {
    return this.http.getJson(`${this.#api}/crates/${encodeURIComponent(name)}`, {
      source: 'crates.io',
      reduce: {
        id: 'crate-1',
        fn: (body): CrateDocument => {
          const doc = JSON.parse(body) as CrateDocument;
          const { description, repository, recent_downloads } = doc.crate;
          return {
            crate: {
              ...(description ? { description } : {}),
              ...(repository ? { repository } : {}),
              ...(recent_downloads === undefined ? {} : { recent_downloads }),
            },
            versions: doc.versions.map((v) => ({
              num: v.num,
              created_at: v.created_at,
              yanked: v.yanked,
              ...(v.yank_message ? { yank_message: v.yank_message } : {}),
              ...(v.license ? { license: v.license } : {}),
              ...(v.published_by?.login ? { published_by: { login: v.published_by.login } } : {}),
              ...(v.trustpub_data ? { trustpub_data: true } : {}),
            })),
          };
        },
      },
    });
  }

  async #addDetails(profile: PackageProfile): Promise<void> {
    try {
      const { value, provenance } = await this.#crate(profile.name);
      const details = new Map(value.versions.map((v) => [v.num, v]));
      const versions: PublishedVersion[] = profile.versions!.value.map((v) => {
        const d = details.get(v.version);
        if (!d) return v;
        const publishedAt = isoDate(d.created_at);
        return {
          ...v,
          ...(publishedAt ? { publishedAt } : {}),
          ...(d.license ? { license: d.license } : {}),
          ...(v.yanked ? { deprecated: d.yank_message ?? '' } : {}),
          ...(d.published_by?.login ? { publisher: d.published_by.login } : {}),
          hasAttestation: Boolean(d.trustpub_data),
        };
      });
      profile.versions = sourced(versions, provenance);
      if (value.crate.description) profile.description = value.crate.description.trim();
      const license = versions.find((v) => v.version === profile.latest?.value)?.license;
      if (license) profile.license = sourced(license, provenance);
      const repository = value.crate.repository && normalizeRepositoryUrl(value.crate.repository);
      if (repository) profile.repository = sourced(repository, provenance);
      else profile.gaps.push({ field: 'repository', source: 'crates.io', reason: 'not-provided' });
    } catch (error) {
      for (const field of ['license', 'repository', 'release-dates']) {
        profile.gaps.push(toGap(field, 'crates.io', error));
      }
    }
  }

  async #addOwners(profile: PackageProfile): Promise<void> {
    try {
      const { value, provenance } = await this.http.getJson<{ users: { login: string }[] }>(
        `${this.#api}/crates/${encodeURIComponent(profile.name)}/owners`,
        { source: 'crates.io' },
      );
      profile.maintainers = sourced(
        value.users.map((u) => u.login),
        provenance,
      );
    } catch (error) {
      profile.gaps.push(toGap('maintainers', 'crates.io', error));
    }
  }

  async fetchDownloads(name: string): Promise<Sourced<DownloadStats>> {
    const { value, provenance } = await this.#crate(name);
    return sourced({ recent: value.crate.recent_downloads ?? 0, periodDays: 90 }, provenance);
  }

  async fetchVersions(name: string): Promise<string[]> {
    return (await this.#entries(name)).value.filter((e) => !e.yanked).map((e) => e.vers);
  }

  async fetchRequirements(name: string, version: string): Promise<VersionRequirement[]> {
    const entry = (await this.#entries(name)).value.find((e) => e.vers === version);
    return (entry?.deps ?? [])
      .filter((d) => d.kind !== 'dev')
      .map((d) => ({
        name: d.name,
        range: d.req,
        scope: d.optional ? 'optional' : (KINDS[d.kind ?? 'normal'] ?? 'production'),
        optional: d.optional,
      }));
  }
}
