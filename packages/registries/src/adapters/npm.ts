import {
  DepCheckError,
  type DownloadStats,
  type PackageProfile,
  type PublishedVersion,
  type Sourced,
  sourced,
  type VersionRequirement,
} from '@depcheck/core';
import type { HttpClient } from '@depcheck/ingestion';
import { normalizeRepositoryUrl } from '../repositories/url.js';
import {
  authHeaders,
  baseUrl,
  DOWNLOADS_MAX_WAIT_MS,
  downloadTrend,
  isoDate,
  type RegistryAdapter,
  type RegistryOptions,
} from '../types.js';

interface Packument {
  description?: string;
  'dist-tags'?: Record<string, string>;
  time?: Record<string, string>;
  license?: unknown;
  licenses?: unknown;
  repository?: { url?: string } | string;
  maintainers?: { name?: string }[];
  versions?: Record<string, PackumentVersion>;
}
interface PackumentVersion {
  license?: unknown;
  licenses?: unknown;
  deprecated?: unknown;
  scripts?: Record<string, string>;
  hasInstallScript?: boolean;
  dependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
  peerDependencies?: Record<string, string>;
  peerDependenciesMeta?: Record<string, { optional?: boolean }>;
  _npmUser?: { name?: string; trustedPublisher?: unknown };
  dist?: { attestations?: unknown };
}

interface ReducedPackument {
  description?: string;
  latest?: string;
  license?: string;
  repository?: string;
  maintainers: string[];
  versions: PublishedVersion[];
}

/** Old packages declare `{type, url}` objects or arrays of them. */
function licenseText(entry: { license?: unknown; licenses?: unknown }): string | undefined {
  const read = (value: unknown): string | undefined => {
    if (typeof value === 'string') return value;
    if (Array.isArray(value)) {
      const parts = value.map(read).filter((v): v is string => v !== undefined);
      return parts.length > 1 ? `(${parts.join(' OR ')})` : parts[0];
    }
    const type = (value as { type?: unknown } | null | undefined)?.type;
    return typeof type === 'string' ? type : undefined;
  };
  return read(entry.license) ?? read(entry.licenses);
}

export function reducePackument(body: string): ReducedPackument {
  const doc = JSON.parse(body) as Packument;
  const latest = doc['dist-tags']?.latest;
  const repository = typeof doc.repository === 'string' ? doc.repository : doc.repository?.url;
  const license = licenseText(doc);
  return {
    ...(doc.description ? { description: doc.description } : {}),
    ...(latest ? { latest } : {}),
    ...(license ? { license } : {}),
    ...(repository ? { repository } : {}),
    maintainers: (doc.maintainers ?? []).flatMap((m) => (m.name ? [m.name] : [])),
    versions: Object.entries(doc.versions ?? {}).map(([version, v]) => {
      const publishedAt = isoDate(doc.time?.[version]);
      const versionLicense = licenseText(v);
      const scripts = v.scripts ?? {};
      const trusted = v._npmUser?.trustedPublisher !== undefined;
      return {
        version,
        ...(publishedAt ? { publishedAt } : {}),
        // Publishers "undeprecate" by setting an empty message.
        ...(typeof v.deprecated === 'string' && v.deprecated !== ''
          ? { deprecated: v.deprecated }
          : {}),
        ...(versionLicense ? { license: versionLicense } : {}),
        hasInstallScript: Boolean(
          v.hasInstallScript ?? (scripts.preinstall || scripts.install || scripts.postinstall),
        ),
        // CI publishing hides the person, so there is no publisher to compare.
        ...(v._npmUser?.name && !trusted ? { publisher: v._npmUser.name } : {}),
        hasAttestation: trusted || v.dist?.attestations !== undefined,
        dependencyCount: Object.keys(v.dependencies ?? {}).length,
      };
    }),
  };
}

type RequirementTable = Record<string, VersionRequirement[]>;

function reduceRequirements(body: string): RequirementTable {
  const doc = JSON.parse(body) as Packument;
  return Object.fromEntries(
    Object.entries(doc.versions ?? {}).map(([version, v]) => {
      const optional = v.optionalDependencies ?? {};
      return [
        version,
        [
          ...Object.entries(v.dependencies ?? {})
            .filter(([name]) => !(name in optional))
            .map(([name, range]) => ({ name, range, scope: 'production' as const })),
          ...Object.entries(optional).map(([name, range]) => ({
            name,
            range,
            scope: 'optional' as const,
            optional: true,
          })),
          ...Object.entries(v.peerDependencies ?? {}).map(([name, range]) => ({
            name,
            range,
            scope: 'peer' as const,
            optional: v.peerDependenciesMeta?.[name]?.optional === true,
          })),
        ],
      ];
    }),
  );
}

interface DailyDownloads {
  downloads: { downloads: number }[];
}
const npmDownloads = (value: DailyDownloads): DownloadStats =>
  downloadTrend(value.downloads.map((d) => d.downloads));

interface DownloadBatch {
  names: string[];
  result?: Promise<Sourced<Record<string, DownloadStats>>>;
}
/** Documented limit for asking about several packages at once. */
const MAX_BATCH = 128;

export class NpmRegistry implements RegistryAdapter {
  readonly ecosystem = 'npm';
  readonly source = 'npm-registry';
  readonly #base: string;
  readonly #batches = new Map<string, DownloadBatch>();

  constructor(
    private readonly http: HttpClient,
    private readonly options: RegistryOptions = {},
  ) {
    this.#base = baseUrl(options, 'https://registry.npmjs.org');
  }

  #url(name: string): string {
    return `${this.#base}/${name.replace('/', '%2f')}`;
  }

  async fetchProfile(name: string): Promise<PackageProfile> {
    const { value, provenance } = await this.http.getJson(this.#url(name), {
      source: this.source,
      headers: authHeaders(this.options),
      reduce: { id: 'npm-packument-3', fn: reducePackument },
    });
    const latest = value.versions.find((v) => v.version === value.latest);
    const repository = value.repository ? normalizeRepositoryUrl(value.repository) : null;
    const allDeprecated =
      value.versions.length > 0 && latest?.deprecated !== undefined ? latest.deprecated : undefined;
    return {
      ecosystem: 'npm',
      name,
      ...(value.description ? { description: value.description } : {}),
      versions: sourced(value.versions, provenance),
      ...(value.latest ? { latest: sourced(value.latest, provenance) } : {}),
      ...(value.license ? { license: sourced(value.license, provenance) } : {}),
      maintainers: sourced(value.maintainers, provenance),
      ...(repository ? { repository: sourced(repository, provenance) } : {}),
      ...(allDeprecated ? { deprecated: sourced(allDeprecated, provenance) } : {}),
      gaps: repository
        ? []
        : [{ field: 'repository', source: this.source, reason: 'not-provided' }],
    };
  }

  planDownloads(names: readonly string[]): void {
    // Scoped packages can only be asked about one by one.
    const plain = [...new Set(names)].filter((n) => !n.startsWith('@')).sort();
    this.#batches.clear();
    // A batch of one gets an answer of a different shape.
    for (let i = 0; plain.length - i > 1; i += MAX_BATCH) {
      const batch = { names: plain.slice(i, i + MAX_BATCH) };
      for (const name of batch.names) this.#batches.set(name, batch);
    }
  }

  async fetchDownloads(name: string): Promise<Sourced<DownloadStats>> {
    const batch = this.#batches.get(name);
    if (!batch) {
      return this.#downloads(name, 'npm-downloads-1', (body) =>
        npmDownloads(JSON.parse(body) as DailyDownloads),
      );
    }
    batch.result ??= this.#downloads(batch.names.join(','), 'npm-downloads-batch-1', (body) =>
      Object.fromEntries(
        Object.entries(JSON.parse(body) as Record<string, DailyDownloads | null>).flatMap(
          ([key, value]) => (value ? [[key, npmDownloads(value)]] : []),
        ),
      ),
    );
    const { value, provenance } = await batch.result;
    if (!Object.hasOwn(value, name)) {
      throw new DepCheckError('NOT_FOUND', `npm has no download numbers for ${name}`);
    }
    return sourced(value[name]!, provenance);
  }

  #downloads<T>(names: string, id: string, fn: (body: string) => T): Promise<Sourced<T>> {
    // Two 28-day periods, so weekday effects cancel out. The API lags a day.
    const day = 86_400_000;
    const format = (time: number) => new Date(time).toISOString().slice(0, 10);
    const end = Date.now() - 2 * day;
    return this.http.getJson<T>(
      `https://api.npmjs.org/downloads/range/${format(end - 55 * day)}:${format(end)}/${names}`,
      { source: 'npm-downloads', maxWaitMs: DOWNLOADS_MAX_WAIT_MS, reduce: { id, fn } },
    );
  }

  async #requirements(name: string): Promise<RequirementTable> {
    const { value } = await this.http.getJson(this.#url(name), {
      source: this.source,
      headers: { ...authHeaders(this.options), accept: 'application/vnd.npm.install-v1+json' },
      reduce: { id: 'npm-requirements-1', fn: reduceRequirements },
    });
    return value;
  }

  async fetchVersions(name: string): Promise<string[]> {
    return Object.keys(await this.#requirements(name));
  }

  async fetchRequirements(name: string, version: string): Promise<VersionRequirement[]> {
    return (await this.#requirements(name))[version] ?? [];
  }
}
