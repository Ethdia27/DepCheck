import {
  getEcosystem,
  mapConcurrent,
  maxVersion,
  type PackageProfile,
  type PublishedVersion,
  type Sourced,
  sourced,
  type VersionRequirement,
} from '@depcheck/core';
import { type HttpClient, toGap } from '@depcheck/ingestion';
import { parseXml, xmlChildren } from '@depcheck/scanner';
import { normalizeRepositoryUrl } from '../repositories/url.js';
import {
  authHeaders,
  baseUrl,
  isoDate,
  type RegistryAdapter,
  type RegistryOptions,
} from '../types.js';

interface CatalogEntry {
  version: string;
  description?: string;
  published?: string;
  listed?: boolean;
  licenseExpression?: string;
  projectUrl?: string;
  deprecation?: { message?: string; reasons?: string[]; alternatePackage?: { id?: string } };
  dependencyGroups?: {
    targetFramework?: string;
    dependencies?: { id: string; range?: string }[];
  }[];
}
interface Leaf {
  catalogEntry: CatalogEntry;
}
interface Page {
  '@id': string;
  items?: Leaf[];
}

interface ReducedEntry extends PublishedVersion {
  projectUrl?: string;
  description?: string;
  groups: { framework: string; dependencies: [string, string][] }[];
}

function reduceEntry({ catalogEntry: e }: Leaf): ReducedEntry {
  const publishedAt = isoDate(e.published);
  const deprecation = e.deprecation;
  const message =
    deprecation &&
    [
      deprecation.message ??
        `Deprecated: ${(deprecation.reasons ?? ['no reason given']).join(', ')}`,
      ...(deprecation.alternatePackage?.id
        ? [`Suggested replacement: ${deprecation.alternatePackage.id}`]
        : []),
    ].join(' ');
  return {
    version: e.version.replace(/\+.*$/, ''),
    // Unlisted packages have their publish date reset to 1900.
    ...(publishedAt && !publishedAt.startsWith('1900') ? { publishedAt } : {}),
    ...(e.listed === false ? { yanked: true } : {}),
    ...(message ? { deprecated: message } : {}),
    ...(e.licenseExpression ? { license: e.licenseExpression } : {}),
    ...(e.projectUrl ? { projectUrl: e.projectUrl } : {}),
    ...(e.description ? { description: e.description } : {}),
    groups: (e.dependencyGroups ?? []).map((g) => ({
      framework: g.targetFramework ?? '',
      dependencies: (g.dependencies ?? []).map((d) => [d.id, d.range ?? '']),
    })),
  };
}

/** Ranks target frameworks by how likely a current project would use them. */
function frameworkRank(framework: string): number {
  const modern = /^net(\d+)\.\d+$/i.exec(framework);
  if (modern) return 1000 + Number(modern[1]);
  const standard = /^\.?netstandard(\d+)\.(\d+)$/i.exec(framework);
  if (standard) return 500 + Number(standard[1]) * 10 + Number(standard[2]);
  if (/netcoreapp/i.test(framework)) return 400;
  return framework === '' ? 100 : 0;
}

export class NuGetRegistry implements RegistryAdapter {
  readonly ecosystem = 'nuget';
  readonly source = 'nuget';
  readonly #base: string;

  constructor(
    private readonly http: HttpClient,
    private readonly options: RegistryOptions = {},
  ) {
    this.#base = baseUrl(options, 'https://api.nuget.org');
  }

  async #entries(name: string): Promise<Sourced<ReducedEntry[]>> {
    const request = { source: this.source, headers: authHeaders(this.options) };
    const index = await this.http.getJson(
      `${this.#base}/v3/registration5-gz-semver2/${encodeURIComponent(name.toLowerCase())}/index.json`,
      {
        ...request,
        reduce: {
          id: 'nuget-index-1',
          fn: (body) =>
            (JSON.parse(body) as { items: Page[] }).items.map((page) => ({
              url: page['@id'],
              entries: page.items?.map(reduceEntry) ?? null,
            })),
        },
      },
    );
    // Packages with many versions are split into pages that need fetching.
    const pages = await mapConcurrent(index.value, 4, async (page) => {
      if (page.entries) return page.entries;
      const { value } = await this.http.getJson(page.url, {
        ...request,
        reduce: {
          id: 'nuget-page-1',
          fn: (body) => (JSON.parse(body) as { items: Leaf[] }).items.map(reduceEntry),
        },
      });
      return value;
    });
    return sourced(pages.flat(), index.provenance);
  }

  async fetchProfile(
    name: string,
    { detail }: { detail: 'full' | 'basic' },
  ): Promise<PackageProfile> {
    const { value: entries, provenance } = await this.#entries(name);
    const { versioning } = getEcosystem('nuget');
    const listed = entries.filter((e) => !e.yanked).map((e) => e.version);
    const stable = listed.filter((v) => !versioning.isPrerelease(v));
    const latest = maxVersion(versioning, stable.length > 0 ? stable : listed);
    const newest = entries.find((e) => e.version === latest);
    const profile: PackageProfile = {
      ecosystem: 'nuget',
      name,
      ...(newest?.description ? { description: newest.description } : {}),
      versions: sourced(
        entries.map(({ groups, projectUrl: _url, description: _description, ...version }) => ({
          ...version,
          dependencyCount: new Set(groups.flatMap((g) => g.dependencies.map(([id]) => id))).size,
        })),
        provenance,
      ),
      ...(latest ? { latest: sourced(latest, provenance) } : {}),
      ...(newest?.license ? { license: sourced(newest.license, provenance) } : {}),
      ...(newest?.deprecated ? { deprecated: sourced(newest.deprecated, provenance) } : {}),
      gaps: newest?.license
        ? []
        : [
            {
              field: 'license',
              source: this.source,
              reason: 'not-provided',
              detail: 'The package has no SPDX licence expression',
            },
          ],
    };
    const fromProjectUrl = newest?.projectUrl && normalizeRepositoryUrl(newest.projectUrl);
    if (fromProjectUrl) profile.repository = sourced(fromProjectUrl, provenance);
    if (detail === 'full' && latest) {
      await Promise.all([this.#addRepository(profile, latest), this.#addOwners(profile)]);
    } else {
      profile.gaps.push({ field: 'maintainers', source: 'nuget-search', reason: 'limit-reached' });
    }
    if (!profile.repository) {
      profile.gaps.push({ field: 'repository', source: this.source, reason: 'not-provided' });
    }
    return profile;
  }

  async #addRepository(profile: PackageProfile, version: string): Promise<void> {
    const id = encodeURIComponent(profile.name.toLowerCase());
    const url = `${this.#base}/v3-flatcontainer/${id}/${encodeURIComponent(version.toLowerCase())}/${id}.nuspec`;
    try {
      const { value, provenance } = await this.http.request(url, {
        source: this.source,
        headers: authHeaders(this.options),
        ttlSeconds: 90 * 86_400,
        reduce: {
          id: 'nuspec-repository-1',
          fn: (body) => {
            const metadata = xmlChildren(parseXml(url, body, 'package'), 'metadata')[0];
            const repository = xmlChildren(metadata, 'repository')[0] as
              | Record<string, unknown>
              | undefined;
            const value = repository?.['@url'];
            return typeof value === 'string' ? value : null;
          },
        },
      });
      const normalized = value && normalizeRepositoryUrl(value);
      if (normalized) profile.repository = sourced(normalized, provenance);
    } catch (error) {
      if (!profile.repository) profile.gaps.push(toGap('repository', this.source, error));
    }
  }

  async #addOwners(profile: PackageProfile): Promise<void> {
    try {
      const { value, provenance } = await this.http.getJson<{
        data: { owners?: string[] | string }[];
      }>(
        `https://azuresearch-usnc.nuget.org/query?q=packageid:${encodeURIComponent(profile.name)}&prerelease=true&semVerLevel=2.0.0&take=1`,
        { source: 'nuget-search' },
      );
      const owners = value.data[0]?.owners;
      if (owners) profile.maintainers = sourced([owners].flat(), provenance);
      else
        profile.gaps.push({ field: 'maintainers', source: 'nuget-search', reason: 'not-provided' });
    } catch (error) {
      profile.gaps.push(toGap('maintainers', 'nuget-search', error));
    }
  }

  async fetchVersions(name: string): Promise<string[]> {
    return (await this.#entries(name)).value.filter((e) => !e.yanked).map((e) => e.version);
  }

  async fetchRequirements(name: string, version: string): Promise<VersionRequirement[]> {
    const { versioning } = getEcosystem('nuget');
    const entry = (await this.#entries(name)).value.find(
      (e) => versioning.compare(e.version, version) === 0,
    );
    const groups = [...(entry?.groups ?? [])].sort(
      (a, b) => frameworkRank(b.framework) - frameworkRank(a.framework),
    );
    return (groups[0]?.dependencies ?? []).map(([id, range]) => ({
      name: id,
      range,
      scope: 'production',
    }));
  }
}
