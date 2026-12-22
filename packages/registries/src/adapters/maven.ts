import {
  assessLicense,
  getEcosystem,
  maxVersion,
  type PackageProfile,
  type PublishedVersion,
  type Sourced,
  sourced,
  type VersionRequirement,
} from '@depcheck/core';
import { type HttpClient, toGap } from '@depcheck/ingestion';
import { type PomModel, parsePom, parseXml, xmlChildren } from '@depcheck/scanner';
import { normalizeRepositoryUrl } from '../repositories/url.js';
import { type EffectivePom, MavenModelBuilder } from '../resolution/maven-model.js';
import {
  authHeaders,
  baseUrl,
  isoDate,
  type RegistryAdapter,
  type RegistryOptions,
} from '../types.js';

/** Extracts `version → date` from Maven Central's directory listing. */
export function parseListing(html: string): Record<string, string> {
  const dates: Record<string, string> = {};
  for (const m of html.matchAll(
    /<a href="([^"/]+)\/"[^>]*>[^<]*<\/a>\s+(\d{4}-\d{2}-\d{2} \d{2}:\d{2})/g,
  )) {
    const date = isoDate(`${m[2]!.replace(' ', 'T')}:00Z`);
    if (date) dates[decodeURIComponent(m[1]!)] = date;
  }
  return dates;
}

export class MavenRegistry implements RegistryAdapter {
  readonly ecosystem = 'maven';
  readonly source = 'maven-central';
  readonly models: MavenModelBuilder;
  readonly #base: string;

  constructor(
    private readonly http: HttpClient,
    private readonly options: RegistryOptions = {},
  ) {
    this.#base = baseUrl(options, 'https://repo1.maven.org/maven2');
    this.models = new MavenModelBuilder((g, a, v) => this.#pom(g, a, v).then((p) => p.value));
  }

  #directory(name: string): string {
    const [group, artifact] = name.split(':');
    return `${this.#base}/${group!.split('.').map(encodeURIComponent).join('/')}/${encodeURIComponent(artifact ?? '')}`;
  }

  #pom(groupId: string, artifactId: string, version: string): Promise<Sourced<PomModel>> {
    const directory = this.#directory(`${groupId}:${artifactId}`);
    const v = encodeURIComponent(version);
    const url = `${directory}/${v}/${encodeURIComponent(artifactId)}-${v}.pom`;
    return this.http.request(url, {
      source: this.source,
      headers: authHeaders(this.options),
      // Released POMs are immutable.
      ttlSeconds: 90 * 86_400,
      reduce: { id: 'pom-1', fn: (body) => parsePom(url, body) },
    });
  }

  #metadata(name: string): Promise<Sourced<string[]>> {
    const url = `${this.#directory(name)}/maven-metadata.xml`;
    return this.http.request(url, {
      source: this.source,
      headers: authHeaders(this.options),
      reduce: {
        id: 'maven-metadata-1',
        fn: (body) => {
          const versioning = xmlChildren(parseXml(url, body, 'metadata'), 'versioning')[0];
          return xmlChildren(xmlChildren(versioning, 'versions')[0], 'version').filter(
            (v): v is string => typeof v === 'string',
          );
        },
      },
    });
  }

  async fetchProfile(
    name: string,
    { installed, detail }: { installed: readonly string[]; detail: 'full' | 'basic' },
  ): Promise<PackageProfile> {
    const { value: versions, provenance } = await this.#metadata(name);
    const { versioning } = getEcosystem('maven');
    const stable = versions.filter((v) => !versioning.isPrerelease(v));
    const latest = maxVersion(versioning, stable.length > 0 ? stable : versions);
    const published = new Map<string, PublishedVersion>(versions.map((v) => [v, { version: v }]));
    const profile: PackageProfile = {
      ecosystem: 'maven',
      name,
      ...(latest ? { latest: sourced(latest, provenance) } : {}),
      gaps: [
        {
          field: 'maintainers',
          source: this.source,
          reason: 'not-supported',
          detail: 'Maven Central does not publish who may release an artifact',
        },
      ],
    };

    if (detail === 'full' && !this.options.url) {
      try {
        const listing = await this.http.request(`${this.#directory(name)}/`, {
          source: this.source,
          reduce: { id: 'maven-listing-1', fn: parseListing },
        });
        for (const [version, date] of Object.entries(listing.value)) {
          const entry = published.get(version);
          if (entry) entry.publishedAt = date;
        }
      } catch (error) {
        profile.gaps.push(toGap('release-dates', this.source, error));
      }
    } else {
      profile.gaps.push({ field: 'release-dates', source: this.source, reason: 'limit-reached' });
    }

    const [groupId, artifactId] = name.split(':') as [string, string];
    for (const version of installed.length > 0 ? installed : latest ? [latest] : []) {
      try {
        const pom = await this.#pom(groupId, artifactId, version);
        const effective = await this.models.effective(pom.value);
        const entry = published.get(version) ?? { version };
        published.set(version, entry);
        const names = effective.licenses.flatMap((l) => l.name ?? []);
        // Several <license> elements mean the user may choose.
        if (names.length > 0) {
          entry.license = names.length === 1 ? names[0]! : combineLicenses(names);
          profile.license = sourced(entry.license, pom.provenance);
        }
        entry.dependencyCount = effective.dependencies.filter(
          (d) => !d.optional && ['compile', 'runtime'].includes(d.scope),
        ).length;
        const repository = effective.scmUrl && normalizeRepositoryUrl(effective.scmUrl);
        if (repository) profile.repository = sourced(repository, pom.provenance);
        const { relocation } = effective;
        if (relocation) {
          const target = `${relocation.groupId ?? groupId}:${relocation.artifactId ?? artifactId}`;
          profile.deprecated = sourced(`Relocated to ${target}`, pom.provenance);
        }
      } catch (error) {
        profile.gaps.push(toGap('license', this.source, error));
      }
    }
    if (!profile.repository) {
      profile.gaps.push({ field: 'repository', source: this.source, reason: 'not-provided' });
    }
    profile.versions = sourced([...published.values()], provenance);
    return profile;
  }

  async fetchVersions(name: string): Promise<string[]> {
    return (await this.#metadata(name)).value;
  }

  async loadEffective(name: string, version: string): Promise<EffectivePom> {
    const [groupId, artifactId] = name.split(':') as [string, string];
    return this.models.effective((await this.#pom(groupId, artifactId, version)).value);
  }

  async fetchRequirements(name: string, version: string): Promise<VersionRequirement[]> {
    const { dependencies } = await this.loadEffective(name, version);
    return dependencies
      .filter((d) => d.scope === 'compile' || d.scope === 'runtime')
      .map((d) => ({
        name: `${d.groupId}:${d.artifactId}`,
        range: d.version ?? '',
        scope: d.optional ? 'optional' : 'production',
        optional: d.optional,
      }));
  }
}

/** Joins licence names into an SPDX expression when all of them are known. */
function combineLicenses(names: string[]): string {
  const ids = names.map((n) => assessLicense(n).expression);
  return ids.every((id): id is string => id !== null) ? ids.join(' OR ') : names.join('; ');
}
