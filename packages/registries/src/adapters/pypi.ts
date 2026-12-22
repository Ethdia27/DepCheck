import {
  type DownloadStats,
  type PackageProfile,
  type PublishedVersion,
  type Sourced,
  sourced,
  type VersionRequirement,
} from '@depcheck/core';
import type { HttpClient } from '@depcheck/ingestion';
import { parsePep508 } from '@depcheck/scanner';
import { normalizeRepositoryUrl } from '../repositories/url.js';
import { evaluateMarker } from '../resolution/markers.js';
import {
  authHeaders,
  baseUrl,
  DOWNLOADS_MAX_WAIT_MS,
  downloadTrend,
  isoDate,
  type RegistryAdapter,
  type RegistryOptions,
} from '../types.js';

interface PyPiInfo {
  version?: string;
  summary?: string | null;
  license?: string | null;
  license_expression?: string | null;
  classifiers?: string[];
  home_page?: string | null;
  project_urls?: Record<string, string> | null;
  requires_dist?: string[] | null;
  yanked?: boolean;
}
interface PyPiDocument {
  info: PyPiInfo;
  releases?: Record<
    string,
    { upload_time_iso_8601?: string; yanked?: boolean; yanked_reason?: string | null }[]
  >;
  ownership?: { roles?: { user?: string }[]; organization?: string | null };
}

interface ReducedProject {
  description?: string;
  latest?: string;
  license?: string;
  repository?: string;
  maintainers?: string[];
  inactive: boolean;
  versions: PublishedVersion[];
}

const CLASSIFIER_LICENSES: Record<string, string> = {
  'MIT License': 'MIT',
  'MIT No Attribution License (MIT-0)': 'MIT-0',
  'Apache Software License': 'Apache-2.0',
  'BSD License': 'BSD-3-Clause',
  'ISC License (ISCL)': 'ISC',
  'Python Software Foundation License': 'PSF-2.0',
  'Mozilla Public License 2.0 (MPL 2.0)': 'MPL-2.0',
  'Mozilla Public License 1.1 (MPL 1.1)': 'MPL-1.1',
  'GNU General Public License v2 (GPLv2)': 'GPL-2.0-only',
  'GNU General Public License v2 or later (GPLv2+)': 'GPL-2.0-or-later',
  'GNU General Public License v3 (GPLv3)': 'GPL-3.0-only',
  'GNU General Public License v3 or later (GPLv3+)': 'GPL-3.0-or-later',
  'GNU Lesser General Public License v2 (LGPLv2)': 'LGPL-2.0-only',
  'GNU Lesser General Public License v2 or later (LGPLv2+)': 'LGPL-2.0-or-later',
  'GNU Lesser General Public License v3 (LGPLv3)': 'LGPL-3.0-only',
  'GNU Lesser General Public License v3 or later (LGPLv3+)': 'LGPL-3.0-or-later',
  'GNU Affero General Public License v3': 'AGPL-3.0-only',
  'GNU Affero General Public License v3 or later (AGPLv3+)': 'AGPL-3.0-or-later',
  'The Unlicense (Unlicense)': 'Unlicense',
  'zlib/libpng License': 'Zlib',
  'Other/Proprietary License': 'proprietary',
};

/**
 * The `license` field is free text and sometimes holds the whole licence, so
 * the SPDX field wins, then short text, then trove classifiers.
 */
function license(info: PyPiInfo): string | undefined {
  if (info.license_expression) return info.license_expression;
  const classified = (info.classifiers ?? [])
    .filter((c) => c.startsWith('License :: '))
    .flatMap((c) => CLASSIFIER_LICENSES[c.split(' :: ').at(-1)!] ?? []);
  const text = info.license?.trim();
  if (text && text.length <= 64 && !/^(unknown|bsd|gpl|lgpl)$/i.test(text)) return text;
  if (classified.length > 0) return [...new Set(classified)].join(' OR ');
  return text && text.length <= 64 && !/^unknown$/i.test(text) ? text : undefined;
}

function repository(info: PyPiInfo): string | undefined {
  const urls = Object.entries(info.project_urls ?? {});
  const preferred = urls.filter(([label]) => /source|repo|code|github|gitlab/i.test(label));
  for (const [, url] of [...preferred, ...urls, ['', info.home_page ?? ''] as const]) {
    const normalized = normalizeRepositoryUrl(url);
    if (normalized) return normalized;
  }
  return undefined;
}

function reduceProject(body: string): ReducedProject {
  const doc = JSON.parse(body) as PyPiDocument;
  const licenseName = license(doc.info);
  const url = repository(doc.info);
  const owners = doc.ownership
    ? [...new Set((doc.ownership.roles ?? []).flatMap((r) => (r.user ? [r.user] : [])))]
    : undefined;
  return {
    ...(doc.info.summary ? { description: doc.info.summary } : {}),
    ...(doc.info.version ? { latest: doc.info.version } : {}),
    ...(licenseName ? { license: licenseName } : {}),
    ...(url ? { repository: url } : {}),
    ...(owners ? { maintainers: owners } : {}),
    inactive: (doc.info.classifiers ?? []).includes('Development Status :: 7 - Inactive'),
    // Releases without files cannot be installed.
    versions: Object.entries(doc.releases ?? {})
      .filter(([, files]) => files.length > 0)
      .map(([version, files]) => {
        const publishedAt = isoDate(files[0]!.upload_time_iso_8601);
        const yanked = files.every((f) => f.yanked);
        return {
          version,
          ...(publishedAt ? { publishedAt } : {}),
          ...(yanked ? { yanked, deprecated: files[0]!.yanked_reason ?? '' } : {}),
        };
      }),
  };
}

export class PyPiRegistry implements RegistryAdapter {
  readonly ecosystem = 'pypi';
  readonly source = 'pypi';
  readonly #base: string;

  constructor(
    private readonly http: HttpClient,
    private readonly options: RegistryOptions = {},
  ) {
    this.#base = baseUrl(options, 'https://pypi.org');
  }

  #project(name: string): Promise<Sourced<ReducedProject>> {
    return this.http.getJson(`${this.#base}/pypi/${encodeURIComponent(name)}/json`, {
      source: this.source,
      headers: authHeaders(this.options),
      reduce: { id: 'pypi-project-2', fn: reduceProject },
    });
  }

  async fetchProfile(name: string): Promise<PackageProfile> {
    const { value, provenance } = await this.#project(name);
    const gap = (field: string) => ({
      field,
      source: this.source,
      reason: 'not-provided' as const,
    });
    return {
      ecosystem: 'pypi',
      name,
      ...(value.description ? { description: value.description } : {}),
      versions: sourced(value.versions, provenance),
      ...(value.latest ? { latest: sourced(value.latest, provenance) } : {}),
      ...(value.license ? { license: sourced(value.license, provenance) } : {}),
      ...(value.maintainers ? { maintainers: sourced(value.maintainers, provenance) } : {}),
      ...(value.repository ? { repository: sourced(value.repository, provenance) } : {}),
      ...(value.inactive
        ? {
            deprecated: sourced(
              'The author classified this project as "Development Status :: 7 - Inactive".',
              provenance,
            ),
          }
        : {}),
      gaps: [
        ...(value.license ? [] : [gap('license')]),
        ...(value.maintainers ? [] : [gap('maintainers')]),
        ...(value.repository ? [] : [gap('repository')]),
      ],
    };
  }

  async fetchDownloads(name: string): Promise<Sourced<DownloadStats>> {
    const { value, provenance } = await this.http.getJson<{
      data: { category: string; date: string; downloads: number }[];
    }>(`https://pypistats.org/api/packages/${encodeURIComponent(name)}/overall?mirrors=false`, {
      source: 'pypistats',
      maxWaitMs: DOWNLOADS_MAX_WAIT_MS,
    });
    const daily = value.data
      .filter((d) => d.category === 'without_mirrors')
      .sort((a, b) => (a.date < b.date ? -1 : 1))
      .slice(-56)
      .map((d) => d.downloads);
    return sourced(downloadTrend(daily), provenance);
  }

  async fetchVersions(name: string): Promise<string[]> {
    return (await this.#project(name)).value.versions
      .filter((v) => !v.yanked)
      .map((v) => v.version);
  }

  async fetchRequirements(name: string, version: string): Promise<VersionRequirement[]> {
    const { value } = await this.http.getJson(
      `${this.#base}/pypi/${encodeURIComponent(name)}/${encodeURIComponent(version)}/json`,
      {
        source: this.source,
        headers: authHeaders(this.options),
        // A published version never changes its requirements.
        ttlSeconds: 30 * 86_400,
        reduce: {
          id: 'pypi-requires-1',
          fn: (body) => (JSON.parse(body) as PyPiDocument).info.requires_dist ?? [],
        },
      },
    );
    return value.flatMap((line) => {
      const parsed = parsePep508(line);
      if (!parsed || (parsed.marker && !evaluateMarker(parsed.marker))) return [];
      return [{ name: parsed.name, range: parsed.range, scope: 'production' as const }];
    });
  }
}
