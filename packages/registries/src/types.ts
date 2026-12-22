import type {
  DownloadStats,
  Ecosystem,
  PackageProfile,
  Sourced,
  VersionRequirement,
} from '@depcheck/core';

export interface ProfileOptions {
  /**
   * `full` may make extra requests per package (owners, publish dates).
   * `basic` sticks to what one cheap request provides.
   */
  detail: 'full' | 'basic';
  /** Versions in use, for registries that only describe versions one by one. */
  installed: readonly string[];
}

/** Translates one package registry into DepCheck's normalised model. */
export interface RegistryAdapter {
  readonly ecosystem: Ecosystem;
  /** Provenance source id, e.g. `npm-registry`. */
  readonly source: string;
  /**
   * Collects what the registry knows. Partial failures become `gaps`; only a
   * failure of the primary document rejects.
   */
  fetchProfile(name: string, options: ProfileOptions): Promise<PackageProfile>;
  /** Absent when the ecosystem publishes no reliable recent download numbers. */
  fetchDownloads?(name: string): Promise<Sourced<DownloadStats>>;
  /** Announces for whom `fetchDownloads` will be called, to save requests. */
  planDownloads?(names: readonly string[]): void;
  /** Published versions, for resolution. */
  fetchVersions(name: string): Promise<string[]>;
  /** What one published version requires. */
  fetchRequirements(name: string, version: string): Promise<VersionRequirement[]>;
}

/** Download numbers are a detail of the health score; do not wait long. */
export const DOWNLOADS_MAX_WAIT_MS = 30_000;

export interface RegistryOptions {
  /** Base URL without a trailing slash. */
  url?: string;
  /** Bearer token for private registries. */
  token?: string;
}

export const authHeaders = (options: RegistryOptions): Record<string, string> =>
  options.token ? { authorization: `Bearer ${options.token}` } : {};

export const baseUrl = (options: RegistryOptions, fallback: string): string =>
  (options.url ?? fallback).replace(/\/+$/, '');

export const isoDate = (value: unknown): string | undefined => {
  if (typeof value !== 'string') return undefined;
  const time = Date.parse(value);
  return Number.isNaN(time) ? undefined : new Date(time).toISOString();
};

/** Splits a daily series into two equal halves and compares them. */
export function downloadTrend(daily: number[]): DownloadStats {
  const period = Math.floor(daily.length / 2);
  const sum = (values: number[]) => values.reduce((a, b) => a + b, 0);
  const recent = sum(daily.slice(-period));
  const previous = sum(daily.slice(-2 * period, -period));
  return {
    recent,
    periodDays: period,
    ...(previous > 0 ? { trend: (recent - previous) / previous } : {}),
  };
}
