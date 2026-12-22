import { homedir } from 'node:os';
import path from 'node:path';
import type { Config, Ecosystem } from '@depcheck/core';
import {
  type CacheStore,
  type FetchLike,
  FileCache,
  HttpClient,
  MemoryCache,
  type RateLimiter,
  TieredCache,
} from '@depcheck/ingestion';
import {
  createRegistries,
  GitHubCollector,
  GitLabCollector,
  type RegistryAdapter,
  RepositoryCollectors,
} from '@depcheck/registries';
import {
  type AdvisorySource,
  createAdvisorySources,
  EndOfLifeSource,
  NvdEnricher,
  OfflineDatabase,
} from '@depcheck/security';

export type Environment = Record<string, string | undefined>;

export type ScanStage =
  | 'discover'
  | 'resolve'
  | 'registry'
  | 'repositories'
  | 'advisories'
  | 'analysis'
  | 'recommendations';

export interface ProgressEvent {
  stage: ScanStage;
  completed: number;
  total: number;
}

/** Everything a scan needs from the outside world. Replaceable for tests. */
export interface ScanContext {
  config: Config;
  http: HttpClient;
  registries: ReadonlyMap<Ecosystem, RegistryAdapter>;
  repositories: RepositoryCollectors;
  advisorySources: readonly AdvisorySource[];
  endOfLife: EndOfLifeSource;
  nvd: NvdEnricher;
  now: Date;
  onProgress: (event: ProgressEvent) => void;
}

export interface ContextOptions {
  environment?: Environment;
  /** Shared cache, e.g. Redis on a server. Defaults to files on disk. */
  cache?: CacheStore;
  rateLimiter?: RateLimiter;
  database?: OfflineDatabase;
  fetch?: FetchLike;
  now?: Date;
  onProgress?: (event: ProgressEvent) => void;
}

export function cacheDirectory(config: Config, environment: Environment = process.env): string {
  return path.resolve(
    config.http.cacheDir ??
      environment.DEPCHECK_CACHE_DIR ??
      path.join(environment.XDG_CACHE_HOME || path.join(homedir(), '.cache'), 'depcheck'),
  );
}

export function openDatabase(config: Config, environment?: Environment): OfflineDatabase {
  return new OfflineDatabase(path.join(cacheDirectory(config, environment), 'osv'));
}

/** One context serves one scan; caches and limiters may be shared. */
export function createContext(config: Config, options: ContextOptions = {}): ScanContext {
  const environment = options.environment ?? process.env;
  const directory = cacheDirectory(config, environment);
  const http = new HttpClient({
    cache:
      options.cache ??
      new TieredCache([new MemoryCache(), new FileCache(path.join(directory, 'http'))]),
    offline: config.http.offline,
    timeoutMs: config.http.timeoutMs,
    retries: config.http.retries,
    ttlSeconds: config.http.cacheTtlHours * 3600,
    ...(config.http.userAgent ? { userAgent: config.http.userAgent } : {}),
    ...(options.rateLimiter ? { rateLimiter: options.rateLimiter } : {}),
    ...(options.fetch ? { fetch: options.fetch } : {}),
  });
  const database = options.database ?? openDatabase(config, environment);
  return {
    config,
    http,
    registries: createRegistries(http, config.registries, environment),
    repositories: new RepositoryCollectors([
      new GitHubCollector(http, environment.GITHUB_TOKEN),
      new GitLabCollector(http, environment.GITLAB_TOKEN),
    ]),
    advisorySources: createAdvisorySources(http, database, config, environment),
    endOfLife: new EndOfLifeSource(http),
    nvd: new NvdEnricher(http, environment.NVD_API_KEY),
    now: options.now ?? new Date(),
    onProgress: options.onProgress ?? (() => {}),
  };
}
