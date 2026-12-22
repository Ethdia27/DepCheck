import type { Config } from '@depcheck/core';
import type { HttpClient } from '@depcheck/ingestion';
import type { AdvisorySource } from './advisory.js';
import type { OfflineDatabase } from './database.js';
import {
  GitHubAdvisorySource,
  NpmAuditSource,
  NuGetVulnerabilitySource,
  PyPiAdvisorySource,
} from './sources/ecosystem.js';
import { OsvApiSource, OsvAutoSource, OsvOfflineSource } from './sources/osv.js';

export * from './advisory.js';
export * from './collect.js';
export * from './database.js';
export * from './eol.js';
export * from './match.js';
export * from './osv.js';
export * from './severity.js';
export * from './sources/ecosystem.js';
export * from './sources/nvd.js';
export * from './sources/osv.js';

/** Builds the advisory sources that the configuration enables. */
export function createAdvisorySources(
  http: HttpClient,
  database: OfflineDatabase,
  config: Pick<Config, 'sources' | 'registries' | 'http'>,
  environment: Record<string, string | undefined> = process.env,
): AdvisorySource[] {
  const { osv, github, ecosystem } = config.sources.advisories;
  const mode = config.http.offline && osv !== 'off' ? 'offline' : osv;
  const sources: AdvisorySource[] = [];
  if (mode === 'online') sources.push(new OsvApiSource(http));
  if (mode === 'offline') sources.push(new OsvOfflineSource(database));
  if (mode === 'auto') sources.push(new OsvAutoSource(http, database));
  if (github) sources.push(new GitHubAdvisorySource(http, environment.GITHUB_TOKEN));
  if (ecosystem) {
    // Private registries rarely implement these endpoints, and asking them
    // about public packages would answer nothing.
    if (!config.registries.npm.url) sources.push(new NpmAuditSource(http));
    if (!config.registries.pypi.url) sources.push(new PyPiAdvisorySource(http));
    if (!config.registries.nuget.url) sources.push(new NuGetVulnerabilitySource(http));
  }
  return sources;
}
