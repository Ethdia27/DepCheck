import type { Config } from '@depcheck/core';
import type { HttpClient } from '@depcheck/ingestion';
import { CargoRegistry } from './adapters/cargo.js';
import { MavenRegistry } from './adapters/maven.js';
import { NpmRegistry } from './adapters/npm.js';
import { NuGetRegistry } from './adapters/nuget.js';
import { PyPiRegistry } from './adapters/pypi.js';
import type { RegistryAdapter, RegistryOptions } from './types.js';

export * from './adapters/cargo.js';
export * from './adapters/maven.js';
export * from './adapters/npm.js';
export * from './adapters/nuget.js';
export * from './adapters/pypi.js';
export * from './repositories/collectors.js';
export * from './repositories/url.js';
export { evaluateMarker } from './resolution/markers.js';
export { type ResolveOptions, resolveProject } from './resolution/resolve.js';
export * from './types.js';

export type RegistryFactory = (http: HttpClient, options: RegistryOptions) => RegistryAdapter;

const factories = new Map<string, RegistryFactory>([
  ['npm', (http, options) => new NpmRegistry(http, options)],
  ['pypi', (http, options) => new PyPiRegistry(http, options)],
  ['cargo', (http, options) => new CargoRegistry(http, options)],
  ['maven', (http, options) => new MavenRegistry(http, options)],
  ['nuget', (http, options) => new NuGetRegistry(http, options)],
]);

/** Adds or replaces the adapter for an ecosystem. */
export function registerRegistry(ecosystem: string, factory: RegistryFactory): void {
  factories.set(ecosystem, factory);
}

/** Instantiates every adapter, reading tokens from the named variables. */
export function createRegistries(
  http: HttpClient,
  config: Config['registries'],
  environment: Record<string, string | undefined> = process.env,
): Map<string, RegistryAdapter> {
  return new Map(
    [...factories].map(([ecosystem, factory]) => {
      const { url, tokenEnv } = config[ecosystem as keyof Config['registries']] ?? {};
      const token = tokenEnv ? environment[tokenEnv] : undefined;
      return [ecosystem, factory(http, { ...(url ? { url } : {}), ...(token ? { token } : {}) })];
    }),
  );
}
