import {
  cargoScheme,
  mavenScheme,
  npmScheme,
  nugetScheme,
  pep440Scheme,
  type VersionScheme,
} from './versioning/index.js';

/** Open on purpose: adapters may register ecosystems beyond the built-in ones. */
export type Ecosystem = 'npm' | 'pypi' | 'cargo' | 'maven' | 'nuget' | (string & {});

export interface PackageRef {
  ecosystem: Ecosystem;
  name: string;
}

export interface PackageVersionRef extends PackageRef {
  version: string;
}

export interface EcosystemDefinition {
  id: Ecosystem;
  displayName: string;
  /** Type segment of a package URL. */
  purlType: string;
  /** Ecosystem name in the OSV schema. */
  osvEcosystem: string;
  /** Ecosystem name in the GitHub Advisory API, when supported. */
  githubEcosystem?: string;
  versioning: VersionScheme;
  /** Canonical spelling used for identity and comparison. */
  normalizeName(name: string): string;
  /** Splits a name into purl namespace and name. */
  splitName(name: string): { namespace?: string; name: string };
  packageUrl(name: string, version?: string): string;
}

const definitions = new Map<string, EcosystemDefinition>();

export function registerEcosystem(definition: EcosystemDefinition): void {
  definitions.set(definition.id, definition);
}

export function getEcosystem(id: Ecosystem): EcosystemDefinition {
  const definition = definitions.get(id);
  if (!definition) throw new Error(`Unknown ecosystem "${id}"`);
  return definition;
}

export function hasEcosystem(id: string): boolean {
  return definitions.has(id);
}

export function listEcosystems(): EcosystemDefinition[] {
  return [...definitions.values()];
}

const splitOn = (separator: string) => (name: string) => {
  const index = name.lastIndexOf(separator);
  return index === -1
    ? { name }
    : { namespace: name.slice(0, index), name: name.slice(index + separator.length) };
};
const whole = (name: string) => ({ name });

registerEcosystem({
  id: 'npm',
  displayName: 'npm',
  purlType: 'npm',
  osvEcosystem: 'npm',
  githubEcosystem: 'npm',
  versioning: npmScheme,
  normalizeName: (n) => n,
  splitName: splitOn('/'),
  packageUrl: (n, v) => `https://www.npmjs.com/package/${n}${v ? `/v/${v}` : ''}`,
});
registerEcosystem({
  id: 'pypi',
  displayName: 'PyPI',
  purlType: 'pypi',
  osvEcosystem: 'PyPI',
  githubEcosystem: 'pip',
  versioning: pep440Scheme,
  // PEP 503
  normalizeName: (n) => n.toLowerCase().replace(/[-_.]+/g, '-'),
  splitName: whole,
  packageUrl: (n, v) => `https://pypi.org/project/${n}/${v ? `${v}/` : ''}`,
});
registerEcosystem({
  id: 'cargo',
  displayName: 'crates.io',
  purlType: 'cargo',
  osvEcosystem: 'crates.io',
  githubEcosystem: 'rust',
  versioning: cargoScheme,
  normalizeName: (n) => n,
  splitName: whole,
  packageUrl: (n, v) => `https://crates.io/crates/${n}${v ? `/${v}` : ''}`,
});
registerEcosystem({
  id: 'maven',
  displayName: 'Maven Central',
  purlType: 'maven',
  osvEcosystem: 'Maven',
  githubEcosystem: 'maven',
  versioning: mavenScheme,
  normalizeName: (n) => n,
  splitName: splitOn(':'),
  packageUrl: (n, v) =>
    `https://central.sonatype.com/artifact/${n.replace(':', '/')}${v ? `/${v}` : ''}`,
});
registerEcosystem({
  id: 'nuget',
  displayName: 'NuGet',
  purlType: 'nuget',
  osvEcosystem: 'NuGet',
  githubEcosystem: 'nuget',
  versioning: nugetScheme,
  normalizeName: (n) => n.toLowerCase(),
  splitName: whole,
  packageUrl: (n, v) => `https://www.nuget.org/packages/${n}${v ? `/${v}` : ''}`,
});

export function packageKey(ref: PackageRef): string {
  return `${ref.ecosystem}:${getEcosystem(ref.ecosystem).normalizeName(ref.name)}`;
}

export function versionKey(ref: PackageVersionRef): string {
  return `${packageKey(ref)}@${ref.version}`;
}

/** Formats a package URL (https://github.com/package-url/purl-spec). */
export function toPurl(ref: PackageRef & { version?: string }): string {
  const definition = getEcosystem(ref.ecosystem);
  const { namespace, name } = definition.splitName(definition.normalizeName(ref.name));
  const encode = (s: string) => encodeURIComponent(s).replace(/%3A/g, ':');
  const prefix = namespace ? `${namespace.split('/').map(encode).join('/')}/` : '';
  return `pkg:${definition.purlType}/${prefix}${encode(name)}${ref.version ? `@${encode(ref.version)}` : ''}`;
}
