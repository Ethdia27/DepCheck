import { asObject, entriesOf, type Json } from '../data.js';
import { children, parseXml, text } from './xml.js';

export interface PomCoordinates {
  groupId: string;
  artifactId: string;
  version: string;
}

export interface PomDependency {
  groupId: string;
  artifactId: string;
  version?: string;
  scope?: string;
  type?: string;
  classifier?: string;
  optional: boolean;
  exclusions: { groupId: string; artifactId: string }[];
}

/** The parts of a POM that affect dependency resolution, uninterpolated. */
export interface PomModel {
  groupId?: string;
  artifactId: string;
  version?: string;
  name?: string;
  packaging: string;
  parent?: PomCoordinates & { relativePath?: string };
  properties: Record<string, string>;
  dependencies: PomDependency[];
  managed: PomDependency[];
  licenses: { name?: string; url?: string }[];
  scmUrl?: string;
  relocation?: Partial<PomCoordinates>;
}

function dependencies(container: unknown): PomDependency[] {
  return children(asObject(container).dependencies, 'dependency').flatMap((d) => {
    const groupId = text(d, 'groupId');
    const artifactId = text(d, 'artifactId');
    if (!groupId || !artifactId) return [];
    const optionalFields = Object.fromEntries(
      (['version', 'scope', 'type', 'classifier'] as const).flatMap((f) => {
        const value = text(d, f);
        return value ? [[f, value]] : [];
      }),
    );
    return [
      {
        groupId,
        artifactId,
        ...optionalFields,
        optional: text(d, 'optional') === 'true',
        exclusions: children(asObject(d).exclusions, 'exclusion').map((e) => ({
          groupId: text(e, 'groupId') ?? '*',
          artifactId: text(e, 'artifactId') ?? '*',
        })),
      },
    ];
  });
}

export function parsePom(file: string, content: string): PomModel {
  const project: Json = parseXml(file, content, 'project');
  const parent = children(project, 'parent')[0];
  const parentVersion = text(parent, 'version');
  const relocation = asObject(asObject(project.distributionManagement).relocation);
  const pick = (source: unknown, names: string[]): Record<string, string> =>
    Object.fromEntries(
      names.flatMap((n) => {
        const value = text(source, n);
        return value ? [[n, value]] : [];
      }),
    );
  const scmUrl = text(project.scm, 'url');
  return {
    artifactId: text(project, 'artifactId') ?? '',
    ...pick(project, ['groupId', 'version', 'name']),
    packaging: text(project, 'packaging') ?? 'jar',
    ...(parent && parentVersion
      ? {
          parent: {
            groupId: text(parent, 'groupId') ?? '',
            artifactId: text(parent, 'artifactId') ?? '',
            version: parentVersion,
            ...pick(parent, ['relativePath']),
          },
        }
      : {}),
    properties: Object.fromEntries(
      entriesOf(project.properties).flatMap(([key]) => {
        const value = text(project.properties, key);
        return value === undefined ? [] : [[key, value]];
      }),
    ),
    dependencies: dependencies(project),
    managed: dependencies(project.dependencyManagement),
    licenses: children(project.licenses, 'license').map((l) => pick(l, ['name', 'url'])),
    ...(scmUrl ? { scmUrl } : {}),
    ...(Object.keys(relocation).length > 0
      ? { relocation: pick(relocation, ['groupId', 'artifactId', 'version']) }
      : {}),
  };
}

/** Substitutes `${...}` using properties, giving up on cycles and unknowns. */
export function interpolate(value: string, properties: ReadonlyMap<string, string>): string {
  let current = value;
  for (let depth = 0; depth < 10 && current.includes('${'); depth++) {
    const next = current.replace(
      /\$\{([^${}]+)\}/g,
      (whole, key: string) => properties.get(key) ?? whole,
    );
    if (next === current) break;
    current = next;
  }
  return current;
}

/** Effective properties of a model whose ancestors are given nearest first. */
export function pomProperties(
  model: PomModel,
  ancestors: readonly PomModel[],
): Map<string, string> {
  const properties = new Map<string, string>();
  for (const pom of [...ancestors].reverse().concat(model)) {
    for (const [key, value] of Object.entries(pom.properties)) properties.set(key, value);
  }
  const groupId = model.groupId ?? model.parent?.groupId ?? '';
  const version = model.version ?? model.parent?.version ?? '';
  for (const prefix of ['project', 'pom']) {
    properties.set(`${prefix}.groupId`, groupId);
    properties.set(`${prefix}.artifactId`, model.artifactId);
    properties.set(`${prefix}.version`, version);
    if (model.parent) {
      properties.set(`${prefix}.parent.version`, model.parent.version);
      properties.set(`${prefix}.parent.groupId`, model.parent.groupId);
    }
  }
  properties.set('version', properties.get('version') ?? version);
  return properties;
}

export const MAVEN_SCOPES: Record<string, 'production' | 'development' | 'build' | undefined> = {
  compile: 'production',
  runtime: 'production',
  test: 'development',
  provided: 'build',
  system: 'build',
};
