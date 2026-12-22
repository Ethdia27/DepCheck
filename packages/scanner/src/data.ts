import { DepCheckError, errorMessage } from '@depcheck/core';
import { FAILSAFE_SCHEMA, load } from 'js-yaml';
import { parse as parseTomlText } from 'smol-toml';

/** Loosely typed access to untrusted structured data. */
export type Json = { [key: string]: unknown };

export const asObject = (value: unknown): Json =>
  value !== null && typeof value === 'object' && !Array.isArray(value) ? (value as Json) : {};
export const asArray = (value: unknown): unknown[] => (Array.isArray(value) ? value : []);
export const asString = (value: unknown): string | undefined =>
  typeof value === 'string' ? value : undefined;
export const entriesOf = (value: unknown): [string, unknown][] => Object.entries(asObject(value));
export const stringEntries = (value: unknown): [string, string][] =>
  entriesOf(value).filter((e): e is [string, string] => typeof e[1] === 'string');

function wrap<T>(file: string, format: string, parse: () => T): T {
  try {
    return parse();
  } catch (error) {
    throw new DepCheckError(
      'PARSE_FAILED',
      `${file} is not valid ${format}: ${errorMessage(error)}`,
      {
        cause: error,
      },
    );
  }
}

export function parseJson(file: string, content: string): Json {
  return wrap(file, 'JSON', () => {
    const value: unknown = JSON.parse(content.replace(/^\uFEFF/, ''));
    if (value === null || typeof value !== 'object' || Array.isArray(value)) {
      throw new Error('expected an object');
    }
    return value as Json;
  });
}

/**
 * Parses YAML with every scalar kept as a string. Lockfiles contain versions
 * like `1.10` that the default schema would turn into numbers.
 */
export function parseYaml(file: string, content: string): Json {
  return wrap(file, 'YAML', () => {
    const value = load(content, { schema: FAILSAFE_SCHEMA });
    if (value === null || typeof value !== 'object' || Array.isArray(value)) {
      throw new Error('expected a mapping');
    }
    return value as Json;
  });
}

export function parseToml(file: string, content: string): Json {
  return wrap(file, 'TOML', () => parseTomlText(content) as Json);
}
