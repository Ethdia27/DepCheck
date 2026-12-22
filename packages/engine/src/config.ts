import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import * as core from '@depcheck/core';
import { type Config, DepCheckError, errorMessage, parseConfig } from '@depcheck/core';
import { createJiti } from 'jiti';

export const CONFIG_FILES = [
  'depcheck.config.ts',
  'depcheck.config.mts',
  'depcheck.config.js',
  'depcheck.config.mjs',
  'depcheck.config.cjs',
  'depcheck.config.json',
] as const;

export interface LoadedConfig {
  config: Config;
  /** Absolute path, or null when the defaults apply. */
  file: string | null;
}

export function findConfigFile(directory: string): string | null {
  return CONFIG_FILES.map((f) => path.join(directory, f)).find((f) => existsSync(f)) ?? null;
}

/**
 * Loads a configuration file. Everything except JSON is executed as code, so
 * only call this for projects that you would also run `npm install` in.
 */
export async function loadConfigFile(file: string): Promise<Config> {
  const absolute = path.resolve(file);
  if (!existsSync(absolute)) throw new DepCheckError('CONFIG_INVALID', `${file} does not exist`);
  let value: unknown;
  try {
    if (absolute.endsWith('.json')) value = JSON.parse(readFileSync(absolute, 'utf8'));
    else {
      const jiti = createJiti(pathToFileURL(absolute).href, {
        // `import { defineConfig } from '@depcheck/core'` works without
        // installing the package in the scanned project.
        virtualModules: { '@depcheck/core': core, '@depcheck/cli': core },
        moduleCache: false,
        fsCache: false,
      });
      value = await jiti.import(absolute, { default: true });
    }
  } catch (error) {
    throw new DepCheckError('CONFIG_INVALID', `Could not load ${file}: ${errorMessage(error)}`);
  }
  return parseConfig(value, path.basename(absolute));
}

/** Uses an explicit file, the first one found in `directory`, or defaults. */
export async function loadConfig(directory: string, explicit?: string): Promise<LoadedConfig> {
  const file = explicit ? path.resolve(explicit) : findConfigFile(directory);
  return file
    ? { config: await loadConfigFile(file), file }
    : { config: parseConfig({}), file: null };
}
