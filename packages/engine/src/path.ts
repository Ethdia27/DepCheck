import { existsSync, statSync } from 'node:fs';
import path from 'node:path';
import { type Config, DepCheckError, type ScanReport } from '@depcheck/core';
import { DirectoryFiles, isDependencyFile } from '@depcheck/scanner';
import { loadConfig } from './config.js';
import { type ContextOptions, createContext } from './context.js';
import { scan } from './scan.js';

export interface ScanPathOptions extends ContextOptions {
  /** Skips loading a configuration file. */
  config?: Config;
  configFile?: string;
}

/** Scans a directory, or the project that a single manifest belongs to. */
export async function scanPath(target: string, options: ScanPathOptions = {}): Promise<ScanReport> {
  const absolute = path.resolve(target);
  if (!existsSync(absolute)) {
    throw new DepCheckError('INVALID_INPUT', `${target} does not exist`);
  }
  const isFile = statSync(absolute).isFile();
  if (isFile && !isDependencyFile(absolute)) {
    throw new DepCheckError(
      'UNSUPPORTED_FORMAT',
      `${path.basename(absolute)} is not a manifest or lockfile that DepCheck supports`,
    );
  }
  const root = isFile ? path.dirname(absolute) : absolute;
  const config = options.config ?? (await loadConfig(root, options.configFile)).config;
  const files = new DirectoryFiles(root, { exclude: config.scan.exclude });
  return scan(
    files,
    createContext(config, options),
    isFile ? { only: path.basename(absolute) } : {},
  );
}
