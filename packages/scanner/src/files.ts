import { existsSync, readdirSync, readFileSync, realpathSync, statSync } from 'node:fs';
import path from 'node:path';
import { DepCheckError } from '@depcheck/core';

/** Read-only view of a project. Paths are relative and use forward slashes. */
export interface ProjectFiles {
  list(): string[];
  /** Returns null when the file does not exist in the project. */
  read(file: string): string | null;
}

export const DEFAULT_MAX_FILE_BYTES = 64 * 1024 * 1024;

const SKIPPED_DIRECTORIES = new Set([
  'node_modules',
  'bower_components',
  'vendor',
  'target',
  'obj',
  'dist',
  'build',
  'out',
  'venv',
  'env',
  '__pycache__',
  'site-packages',
  'coverage',
]);

/** Hidden directories that hold project files rather than tool state. */
const CONFIG_DIRECTORIES = new Set(['.github', '.storybook', '.config']);

/** Compiles a glob supporting `**`, `*` and `?` into a regular expression. */
export function globToRegExp(glob: string): RegExp {
  let source = '';
  const pattern = glob.replace(/^\.\//, '').replace(/\/$/, '/**');
  for (let i = 0; i < pattern.length; i++) {
    const c = pattern[i]!;
    if (c === '*' && pattern[i + 1] === '*') {
      if (pattern[i + 2] === '/') {
        source += '(?:[^/]+/)*';
        i += 2;
      } else {
        source += '.*';
        i += 1;
      }
    } else if (c === '*') source += '[^/]*';
    else if (c === '?') source += '[^/]';
    else source += c.replace(/[\\^$.|+()[\]{}]/, '\\$&');
  }
  return new RegExp(`^${source}$`);
}

export function matchesAny(file: string, globs: readonly string[]): boolean {
  return globs.some((glob) => {
    const directory = glob.replace(/\/(\*\*)?$/, '');
    return file === directory || file.startsWith(`${directory}/`) || globToRegExp(glob).test(file);
  });
}

export interface DirectoryOptions {
  exclude?: readonly string[];
  maxFileBytes?: number;
}

/** Files below a directory on disk, skipping dependency and build output. */
export class DirectoryFiles implements ProjectFiles {
  readonly root: string;
  readonly #exclude: readonly string[];
  readonly #maxBytes: number;
  readonly #realRoot: string;
  #listing: string[] | undefined;

  constructor(root: string, options: DirectoryOptions = {}) {
    this.root = path.resolve(root);
    this.#realRoot = existsSync(this.root) ? realpathSync(this.root) : this.root;
    this.#exclude = options.exclude ?? [];
    this.#maxBytes = options.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
  }

  list(): string[] {
    this.#listing ??= this.#walk('');
    return this.#listing;
  }

  #walk(directory: string): string[] {
    const found: string[] = [];
    const entries = readdirSync(path.join(this.root, directory), { withFileTypes: true });
    entries.sort((a, b) => (a.name < b.name ? -1 : 1));
    for (const entry of entries) {
      const file = directory ? `${directory}/${entry.name}` : entry.name;
      if (matchesAny(file, this.#exclude)) continue;
      // Symbolic links are not followed: they can loop or leave the project.
      if (entry.isDirectory()) {
        const hidden = entry.name.startsWith('.') && !CONFIG_DIRECTORIES.has(entry.name);
        if (hidden || SKIPPED_DIRECTORIES.has(entry.name)) continue;
        found.push(...this.#walk(file));
      } else if (entry.isFile()) {
        found.push(file);
      }
    }
    return found;
  }

  read(file: string): string | null {
    const absolute = path.resolve(this.root, file);
    if (absolute !== this.root && !absolute.startsWith(this.root + path.sep)) return null;
    let size: number;
    try {
      // A link may point to anything on the machine, and unreadable lines end up
      // in warnings. The scanned project is not always trusted.
      const real = realpathSync(absolute);
      if (!real.startsWith(this.#realRoot + path.sep)) return null;
      const stats = statSync(real);
      if (!stats.isFile()) return null;
      size = stats.size;
    } catch {
      return null;
    }
    if (size > this.#maxBytes) {
      throw new DepCheckError('FILE_TOO_LARGE', `${file} is larger than ${this.#maxBytes} bytes`);
    }
    return readFileSync(absolute, 'utf8');
  }
}

/** Files supplied by an API client or read from a Git ref. */
export class MemoryFiles implements ProjectFiles {
  readonly #files = new Map<string, string>();

  constructor(files: Record<string, string> | Iterable<readonly [string, string]>) {
    const entries = Symbol.iterator in files ? files : Object.entries(files);
    for (const [name, content] of entries as Iterable<readonly [string, string]>) {
      const normalized = normalizePath(name);
      if (normalized === null) {
        throw new DepCheckError('INVALID_INPUT', `Path escapes the project: ${name}`);
      }
      this.#files.set(normalized, content);
    }
  }

  list(): string[] {
    return [...this.#files.keys()].sort();
  }

  read(file: string): string | null {
    return this.#files.get(file) ?? null;
  }
}

/** Resolves `.` and `..`; returns null when the result leaves the project. */
export function normalizePath(file: string): string | null {
  const normalized = path.posix.normalize(file.replaceAll('\\', '/'));
  if (normalized.startsWith('/') || normalized === '..' || normalized.startsWith('../'))
    return null;
  return normalized === '.' ? '' : normalized.replace(/\/$/, '');
}

export const directoryOf = (file: string): string => {
  const index = file.lastIndexOf('/');
  return index === -1 ? '' : file.slice(0, index);
};
export const basenameOf = (file: string): string => file.slice(file.lastIndexOf('/') + 1);

/** Joins relative to a project directory. Null when the result escapes it. */
export function joinPath(directory: string, relative: string): string | null {
  return normalizePath(directory ? `${directory}/${relative}` : relative);
}
