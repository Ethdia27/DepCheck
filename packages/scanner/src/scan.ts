import { DepCheckError, errorMessage, type ScanWarning } from '@depcheck/core';
import type { ParsedProject } from './builder.js';
import { basenameOf, directoryOf, type ProjectFiles } from './files.js';
import { cargoLockParser, cargoTomlParser } from './parsers/cargo.js';
import { mavenTreeParser, pomParser } from './parsers/maven.js';
import { nugetLockParser, nugetProjectParser, packagesConfigParser } from './parsers/nuget.js';
import { packageJsonParser } from './parsers/package-json.js';
import { packageLockParser } from './parsers/package-lock.js';
import { pnpmLockParser } from './parsers/pnpm-lock.js';
import {
  pipfileLockParser,
  poetryLockParser,
  pyprojectParser,
  requirementsParser,
  uvLockParser,
} from './parsers/python.js';
import type { FileParser } from './parsers/types.js';
import { yarnLockParser } from './parsers/yarn-lock.js';

const parsers: FileParser[] = [
  packageJsonParser,
  packageLockParser,
  yarnLockParser,
  pnpmLockParser,
  pyprojectParser,
  requirementsParser,
  pipfileLockParser,
  poetryLockParser,
  uvLockParser,
  cargoTomlParser,
  cargoLockParser,
  pomParser,
  mavenTreeParser,
  nugetProjectParser,
  packagesConfigParser,
  nugetLockParser,
];

/** Adds support for another file format, taking precedence over existing ones. */
export function registerParser(parser: FileParser): void {
  parsers.unshift(parser);
}

export function listParsers(): readonly FileParser[] {
  return parsers;
}

export function isDependencyFile(path: string): boolean {
  return parsers.some((p) => p.matches(basenameOf(path)));
}

/**
 * Files that parsers read besides the ones they match. Needed by callers that
 * have to decide which files to upload or fetch.
 */
export function isRelatedFile(path: string): boolean {
  return (
    isDependencyFile(path) ||
    /^(Pipfile|Directory\.(Build|Packages)\.props|.*requirements.*\.txt)$/.test(basenameOf(path))
  );
}

export interface ScanFilesOptions {
  /** Keep only the projects that this file belongs to. */
  only?: string;
}

export interface ScanFilesResult {
  projects: ParsedProject[];
  warnings: ScanWarning[];
}

/** Finds and parses every manifest and lockfile, preferring lockfiles. */
export function scanFiles(files: ProjectFiles, options: ScanFilesOptions = {}): ScanFilesResult {
  const warnings: ScanWarning[] = [];
  const candidates = files
    .list()
    .flatMap((path) => {
      const parser = parsers.find((p) => p.matches(basenameOf(path)));
      return parser ? [{ path, parser, directory: directoryOf(path) }] : [];
    })
    .sort(
      (a, b) =>
        Number(b.parser.kind === 'lockfile') - Number(a.parser.kind === 'lockfile') ||
        a.directory.split('/').length - b.directory.split('/').length ||
        b.parser.priority - a.parser.priority ||
        (a.path < b.path ? -1 : 1),
    );

  const projects: ParsedProject[] = [];
  const covered = new Set<string>();
  const lockedDirectories = new Map<string, string>();

  for (const { path, parser, directory } of candidates) {
    if (covered.has(path)) continue;
    const slot = `${parser.ecosystem}:${directory}`;
    if (parser.kind === 'lockfile') {
      const winner = lockedDirectories.get(slot);
      if (winner) {
        warnings.push({
          code: 'multiple-lockfiles',
          message: `Ignored ${path} because ${winner} takes precedence`,
          file: path,
        });
        continue;
      }
    }
    try {
      const content = files.read(path);
      if (content === null) continue;
      const project = parser.parse({ path, directory, content, files });
      if (!project) continue;
      if (parser.kind === 'lockfile') lockedDirectories.set(slot, path);
      for (const file of project.files) covered.add(file.path);
      if (
        project.dependencies.length + project.requirements.length > 0 ||
        parser.kind === 'lockfile'
      ) {
        projects.push(project);
      }
    } catch (error) {
      if (!(error instanceof DepCheckError)) throw error;
      if (options.only === path) throw error;
      warnings.push({ code: error.code.toLowerCase(), message: errorMessage(error), file: path });
    }
  }

  // A pom.xml next to Maven's own tree output is already accounted for.
  const visible = projects.filter(
    (p) =>
      !(
        p.packageManager === 'maven' &&
        p.resolution === 'manifest-only' &&
        p.files.some((f) => lockedDirectories.has(`maven:${directoryOf(f.path)}`))
      ),
  );
  return { projects: options.only ? belongingTo(options.only, visible) : visible, warnings };
}

/**
 * Projects that read the file, or else projects of the same ecosystem in its
 * directory: a manifest can be represented by a generated file next to it.
 */
function belongingTo(file: string, projects: ParsedProject[]): ParsedProject[] {
  const readers = projects.filter((p) => p.files.some((f) => f.path === file));
  if (readers.length > 0) return readers;
  const ecosystem = parsers.find((p) => p.matches(basenameOf(file)))?.ecosystem;
  return projects.filter(
    (p) =>
      p.ecosystem === ecosystem && p.files.some((f) => directoryOf(f.path) === directoryOf(file)),
  );
}
