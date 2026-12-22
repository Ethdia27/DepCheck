import type { ParsedProject } from '../builder.js';
import type { ProjectFiles } from '../files.js';

export interface ParseInput {
  /** Path of the matched file, relative to the project root. */
  path: string;
  /** Directory of the matched file; empty string for the root. */
  directory: string;
  content: string;
  files: ProjectFiles;
}

/**
 * Reads one kind of file. Parsers are pure: they only see `ProjectFiles`, they
 * never use the network, and they throw `PARSE_FAILED` on malformed input.
 */
export interface FileParser {
  id: string;
  ecosystem: string;
  kind: 'manifest' | 'lockfile';
  /** Preference among lockfiles of one ecosystem in one directory; higher wins. */
  priority: number;
  matches(basename: string): boolean;
  /** Null means the file is of no interest, e.g. a `.txt` that is not a tree. */
  parse(input: ParseInput): ParsedProject | null;
}
