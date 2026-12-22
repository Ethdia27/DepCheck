import { z } from 'zod';

/** Output of the scanner: what the project's own files say, and nothing else. */

export const DEPENDENCY_SCOPES = [
  'production',
  'development',
  'optional',
  'peer',
  'build',
] as const;
export type DependencyScope = (typeof DEPENDENCY_SCOPES)[number];

export const DependencySourceSchema = z.object({
  type: z.enum(['registry', 'git', 'url', 'path', 'workspace']),
  url: z.string().optional(),
});
export type DependencySource = z.infer<typeof DependencySourceSchema>;

export const ImporterSchema = z.object({
  /** `project:<path>`; the graph node id of this project. */
  id: z.string(),
  name: z.string(),
  version: z.string().optional(),
  path: z.string(),
});
export type Importer = z.infer<typeof ImporterSchema>;

export const EdgeSchema = z.object({
  /** Importer id or dependency key. */
  from: z.string(),
  /** Dependency key. */
  to: z.string(),
  /** The requirement as declared, when the file records it. */
  range: z.string().optional(),
  scope: z.enum(DEPENDENCY_SCOPES),
});
export type DependencyEdge = z.infer<typeof EdgeSchema>;

export const ScanWarningSchema = z.object({
  code: z.string(),
  message: z.string(),
  file: z.string().optional(),
});
export type ScanWarning = z.infer<typeof ScanWarningSchema>;

export const SourceFileSchema = z.object({
  path: z.string(),
  parser: z.string(),
  kind: z.enum(['manifest', 'lockfile']),
  sha256: z.string(),
});
export type SourceFile = z.infer<typeof SourceFileSchema>;

export const UnresolvedSchema = z.object({
  from: z.string(),
  name: z.string(),
  range: z.string(),
  scope: z.enum(DEPENDENCY_SCOPES),
  reason: z.string(),
});
export type UnresolvedDependency = z.infer<typeof UnresolvedSchema>;

export interface ResolvedDependency {
  /** `ecosystem:name@version` */
  key: string;
  ecosystem: string;
  name: string;
  version: string;
  source: DependencySource;
  integrity?: string;
  /** Lockfile says that installing this package runs a script. */
  hasInstallScript?: boolean;
}

/**
 * - `lockfile`: exact versions read from a lockfile.
 * - `resolved`: estimated from registry metadata because no lockfile exists.
 * - `manifest-only`: requirements only; versions could not be determined.
 */
export const RESOLUTIONS = ['lockfile', 'resolved', 'manifest-only'] as const;
export type Resolution = (typeof RESOLUTIONS)[number];

export interface DependencySnapshot {
  ecosystem: string;
  packageManager: string;
  resolution: Resolution;
  importers: Importer[];
  dependencies: ResolvedDependency[];
  edges: DependencyEdge[];
  unresolved: UnresolvedDependency[];
  files: SourceFile[];
  warnings: ScanWarning[];
}

export const projectId = (path: string): string => `project:${path === '' ? '.' : path}`;
