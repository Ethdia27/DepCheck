import { z } from 'zod';

/** Where a piece of data came from. Attached to every externally sourced value. */
export const ProvenanceSchema = z.object({
  /** Stable source identifier, e.g. `npm-registry` or `osv`. */
  source: z.string(),
  url: z.string().optional(),
  fetchedAt: z.string(),
  /** Served from cache instead of the network. */
  cached: z.boolean().default(false),
  /** Served from an expired cache entry because the source was failing. */
  stale: z.boolean().optional(),
});
export type Provenance = z.infer<typeof ProvenanceSchema>;

export const EvidenceSchema = z.object({
  /** Human readable statement of fact. */
  statement: z.string(),
  value: z.union([z.string(), z.number(), z.boolean(), z.null()]).optional(),
  provenance: ProvenanceSchema.optional(),
});
export type Evidence = z.infer<typeof EvidenceSchema>;

/** A value together with its provenance. */
export interface Sourced<T> {
  value: T;
  provenance: Provenance;
}

export const DATA_GAP_REASONS = [
  'not-supported',
  'not-found',
  'rate-limited',
  'unavailable',
  'disabled',
  'offline',
  'not-provided',
  'limit-reached',
] as const;

/** Something we could not learn, and why. Gaps lower confidence, not scores. */
export const DataGapSchema = z.object({
  field: z.string(),
  source: z.string(),
  reason: z.enum(DATA_GAP_REASONS),
  detail: z.string().optional(),
});
export type DataGap = z.infer<typeof DataGapSchema>;

export function sourced<T>(value: T, provenance: Provenance): Sourced<T> {
  return { value, provenance };
}

/** Provenance for facts read from the scanned files themselves. */
export function fileProvenance(path: string, fetchedAt: string): Provenance {
  return { source: 'project-file', url: path, fetchedAt, cached: false };
}

export function derivedProvenance(fetchedAt: string): Provenance {
  return { source: 'depcheck-analysis', fetchedAt, cached: false };
}
