import { type DataGap, DepCheckError, errorMessage } from '@depcheck/core';

const REASONS: Partial<Record<DepCheckError['code'], DataGap['reason']>> = {
  NOT_FOUND: 'not-found',
  RATE_LIMITED: 'rate-limited',
  OFFLINE: 'offline',
};

/** Turns a failed collection into an explicit statement of what is missing. */
export function toGap(field: string, source: string, error: unknown): DataGap {
  const code = error instanceof DepCheckError ? error.code : undefined;
  return {
    field,
    source,
    reason: (code && REASONS[code]) ?? 'unavailable',
    detail: errorMessage(error),
  };
}
