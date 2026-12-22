export type DepCheckErrorCode =
  | 'CONFIG_INVALID'
  | 'PARSE_FAILED'
  | 'FILE_TOO_LARGE'
  | 'UNSUPPORTED_FORMAT'
  | 'NO_MANIFESTS'
  | 'SOURCE_UNAVAILABLE'
  | 'RATE_LIMITED'
  | 'NOT_FOUND'
  | 'OFFLINE'
  | 'INVALID_RESPONSE'
  | 'INVALID_INPUT';

/** An error with a stable code that callers can branch on. */
export class DepCheckError extends Error {
  constructor(
    readonly code: DepCheckErrorCode,
    message: string,
    options?: { cause?: unknown },
  ) {
    super(message, options);
    this.name = 'DepCheckError';
  }
}

export function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
