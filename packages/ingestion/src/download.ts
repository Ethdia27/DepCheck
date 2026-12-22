import { createWriteStream } from 'node:fs';
import { rm } from 'node:fs/promises';
import { Readable, Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { DepCheckError, errorMessage } from '@depcheck/core';
import { EnvHttpProxyAgent, fetch } from 'undici';

export interface DownloadOptions {
  maxBytes?: number;
  timeoutMs?: number;
  /** Skip the download when the server still has this version. */
  etag?: string;
  userAgent?: string;
}

/** Streams a large file to disk. Returns null when `etag` still matches. */
export async function downloadFile(
  url: string,
  destination: string,
  options: DownloadOptions = {},
): Promise<{ etag?: string; bytes: number } | null> {
  const { maxBytes = 2 * 1024 ** 3, timeoutMs = 15 * 60_000 } = options;
  try {
    const response = await fetch(url, {
      dispatcher: new EnvHttpProxyAgent(),
      signal: AbortSignal.timeout(timeoutMs),
      headers: {
        'user-agent': options.userAgent ?? 'depcheck-intelligence',
        ...(options.etag ? { 'if-none-match': options.etag } : {}),
      },
    });
    if (response.status === 304) return null;
    if (!response.ok || !response.body) throw new Error(`HTTP ${response.status}`);
    let bytes = 0;
    const limiter = new Transform({
      transform(chunk: Buffer, _encoding, callback) {
        bytes += chunk.length;
        callback(bytes > maxBytes ? new Error(`larger than ${maxBytes} bytes`) : null, chunk);
      },
    });
    await pipeline(
      Readable.fromWeb(response.body as Parameters<typeof Readable.fromWeb>[0]),
      limiter,
      createWriteStream(destination),
    );
    const etag = response.headers.get('etag');
    return { bytes, ...(etag ? { etag } : {}) };
  } catch (error) {
    await rm(destination, { force: true });
    throw new DepCheckError(
      'SOURCE_UNAVAILABLE',
      `Download of ${url} failed: ${errorMessage(error)}`,
      {
        cause: error,
      },
    );
  }
}
