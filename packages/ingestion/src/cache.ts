import { createHash, randomUUID } from 'node:crypto';
import { mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';

export interface CacheEntry {
  body: string;
  storedAt: number;
  expiresAt: number;
  etag?: string;
  lastModified?: string;
  /** The provider answered 404; `body` is empty. */
  notFound?: boolean;
}

/**
 * Entries outlive `expiresAt` so they can be revalidated, or served stale when
 * a provider is down. Stores drop them after `retainSeconds`.
 */
export interface CacheStore {
  get(key: string): Promise<CacheEntry | null>;
  set(key: string, entry: CacheEntry, retainSeconds: number): Promise<void>;
}

export class MemoryCache implements CacheStore {
  readonly #entries = new Map<string, CacheEntry>();
  #size = 0;

  constructor(private readonly maxBytes = 128 * 1024 * 1024) {}

  async get(key: string): Promise<CacheEntry | null> {
    const entry = this.#entries.get(key);
    if (!entry) return null;
    // Re-insert to keep the map in least-recently-used order.
    this.#entries.delete(key);
    this.#entries.set(key, entry);
    return entry;
  }

  async set(key: string, entry: CacheEntry): Promise<void> {
    this.#remove(key);
    if (entry.body.length > this.maxBytes / 4) return;
    this.#entries.set(key, entry);
    this.#size += entry.body.length;
    for (const oldest of this.#entries.keys()) {
      if (this.#size <= this.maxBytes) break;
      this.#remove(oldest);
    }
  }

  #remove(key: string): void {
    const existing = this.#entries.get(key);
    if (!existing) return;
    this.#size -= existing.body.length;
    this.#entries.delete(key);
  }
}

export class FileCache implements CacheStore {
  constructor(private readonly directory: string) {}

  #path(key: string): string {
    const hash = createHash('sha256').update(key).digest('hex');
    return path.join(this.directory, hash.slice(0, 2), `${hash.slice(2)}.json`);
  }

  async get(key: string): Promise<CacheEntry | null> {
    const file = this.#path(key);
    try {
      const { retainUntil, ...entry } = JSON.parse(await readFile(file, 'utf8')) as CacheEntry & {
        retainUntil: number;
      };
      if (typeof entry.body !== 'string') return null;
      if (retainUntil < Date.now()) {
        await rm(file, { force: true });
        return null;
      }
      return entry;
    } catch {
      // Missing or corrupt entries are both just cache misses.
      return null;
    }
  }

  async set(key: string, entry: CacheEntry, retainSeconds: number): Promise<void> {
    const file = this.#path(key);
    await mkdir(path.dirname(file), { recursive: true });
    // Write then rename, so concurrent scans never read half an entry.
    const temporary = `${file}.${randomUUID()}.tmp`;
    await writeFile(
      temporary,
      JSON.stringify({ ...entry, retainUntil: Date.now() + retainSeconds * 1000 }),
      { mode: 0o600 },
    );
    await rename(temporary, file);
  }
}

/** The subset of a Redis client that DepCheck needs; `ioredis` satisfies it. */
export interface RedisLike {
  get(key: string): Promise<string | null>;
  set(key: string, value: string, mode: 'EX', seconds: number): Promise<unknown>;
  eval(script: string, keyCount: number, ...args: (string | number)[]): Promise<unknown>;
}

export class RedisCache implements CacheStore {
  constructor(
    private readonly redis: RedisLike,
    private readonly prefix = 'depcheck:http:',
  ) {}

  async get(key: string): Promise<CacheEntry | null> {
    const raw = await this.redis.get(this.prefix + key);
    return raw === null ? null : (JSON.parse(raw) as CacheEntry);
  }

  async set(key: string, entry: CacheEntry, retainSeconds: number): Promise<void> {
    await this.redis.set(
      this.prefix + key,
      JSON.stringify(entry),
      'EX',
      Math.max(1, Math.ceil(retainSeconds)),
    );
  }
}

/** Reads through fast stores to slow ones and back-fills on the way out. */
export class TieredCache implements CacheStore {
  constructor(private readonly tiers: CacheStore[]) {}

  async get(key: string): Promise<CacheEntry | null> {
    for (const [index, tier] of this.tiers.entries()) {
      const entry = await tier.get(key);
      if (!entry) continue;
      const remaining = Math.max(60, (entry.expiresAt - Date.now()) / 1000);
      await Promise.all(this.tiers.slice(0, index).map((t) => t.set(key, entry, remaining)));
      return entry;
    }
    return null;
  }

  async set(key: string, entry: CacheEntry, retainSeconds: number): Promise<void> {
    await Promise.all(this.tiers.map((t) => t.set(key, entry, retainSeconds)));
  }
}
