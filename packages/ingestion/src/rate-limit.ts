import type { RedisLike } from './cache.js';

export interface HostPolicy {
  /** Sustained request rate. Omit for no rate limit. */
  requestsPerSecond?: number;
  /** Requests that may run back to back before the rate applies. */
  burst?: number;
  /** Requests in flight at once. */
  concurrency?: number;
}

export interface Clock {
  now(): number;
  sleep(ms: number): Promise<void>;
}

export const systemClock: Clock = {
  now: () => Date.now(),
  sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
};

/** Decides how long a request to `host` has to wait before it may start. */
export interface RateLimiter {
  /** Reserves a slot and returns the delay in milliseconds before using it. */
  reserve(
    host: string,
    policy: Required<Pick<HostPolicy, 'requestsPerSecond' | 'burst'>>,
  ): Promise<number>;
}

/**
 * Generic cell rate algorithm: a leaky bucket that needs one timestamp per
 * host, which is what makes the Redis variant a single atomic step.
 */
export class LocalRateLimiter implements RateLimiter {
  readonly #arrival = new Map<string, number>();

  constructor(private readonly clock: Clock = systemClock) {}

  async reserve(
    host: string,
    policy: { requestsPerSecond: number; burst: number },
  ): Promise<number> {
    const interval = 1000 / policy.requestsPerSecond;
    const now = this.clock.now();
    const arrival = Math.max(this.#arrival.get(host) ?? now, now);
    this.#arrival.set(host, arrival + interval);
    return Math.max(0, arrival - now - interval * (policy.burst - 1));
  }
}

const RESERVE_SCRIPT = `
local time = redis.call('TIME')
local now = time[1] * 1000 + time[2] / 1000
local interval = tonumber(ARGV[1])
local burst = tonumber(ARGV[2])
local arrival = math.max(tonumber(redis.call('GET', KEYS[1]) or now), now)
local next = arrival + interval
redis.call('SET', KEYS[1], string.format('%.3f', next), 'PX', math.ceil(next - now + interval * burst + 1000))
return math.ceil(math.max(0, arrival - now - interval * (burst - 1)))
`;

/** Shares one budget between every process that talks to the same Redis. */
export class RedisRateLimiter implements RateLimiter {
  constructor(
    private readonly redis: RedisLike,
    private readonly prefix = 'depcheck:rate:',
  ) {}

  async reserve(
    host: string,
    policy: { requestsPerSecond: number; burst: number },
  ): Promise<number> {
    const delay = await this.redis.eval(
      RESERVE_SCRIPT,
      1,
      this.prefix + host,
      1000 / policy.requestsPerSecond,
      policy.burst,
    );
    return Number(delay);
  }
}

export class Semaphore {
  #available: number;
  readonly #waiting: (() => void)[] = [];

  constructor(size: number) {
    this.#available = size;
  }

  async run<T>(task: () => Promise<T>): Promise<T> {
    if (this.#available > 0) this.#available--;
    else await new Promise<void>((resolve) => this.#waiting.push(resolve));
    try {
      return await task();
    } finally {
      const next = this.#waiting.shift();
      if (next) next();
      else this.#available++;
    }
  }
}

/**
 * Conservative defaults for the public services DepCheck talks to. Documented
 * limits are honoured exactly; the rest are chosen to be polite.
 */
export const DEFAULT_HOST_POLICIES: Record<string, HostPolicy> = {
  'registry.npmjs.org': { concurrency: 16 },
  // Undocumented, but it answers bursts of a few dozen requests with HTTP 429.
  'api.npmjs.org': { requestsPerSecond: 4, burst: 8, concurrency: 2 },
  'pypi.org': { concurrency: 10 },
  'pypistats.org': { requestsPerSecond: 0.5, burst: 5, concurrency: 1 },
  'index.crates.io': { concurrency: 16 },
  // The crates.io data access policy allows one request per second.
  'crates.io': { requestsPerSecond: 1, burst: 1, concurrency: 1 },
  'repo1.maven.org': { requestsPerSecond: 10, burst: 20, concurrency: 6 },
  'api.nuget.org': { concurrency: 12 },
  'azuresearch-usnc.nuget.org': { requestsPerSecond: 10, burst: 10, concurrency: 4 },
  'api.osv.dev': { concurrency: 8 },
  'api.github.com': { concurrency: 6 },
  'gitlab.com': { requestsPerSecond: 5, burst: 10, concurrency: 4 },
  // 5 requests per rolling 30 seconds without an API key.
  'services.nvd.nist.gov': { requestsPerSecond: 5 / 30, burst: 5, concurrency: 1 },
  'endoflife.date': { requestsPerSecond: 5, burst: 5, concurrency: 2 },
};

export const FALLBACK_HOST_POLICY: HostPolicy = { concurrency: 8 };
