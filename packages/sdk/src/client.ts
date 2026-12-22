import type { PolicyDocument, ReportDiff, ScanReport } from '@depcheck/core';
import type { z } from 'zod';
import type {
  Comparison,
  CreatedTokenSchema,
  CreatedWebhookSchema,
  DeliverySchema,
  Graph,
  GraphInsights,
  Identity,
  InventoryPageSchema,
  Overview,
  PolicyResponse,
  Project,
  ProjectPageSchema,
  Role,
  Scan,
  ScanPageSchema,
  StartScan,
  Token,
  TrendPoint,
  UploadReport,
  Webhook,
  WebhookEvent,
} from './api.js';

export * from './api.js';

export class ApiError extends Error {
  override readonly name = 'ApiError';
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

export interface ClientOptions {
  /** Address of the server, e.g. `https://depcheck.example.com`. */
  baseUrl: string;
  /** API token. Browsers can rely on the session cookie instead. */
  token?: string;
  fetch?: typeof fetch;
  timeoutMs?: number;
}

const COMPRESS_FROM = 100_000;
const gzip = (text: string): Promise<ArrayBuffer> =>
  new Response(new Blob([text]).stream().pipeThrough(new CompressionStream('gzip'))).arrayBuffer();

type Query = Record<string, string | number | boolean | undefined>;
export interface PageOptions {
  limit?: number;
  cursor?: string;
}

/** Typed access to the REST API of a DepCheck server. */
export class DepCheckClient {
  readonly #base: string;
  readonly #fetch: typeof fetch;
  constructor(private readonly options: ClientOptions) {
    this.#base = `${options.baseUrl.replace(/\/+$/, '')}/api/v1`;
    this.#fetch = options.fetch ?? ((...args) => globalThis.fetch(...args));
  }

  async #request<T>(
    method: string,
    path: string,
    { query, body }: { query?: Query; body?: unknown } = {},
  ): Promise<T> {
    const search = new URLSearchParams();
    for (const [name, value] of Object.entries(query ?? {})) {
      if (value !== undefined) search.set(name, String(value));
    }
    const text = body === undefined ? undefined : JSON.stringify(body);
    // Reports repeat themselves a lot and shrink to about a tenth.
    const compress = text !== undefined && text.length > COMPRESS_FROM;
    const response = await this.#fetch(
      `${this.#base}${path}${search.size > 0 ? `?${search}` : ''}`,
      {
        method,
        headers: {
          accept: 'application/json',
          // Browsers cannot send this header cross-site without permission.
          'x-depcheck-client': 'sdk',
          ...(text === undefined ? {} : { 'content-type': 'application/json' }),
          ...(compress ? { 'content-encoding': 'gzip' } : {}),
          ...(this.options.token ? { authorization: `Bearer ${this.options.token}` } : {}),
        },
        signal: AbortSignal.timeout(this.options.timeoutMs ?? 60_000),
        ...(text === undefined ? {} : { body: compress ? await gzip(text) : text }),
      },
    );
    if (response.status === 204) return undefined as T;
    const answer = await response.text();
    let value: unknown;
    try {
      value = JSON.parse(answer);
    } catch {
      throw new ApiError(
        response.status,
        'INVALID_RESPONSE',
        `The server answered with HTTP ${response.status} and no JSON`,
      );
    }
    if (!response.ok) {
      const { code = 'UNKNOWN', message = `HTTP ${response.status}` } =
        (value as { error?: { code?: string; message?: string } }).error ?? {};
      throw new ApiError(response.status, code, message);
    }
    return value as T;
  }

  identity(): Promise<Identity> {
    return this.#request('GET', '/me');
  }

  /** Stores a finished report, creating the project when needed. */
  uploadReport(input: UploadReport): Promise<Scan> {
    return this.#request('POST', '/reports', { body: input });
  }

  readonly projects = {
    list: (page: PageOptions & { search?: string } = {}) =>
      this.#request<z.infer<typeof ProjectPageSchema>>('GET', '/projects', { query: { ...page } }),
    create: (name: string) => this.#request<Project>('POST', '/projects', { body: { name } }),
    get: (id: string) => this.#request<Project>('GET', `/projects/${id}`),
    update: (
      id: string,
      change: { name?: string; scheduled?: boolean; defaultBranch?: string | null },
    ) => this.#request<Project>('PATCH', `/projects/${id}`, { body: change }),
    delete: (id: string) => this.#request<void>('DELETE', `/projects/${id}`),
    scans: (id: string, page: PageOptions = {}) =>
      this.#request<z.infer<typeof ScanPageSchema>>('GET', `/projects/${id}/scans`, {
        query: { ...page },
      }),
    /** Queues a scan of the given manifests and lockfiles on the server. */
    scan: (id: string, input: StartScan) =>
      this.#request<Scan>('POST', `/projects/${id}/scans`, { body: input }),
    trends: (id: string, days?: number) =>
      this.#request<{ points: TrendPoint[] }>('GET', `/projects/${id}/trends`, { query: { days } }),
    graph: (id: string, query: { focus?: string; depth?: number; limit?: number } = {}) =>
      this.#request<Graph>('GET', `/projects/${id}/graph`, { query }),
    insights: (id: string) => this.#request<GraphInsights>('GET', `/projects/${id}/graph/insights`),
    compare: (ids: string[]) =>
      this.#request<Comparison>('GET', '/projects/compare', { query: { ids: ids.join(',') } }),
  };

  readonly scans = {
    get: (id: string) => this.#request<Scan>('GET', `/scans/${id}`),
    report: (id: string) => this.#request<ScanReport>('GET', `/scans/${id}/report`),
    diff: (before: string, after: string) =>
      this.#request<ReportDiff>('GET', `/scans/${after}/diff/${before}`),
    /** Polls until the scan has finished, successfully or not. */
    wait: async (
      id: string,
      { intervalMs = 1000, timeoutMs = 600_000 }: { intervalMs?: number; timeoutMs?: number } = {},
    ): Promise<Scan> => {
      const deadline = Date.now() + timeoutMs;
      for (;;) {
        const scan = await this.scans.get(id);
        if (scan.status === 'completed' || scan.status === 'failed') return scan;
        if (Date.now() > deadline) {
          throw new ApiError(0, 'TIMEOUT', `Scan ${id} is still ${scan.status}`);
        }
        await new Promise((resolve) => setTimeout(resolve, intervalMs));
      }
    },
  };

  readonly organization = {
    overview: () => this.#request<Overview>('GET', '/organization/overview'),
    inventory: (
      query: PageOptions & {
        search?: string;
        ecosystem?: string;
        vulnerable?: boolean;
        sort?: 'projects' | 'health' | 'name';
      } = {},
    ) =>
      this.#request<z.infer<typeof InventoryPageSchema>>('GET', '/organization/inventory', {
        query: { ...query },
      }),
  };

  /** Omit the project to read or change the organisation-wide policy. */
  readonly policy = {
    get: (projectId?: string) => this.#request<PolicyResponse>('GET', policyPath(projectId)),
    set: (policy: Partial<PolicyDocument>, projectId?: string) =>
      this.#request<PolicyResponse>('PUT', policyPath(projectId), { body: policy }),
    reset: (projectId?: string) => this.#request<void>('DELETE', policyPath(projectId)),
  };

  readonly webhooks = {
    list: () => this.#request<{ items: Webhook[] }>('GET', '/webhooks'),
    create: (url: string, events: WebhookEvent[]) =>
      this.#request<z.infer<typeof CreatedWebhookSchema>>('POST', '/webhooks', {
        body: { url, events },
      }),
    delete: (id: string) => this.#request<void>('DELETE', `/webhooks/${id}`),
    deliveries: (id: string) =>
      this.#request<{ items: z.infer<typeof DeliverySchema>[] }>(
        'GET',
        `/webhooks/${id}/deliveries`,
      ),
  };

  readonly tokens = {
    list: () => this.#request<{ items: Token[] }>('GET', '/tokens'),
    create: (input: { name: string; role: Role; expiresAt?: string }) =>
      this.#request<z.infer<typeof CreatedTokenSchema>>('POST', '/tokens', { body: input }),
    revoke: (id: string) => this.#request<void>('DELETE', `/tokens/${id}`),
  };

  /** Browser sessions: exchanges a token for an HttpOnly cookie. */
  readonly session = {
    create: (token: string) => this.#request<Identity>('POST', '/session', { body: { token } }),
    delete: () => this.#request<void>('DELETE', '/session'),
  };
}

const policyPath = (projectId?: string) =>
  projectId ? `/projects/${projectId}/policy` : '/policy';
