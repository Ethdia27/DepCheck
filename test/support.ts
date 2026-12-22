import { HttpClient, type HttpClientOptions } from '@depcheck/ingestion';

export type Route = unknown | ((url: string, body: string | undefined) => unknown);

/** An HTTP client backed by a table of URL → JSON value, text or Response. */
export function fakeHttp(routes: Record<string, Route>, options: HttpClientOptions = {}) {
  const calls: { url: string; headers: Record<string, string>; body?: string }[] = [];
  const http = new HttpClient({
    retries: 0,
    hostPolicies: {
      'crates.io': {},
      'services.nvd.nist.gov': {},
      'endoflife.date': {},
      'api.npmjs.org': {},
      'gitlab.com': {},
      'repo1.maven.org': {},
    },
    fetch: async (url, init) => {
      calls.push({ url, headers: init.headers, ...(init.body ? { body: init.body } : {}) });
      const match = Object.hasOwn(routes, url)
        ? url
        : Object.keys(routes).find((r) => r.endsWith('*') && url.startsWith(r.slice(0, -1)));
      if (match === undefined) return new Response('not found', { status: 404 });
      const route = routes[match];
      const value = typeof route === 'function' ? await route(url, init.body) : route;
      if (value instanceof Response) return value.clone();
      return new Response(typeof value === 'string' ? value : JSON.stringify(value));
    },
    ...options,
  });
  return { http, calls };
}
