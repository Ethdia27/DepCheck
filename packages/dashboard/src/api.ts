import type { DependencyReport, ScanReport } from '@depcheck/core';
import type { Identity, Role } from '@depcheck/sdk/client';
import { ApiError, DepCheckClient } from '@depcheck/sdk/client';
import { QueryClient, useQuery } from '@tanstack/react-query';
import { createContext, useContext } from 'react';

export const api = new DepCheckClient({ baseUrl: '' });
export const messageOf = (error: unknown): string =>
  error instanceof Error ? error.message : String(error);

export const queries = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 30_000,
      retry: (count, error) => count < 2 && !(error instanceof ApiError && error.status < 500),
    },
  },
});
// A session that ends brings the login page back.
queries.getQueryCache().subscribe(({ query, type }) => {
  const { error } = query.state;
  if (type === 'updated' && error instanceof ApiError && error.status === 401) {
    if (query.queryKey[0] !== 'me') queries.invalidateQueries({ queryKey: ['me'] });
  }
});

export const IdentityContext = createContext<Identity | null>(null);
export function useRole(role: Role): boolean {
  const roles: Role[] = ['reader', 'writer', 'admin'];
  const own = useContext(IdentityContext)?.role ?? 'reader';
  return roles.indexOf(own) >= roles.indexOf(role);
}

export const useProject = (id: string) =>
  useQuery({
    queryKey: ['project', id],
    queryFn: () => api.projects.get(id),
    // A running scan becomes visible without reloading.
    refetchInterval: 15_000,
  });

/** Every project, page by page. */
export const useProjects = () =>
  useQuery({
    queryKey: ['projects'],
    queryFn: async () => {
      const items = [];
      let cursor: string | undefined;
      do {
        const page = await api.projects.list({ limit: 200, ...(cursor ? { cursor } : {}) });
        items.push(...page.items);
        cursor = page.nextCursor ?? undefined;
      } while (cursor);
      return items;
    },
  });

export interface Loaded {
  report: ScanReport;
  byKey: Map<string, DependencyReport>;
  describe: (path: readonly string[]) => string;
}
export const useReport = (scanId: string | undefined, policyStatus?: string | null) =>
  useQuery({
    // The verdict is part of the key because a policy change rewrites the report.
    queryKey: ['report', scanId, policyStatus],
    enabled: scanId !== undefined,
    staleTime: Number.POSITIVE_INFINITY,
    gcTime: 60_000,
    queryFn: async (): Promise<Loaded> => {
      const report = await api.scans.report(scanId!);
      const names = new Map(
        report.snapshots.flatMap((s) => s.importers.map((i) => [i.id, i.name])),
      );
      return {
        report,
        byKey: new Map(report.dependencies.map((d) => [d.key, d])),
        describe: (path) => path.map((id) => names.get(id) ?? shortName(id)).join(' › '),
      };
    },
  });

/** `name@version` without the ecosystem. */
export const shortName = (key: string): string => key.slice(key.indexOf(':') + 1);
/** Links come from package metadata, which anyone can write. */
export const safeUrl = (url: string | null | undefined): string | undefined =>
  url && /^https?:\/\//i.test(url) ? url : undefined;
export const plural = (n: number, one: string, many = `${one}s`): string =>
  `${n.toLocaleString()} ${n === 1 ? one : many}`;
export const date = (iso: string | null | undefined): string =>
  iso ? new Date(iso).toLocaleDateString(undefined, { dateStyle: 'medium' }) : '–';
export const dateTime = (iso: string | null | undefined): string =>
  iso ? new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : '–';
export function ago(iso: string): string {
  const seconds = (Date.now() - Date.parse(iso)) / 1000;
  const format = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' });
  if (seconds < 90) return 'just now';
  if (seconds < 5400) return format.format(-Math.round(seconds / 60), 'minute');
  if (seconds < 129_600) return format.format(-Math.round(seconds / 3600), 'hour');
  return format.format(-Math.round(seconds / 86_400), 'day');
}
