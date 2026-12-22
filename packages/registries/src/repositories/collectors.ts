import { DepCheckError, type RepositoryActivity, type Sourced, sourced } from '@depcheck/core';
import type { HttpClient } from '@depcheck/ingestion';
import { parseRepositoryUrl, type RepositoryLocation } from './url.js';

export const ACTIVITY_WINDOW_DAYS = 90;
const PAGE = 100;
/** Activity changes slowly compared to forge rate limits. */
const TTL_SECONDS = 3 * 86_400;

/** Reads activity from one code forge. */
export interface RepositoryCollector {
  readonly source: string;
  supports(location: RepositoryLocation): boolean;
  collect(location: RepositoryLocation, now: Date): Promise<Sourced<RepositoryActivity>>;
}

/** Start of the window, truncated to a day so that URLs stay cacheable. */
function windowStart(now: Date): string {
  const start = new Date(now.getTime() - ACTIVITY_WINDOW_DAYS * 86_400_000);
  return `${start.toISOString().slice(0, 10)}T00:00:00Z`;
}

const since = (date: string | null | undefined, start: string): boolean =>
  date !== null && date !== undefined && Date.parse(date) >= Date.parse(start);

export class GitHubCollector implements RepositoryCollector {
  readonly source = 'github';

  constructor(
    private readonly http: HttpClient,
    private readonly token?: string,
  ) {}

  supports(location: RepositoryLocation): boolean {
    return location.host === 'github.com';
  }

  #get<T>(path: string, reduce: { id: string; fn: (body: string) => T }): Promise<Sourced<T>> {
    return this.http.getJson(`https://api.github.com${path}`, {
      source: this.source,
      ttlSeconds: TTL_SECONDS,
      headers: {
        accept: 'application/vnd.github+json',
        'x-github-api-version': '2022-11-28',
        ...(this.token ? { authorization: `Bearer ${this.token}` } : {}),
      },
      reduce,
    });
  }

  async collect(location: RepositoryLocation, now: Date): Promise<Sourced<RepositoryActivity>> {
    const start = windowStart(now);
    const base = `/repos/${location.path}`;
    const repository = await this.#get(base, {
      id: 'github-repo-1',
      fn: (body) => {
        const r = JSON.parse(body) as {
          archived: boolean;
          stargazers_count: number;
          forks_count: number;
          open_issues_count: number;
          pushed_at?: string;
        };
        return {
          archived: r.archived,
          stars: r.stargazers_count,
          forks: r.forks_count,
          openIssues: r.open_issues_count,
          pushedAt: r.pushed_at,
        };
      },
    });
    const [commits, issues] = await Promise.all([
      this.#get(`${base}/commits?since=${start}&per_page=${PAGE}`, {
        id: 'github-commits-1',
        fn: (body) =>
          (
            JSON.parse(body) as {
              author?: { login?: string } | null;
              commit: { author?: { email?: string; date?: string } | null };
            }[]
          ).map((c) => ({
            author: c.author?.login ?? c.commit.author?.email ?? 'unknown',
            date: c.commit.author?.date,
          })),
      }),
      // One call covers both issues and pull requests touched in the window.
      this.#get(`${base}/issues?state=all&since=${start}&per_page=${PAGE}`, {
        id: 'github-issues-1',
        fn: (body) =>
          (
            JSON.parse(body) as {
              created_at: string;
              closed_at?: string | null;
              pull_request?: { merged_at?: string | null };
            }[]
          ).map((i) => ({
            created: i.created_at,
            closed: i.closed_at ?? null,
            pull: i.pull_request !== undefined,
            merged: i.pull_request?.merged_at ?? null,
          })),
      }),
    ]);
    const plain = issues.value.filter((i) => !i.pull);
    const pulls = issues.value.filter((i) => i.pull);
    const lastCommitAt = commits.value[0]?.date ?? repository.value.pushedAt;
    return sourced(
      {
        url: location.url,
        archived: repository.value.archived,
        stars: repository.value.stars,
        forks: repository.value.forks,
        ...(lastCommitAt ? { lastCommitAt } : {}),
        windowDays: ACTIVITY_WINDOW_DAYS,
        commits: commits.value.length,
        activeContributors: new Set(commits.value.map((c) => c.author)).size,
        issuesOpened: plain.filter((i) => since(i.created, start)).length,
        issuesClosed: plain.filter((i) => since(i.closed, start)).length,
        pullRequestsOpened: pulls.filter((i) => since(i.created, start)).length,
        pullRequestsMerged: pulls.filter((i) => since(i.merged, start)).length,
        openIssues: repository.value.openIssues,
        capped: commits.value.length === PAGE || issues.value.length === PAGE,
      },
      repository.provenance,
    );
  }
}

export class GitLabCollector implements RepositoryCollector {
  readonly source = 'gitlab';

  constructor(
    private readonly http: HttpClient,
    private readonly token?: string,
  ) {}

  supports(location: RepositoryLocation): boolean {
    return location.host === 'gitlab.com';
  }

  #get<T>(path: string, id: string): Promise<Sourced<T>> {
    return this.http.getJson<T>(`https://gitlab.com/api/v4/projects/${path}`, {
      source: this.source,
      ttlSeconds: TTL_SECONDS,
      ...(this.token ? { headers: { 'private-token': this.token } } : {}),
      reduce: { id: `gitlab-${id}-1`, fn: (body) => JSON.parse(body) as T },
    });
  }

  async collect(location: RepositoryLocation, now: Date): Promise<Sourced<RepositoryActivity>> {
    const start = windowStart(now);
    const id = encodeURIComponent(location.path);
    interface Item {
      created_at: string;
      closed_at?: string | null;
      merged_at?: string | null;
    }
    const project = await this.#get<{
      archived?: boolean;
      star_count: number;
      forks_count: number;
      open_issues_count?: number;
      last_activity_at?: string;
    }>(id, 'project');
    const [commits, issues, merges] = await Promise.all([
      this.#get<{ author_email: string; created_at: string }[]>(
        `${id}/repository/commits?since=${start}&per_page=${PAGE}`,
        'commits',
      ),
      this.#get<Item[]>(`${id}/issues?updated_after=${start}&per_page=${PAGE}`, 'issues'),
      this.#get<Item[]>(`${id}/merge_requests?updated_after=${start}&per_page=${PAGE}`, 'merges'),
    ]);
    const lastCommitAt = commits.value[0]?.created_at ?? project.value.last_activity_at;
    return sourced(
      {
        url: location.url,
        archived: project.value.archived ?? null,
        stars: project.value.star_count,
        forks: project.value.forks_count,
        ...(lastCommitAt ? { lastCommitAt } : {}),
        windowDays: ACTIVITY_WINDOW_DAYS,
        commits: commits.value.length,
        activeContributors: new Set(commits.value.map((c) => c.author_email)).size,
        issuesOpened: issues.value.filter((i) => since(i.created_at, start)).length,
        issuesClosed: issues.value.filter((i) => since(i.closed_at, start)).length,
        pullRequestsOpened: merges.value.filter((i) => since(i.created_at, start)).length,
        pullRequestsMerged: merges.value.filter((i) => since(i.merged_at, start)).length,
        openIssues: project.value.open_issues_count ?? null,
        capped: [commits, issues, merges].some((r) => r.value.length === PAGE),
      },
      project.provenance,
    );
  }
}

/** Dispatches to the first collector that understands a repository URL. */
export class RepositoryCollectors {
  constructor(private readonly collectors: readonly RepositoryCollector[]) {}

  async collect(url: string, now = new Date()): Promise<Sourced<RepositoryActivity>> {
    const location = parseRepositoryUrl(url);
    const collector = location && this.collectors.find((c) => c.supports(location));
    if (!location || !collector) {
      throw new DepCheckError('SOURCE_UNAVAILABLE', `No activity collector for ${url}`);
    }
    return collector.collect(location, now);
  }
}
