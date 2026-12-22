import { VERSION } from '@depcheck/engine';

export interface CommentTarget {
  /** e.g. `https://api.github.com`. */
  apiUrl: string;
  /** `owner/name`. */
  repository: string;
  issue: number;
  token: string;
  fetch?: typeof fetch;
}
interface Comment {
  id: number;
  body?: string;
  user: { login: string; type: string } | null;
}
export type CommentResult = 'created' | 'updated' | 'unchanged' | 'skipped';

export class GitHubError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

/** Identifies the comment, so that several projects can each have their own. */
export const commentMarker = (key: string): string =>
  `<!-- depcheck:${key.replace(/[^\w./-]+/g, '_').replace(/--+/g, '-')} -->`;

/**
 * Keeps one comment per project up to date. With `updateOnly`, nothing is
 * posted unless an earlier comment has to be corrected.
 */
export async function upsertComment(
  target: CommentTarget,
  key: string,
  markdown: string,
  { updateOnly = false } = {},
): Promise<CommentResult> {
  const send = target.fetch ?? fetch;
  const request = async <T>(method: string, path: string, body?: unknown): Promise<T> => {
    const response = await send(`${target.apiUrl}${path}`, {
      method,
      headers: {
        accept: 'application/vnd.github+json',
        authorization: `Bearer ${target.token}`,
        'user-agent': `DepCheck/${VERSION}`,
        'x-github-api-version': '2022-11-28',
        ...(body ? { 'content-type': 'application/json' } : {}),
      },
      signal: AbortSignal.timeout(20_000),
      ...(body ? { body: JSON.stringify(body) } : {}),
    });
    if (!response.ok) {
      const detail = (await response.json().catch(() => ({}))) as { message?: string };
      throw new GitHubError(response.status, detail.message ?? `HTTP ${response.status}`);
    }
    return (await response.json()) as T;
  };

  const marker = commentMarker(key);
  const body = `${marker}\n${markdown}`;
  const issue = `/repos/${target.repository}/issues/${target.issue}/comments`;
  // App tokens, the default one included, cannot ask who they are.
  const self = await request<{ login: string }>('GET', '/user').then(
    (user) => user.login,
    () => null,
  );
  let existing: Comment | undefined;
  for (let page = 1; !existing; page++) {
    const comments = await request<Comment[]>('GET', `${issue}?per_page=100&page=${page}`);
    // Anybody can write the marker; only edit what this token may have written.
    existing = comments.find(
      (c) => c.body?.startsWith(marker) && (self ? c.user?.login === self : c.user?.type === 'Bot'),
    );
    if (comments.length < 100) break;
  }
  if (existing) {
    if (existing.body === body) return 'unchanged';
    await request('PATCH', `/repos/${target.repository}/issues/comments/${existing.id}`, { body });
    return 'updated';
  }
  if (updateOnly) return 'skipped';
  await request('POST', issue, { body });
  return 'created';
}
