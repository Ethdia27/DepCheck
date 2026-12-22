export interface RepositoryLocation {
  host: string;
  /** Owner and name; GitLab may nest groups. */
  path: string;
  url: string;
}

const HOSTS = new Set(['github.com', 'gitlab.com', 'bitbucket.org', 'codeberg.org']);

/** Understands the many ways manifests spell a repository. */
export function parseRepositoryUrl(input: string): RepositoryLocation | null {
  let text = input.trim();
  const shorthand = /^(?:(github|gitlab|bitbucket):)?([\w.-]+\/[\w.-]+)$/.exec(text);
  if (shorthand) {
    const host = { github: 'github.com', gitlab: 'gitlab.com', bitbucket: 'bitbucket.org' }[
      shorthand[1] ?? 'github'
    ]!;
    text = `https://${host}/${shorthand[2]}`;
  }
  text = text
    .replace(/^scm:(git|svn):/, '')
    .replace(/^git\+/, '')
    .replace(/^(?:ssh:\/\/)?git@([^:/]+)[:/]/, 'https://$1/')
    .replace(/^(git|ssh|http):\/\//, 'https://');
  let url: URL;
  try {
    url = new URL(text);
  } catch {
    return null;
  }
  const host = url.hostname.toLowerCase().replace(/^www\./, '');
  if (!HOSTS.has(host)) return null;
  const segments = url.pathname
    .replace(/\/-\/.*$/, '')
    .split('/')
    .filter(Boolean);
  const parts = host === 'gitlab.com' ? segments : segments.slice(0, 2);
  if (parts.length < 2 || ['sponsors', 'orgs', 'topics'].includes(parts[0]!)) return null;
  const path = parts.join('/').replace(/\.git$/, '');
  return { host, path, url: `https://${host}/${path}` };
}

export function normalizeRepositoryUrl(input: string): string | null {
  return parseRepositoryUrl(input)?.url ?? null;
}
