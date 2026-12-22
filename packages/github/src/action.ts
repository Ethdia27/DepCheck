import { existsSync, readFileSync, statSync } from 'node:fs';
import { mkdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import {
  type Config,
  DepCheckError,
  diffReports,
  errorMessage,
  type PolicyResult,
  type PolicyViolation,
  parseConfig,
  type ScanReport,
} from '@depcheck/core';
import { type ContextOptions, findConfigFile, loadConfig, scanPath } from '@depcheck/engine';
import {
  indexDependencies,
  manifestOf,
  plural,
  render,
  renderMarkdown,
  renderSarif,
  renderTerminal,
} from '@depcheck/reporters';
import { DepCheckClient } from '@depcheck/sdk/client';
import { GitHubError, upsertComment } from './comments.js';
import { Git } from './git.js';
import { type Environment, Workflow } from './workflow.js';

export interface ActionOptions {
  environment?: Environment;
  cwd?: string;
  write?: (text: string) => void;
  /** Replaces network access in tests. */
  context?: ContextOptions;
  fetch?: typeof fetch;
}

interface PullRequest {
  number: number | null;
  /** Commit that the changes are compared with. */
  base: string;
  /** Runs with secrets, on behalf of code that nobody has reviewed. */
  privileged: boolean;
}
type Status = PolicyResult['status'];

/** GitHub shows at most ten annotations of each level per step. */
const MAX_ANNOTATIONS = 10;

/** Runs the action. Returns the exit code of the step. */
export async function runAction(options: ActionOptions = {}): Promise<number> {
  const environment = options.environment ?? process.env;
  const workflow = new Workflow(
    environment,
    options.write ?? ((text) => process.stdout.write(text)),
  );
  try {
    return await execute(workflow, options);
  } catch (error) {
    workflow.annotate('error', errorMessage(error), { title: 'DepCheck could not run' });
    if (!(error instanceof DepCheckError) && error instanceof Error && error.stack) {
      workflow.print(error.stack);
    }
    return 1;
  }
}

async function execute(workflow: Workflow, options: ActionOptions): Promise<number> {
  const { environment } = workflow;
  const cwd = path.resolve(options.cwd ?? environment.GITHUB_WORKSPACE ?? process.cwd());
  const failOn = workflow.choice('fail-on', ['error', 'warn', 'never'], 'error');
  const scope = workflow.choice('scope', ['changes', 'all'], 'changes');
  const commenting = workflow.choice('comment', ['changes', 'always', 'never'], 'changes');
  const annotations = workflow.flag('annotations', true);
  const token = workflow.input('github-token');
  const temporary = environment.RUNNER_TEMP ?? tmpdir();

  const target = path.resolve(cwd, workflow.input('path') || '.');
  if (!isWithin(cwd, target)) {
    throw new DepCheckError('INVALID_INPUT', 'Input path must stay inside the workspace');
  }
  if (!existsSync(target)) {
    throw new DepCheckError(
      'INVALID_INPUT',
      `${workflow.input('path') || 'The workspace'} does not exist. Is actions/checkout missing?`,
    );
  }
  const directory = statSync(target).isFile() ? path.dirname(target) : target;

  const context: ContextOptions = {
    // One moment for both scans, so that ages do not differ between them.
    now: new Date(),
    ...options.context,
    environment: {
      ...environment,
      ...(token ? { GITHUB_TOKEN: token } : {}),
      DEPCHECK_CACHE_DIR: environment.DEPCHECK_CACHE_DIR ?? path.join(temporary, 'depcheck-cache'),
    },
  };
  const scan = (where: string, config: Config) => scanPath(where, { ...context, config });

  const git = new Git(directory);
  const pull = await readPullRequest(environment, git);
  let report: ScanReport | undefined;
  let baseline: ScanReport | undefined;
  if (pull) {
    const root = await git.root().catch((error) => {
      throw new DepCheckError(
        'INVALID_INPUT',
        `Pull requests need a Git checkout to compare with: ${errorMessage(error)}`,
      );
    });
    const compare = async (checkout: string) => {
      const before = (file: string) => path.join(checkout, path.relative(root, file));
      const config = await trustedConfig(workflow, cwd, directory, pull, before);
      report = await scan(target, config);
      baseline = existsSync(before(target))
        ? await scan(before(target), config).catch((error) => {
            if (error instanceof DepCheckError && error.code === 'NO_MANIFESTS')
              return empty(report!);
            throw error;
          })
        : empty(report);
    };
    // The policy must come from the base, so there is nothing to fall back to.
    await git.withCheckout(pull.base, temporary, compare);
  } else {
    const explicit = workflow.input('config');
    const { config } = await loadConfig(
      directory,
      explicit ? path.resolve(cwd, explicit) : undefined,
    );
    report = await scan(target, config);
  }
  if (!report) throw new Error('The scan has no result');

  const onlyChanges = baseline !== undefined && scope === 'changes';
  const violations = onlyChanges
    ? diffReports(baseline!, report).newViolations
    : report.policy.violations;
  const status = statusOf(violations);
  const markdown = renderMarkdown(report, {
    verdict: status,
    ...(baseline ? { baseline } : {}),
  });

  workflow.print(renderTerminal(report, { color: false }));
  workflow.summary(markdown);
  const location = path.relative(cwd, directory).split(path.sep).join('/');
  if (annotations) annotate(workflow, report, violations, location);
  await writeReports(workflow, report, markdown, location, temporary);
  workflow.output('status', status);
  workflow.output('health-score', report.summary.healthScore ?? '');
  workflow.output(
    'advisories',
    Object.values(report.summary.vulnerabilities).reduce((a, b) => a + b, report.summary.malicious),
  );
  workflow.output('violations', violations.filter((v) => v.level !== 'info').length);

  if (pull?.number && commenting !== 'never') {
    const changed = baseline ? diffReports(baseline, report).changes.length > 0 : true;
    await comment(workflow, options, token, pull.number, {
      key: workflow.input('project') || location || 'root',
      markdown,
      updateOnly: commenting === 'changes' && !changed && status === 'pass',
    });
  }
  if (!pull) await upload(workflow, options, report);

  const failed =
    failOn !== 'never' && (status === 'fail' || (status === 'warn' && failOn === 'warn'));
  if (failed) {
    const relevant = violations.filter((v) => v.level === 'error' || failOn === 'warn');
    workflow.annotate(
      'error',
      `${plural(relevant.filter((v) => v.level !== 'info').length, 'policy violation')}${onlyChanges ? ' introduced by this change' : ''}. See the job summary for details.`,
      { title: 'DepCheck policy failed' },
    );
  }
  return failed ? 1 : 0;
}

export async function readPullRequest(
  environment: Environment,
  git: Pick<Git, 'parents'>,
): Promise<PullRequest | null> {
  const event = environment.GITHUB_EVENT_NAME;
  if (!event || !['pull_request', 'pull_request_target', 'merge_group'].includes(event))
    return null;
  const payload = JSON.parse(readFileSync(environment.GITHUB_EVENT_PATH ?? '', 'utf8')) as {
    pull_request?: { number: number; base: { sha: string } };
    merge_group?: { base_sha: string };
  };
  if (event === 'merge_group') {
    const base = payload.merge_group?.base_sha;
    return base ? { number: null, base, privileged: false } : null;
  }
  if (!payload.pull_request) return null;
  let base = payload.pull_request.base.sha;
  // GitHub tests a merge with the current base, which may be newer than the
  // one in the event. Its first parent is what the changes really apply to.
  if (/^refs\/pull\/\d+\/merge$/.test(environment.GITHUB_REF ?? '')) {
    const parents = await git.parents().catch(() => []);
    if (parents.length === 2) base = parents[0]!;
  }
  return {
    number: payload.pull_request.number,
    base,
    privileged: event === 'pull_request_target',
  };
}

/**
 * Takes the configuration from the base commit. A pull request can therefore
 * neither relax the policy it is judged by nor run code through it.
 */
async function trustedConfig(
  workflow: Workflow,
  cwd: string,
  directory: string,
  pull: PullRequest,
  before: (file: string) => string,
): Promise<Config> {
  const explicit = workflow.input('config');
  const proposed = explicit ? path.resolve(cwd, explicit) : findConfigFile(directory);
  const approved = explicit ? before(proposed!) : findConfigFile(before(directory));
  if (approved && existsSync(approved)) {
    return (await loadConfig(before(directory), approved)).config;
  }
  if (!proposed) return parseConfig({});
  if (!existsSync(proposed)) {
    throw new DepCheckError('CONFIG_INVALID', `${explicit} does not exist`);
  }
  const name = path.relative(cwd, proposed);
  if (pull.privileged) {
    workflow.annotate(
      'warning',
      `${name} does not exist on the base branch and is ignored until it is merged. The default policy applies.`,
      { title: 'DepCheck configuration not used' },
    );
    return parseConfig({});
  }
  workflow.annotate('notice', `${name} is new in this pull request and used as proposed.`, {
    title: 'DepCheck configuration',
  });
  return (await loadConfig(directory, proposed)).config;
}

export function statusOf(violations: readonly PolicyViolation[]): Status {
  if (violations.some((v) => v.level === 'error')) return 'fail';
  return violations.some((v) => v.level === 'warn') ? 'warn' : 'pass';
}

/** Baseline of a project that the base commit does not have. */
const empty = (report: ScanReport): ScanReport => ({
  ...report,
  snapshots: [],
  dependencies: [],
  edges: [],
  vulnerabilities: [],
  findings: [],
  recommendations: [],
  summary: { ...report.summary, healthScore: null },
  policy: { status: 'pass', violations: [], suppressed: [], notices: [] },
});

function annotate(
  workflow: Workflow,
  report: ScanReport,
  violations: readonly PolicyViolation[],
  location: string,
): void {
  const byKey = indexDependencies(report);
  for (const [level, name] of [
    ['error', 'error'],
    ['warn', 'warning'],
  ] as const) {
    for (const v of violations.filter((x) => x.level === level).slice(0, MAX_ANNOTATIONS)) {
      const file = manifestOf(report, v.dependency ? byKey.get(v.dependency) : undefined);
      workflow.annotate(name, v.message, {
        title: `DepCheck: ${v.rule}`,
        ...(file ? { file: location ? `${location}/${file}` : file } : {}),
      });
    }
  }
}

async function writeReports(
  workflow: Workflow,
  report: ScanReport,
  markdown: string,
  location: string,
  temporary: string,
): Promise<void> {
  const name = (location || 'root').replace(/[^\w.-]+/g, '-');
  const directory = path.join(temporary, 'depcheck-reports', name);
  await mkdir(directory, { recursive: true });
  const files = {
    json: ['report.json', render(report, 'json')],
    html: ['report.html', render(report, 'html')],
    sarif: ['report.sarif', renderSarif(report, { directory: location })],
    markdown: ['report.md', markdown],
  } as const;
  for (const [output, [file, content]] of Object.entries(files)) {
    await writeFile(path.join(directory, file), content);
    workflow.output(output, path.join(directory, file));
  }
  workflow.output('report-directory', directory);
}

async function comment(
  workflow: Workflow,
  options: ActionOptions,
  token: string,
  issue: number,
  { key, markdown, updateOnly }: { key: string; markdown: string; updateOnly: boolean },
): Promise<void> {
  const { GITHUB_REPOSITORY: repository, GITHUB_API_URL = 'https://api.github.com' } =
    workflow.environment;
  if (!token || !repository) return;
  try {
    await upsertComment(
      {
        apiUrl: GITHUB_API_URL,
        repository,
        issue,
        token,
        ...(options.fetch ? { fetch: options.fetch } : {}),
      },
      key,
      markdown,
      { updateOnly },
    );
  } catch (error) {
    // The result stands without the comment. Forks get a read-only token.
    const denied = error instanceof GitHubError && (error.status === 403 || error.status === 404);
    workflow.annotate(
      denied ? 'notice' : 'warning',
      denied
        ? 'The token may not comment on this pull request. Grant pull-requests: write; for forks, see the job summary instead.'
        : `Could not comment on the pull request: ${errorMessage(error)}`,
      { title: 'DepCheck comment' },
    );
  }
}

async function upload(
  workflow: Workflow,
  options: ActionOptions,
  report: ScanReport,
): Promise<void> {
  const baseUrl = workflow.input('server-url');
  if (!baseUrl) return;
  const token = workflow.input('server-token');
  if (!token) {
    throw new DepCheckError('INVALID_INPUT', 'Input server-url needs server-token as well');
  }
  const { GITHUB_REPOSITORY, GITHUB_REF_NAME: branch, GITHUB_SHA: commit } = workflow.environment;
  try {
    await new DepCheckClient({
      baseUrl,
      token,
      ...(options.fetch ? { fetch: options.fetch } : {}),
    }).uploadReport({
      project: workflow.input('project') || GITHUB_REPOSITORY || report.project.name,
      report,
      ...(branch ? { branch } : {}),
      ...(commit ? { commit } : {}),
    });
  } catch (error) {
    workflow.annotate('warning', `The report could not be uploaded: ${errorMessage(error)}`, {
      title: 'DepCheck server',
    });
  }
}

const isWithin = (parent: string, child: string): boolean =>
  child === parent || child.startsWith(parent + path.sep);
