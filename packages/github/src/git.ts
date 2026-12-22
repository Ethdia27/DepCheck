import { execFile } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';

const execute = promisify(execFile);
const COMMIT = /^[0-9a-f]{40,64}$/;

export class Git {
  constructor(private readonly directory: string) {}

  async run(...args: string[]): Promise<string> {
    const { stdout } = await execute(
      'git',
      [
        // Containers often run as another user than the one who checked out.
        ...['-c', `safe.directory=${this.directory}`],
        ...['-c', 'core.hooksPath=/dev/null'],
        ...args,
      ],
      {
        cwd: this.directory,
        env: { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_LFS_SKIP_SMUDGE: '1' },
        maxBuffer: 64 * 1024 * 1024,
      },
    );
    return stdout.trim();
  }

  root(): Promise<string> {
    return this.run('rev-parse', '--show-toplevel');
  }

  /** Read from the commit itself, which also works in shallow clones. */
  async parents(revision = 'HEAD'): Promise<string[]> {
    const commit = await this.run('cat-file', 'commit', revision);
    return [...commit.split('\n\n', 1)[0]!.matchAll(/^parent ([0-9a-f]+)$/gm)].map((m) => m[1]!);
  }

  /** Checks a commit out next to the working copy for as long as `use` runs. */
  async withCheckout<T>(
    commit: string,
    temporary: string,
    use: (directory: string) => Promise<T>,
  ): Promise<T> {
    if (!COMMIT.test(commit)) throw new Error(`Not a commit id: ${commit}`);
    const known = await this.run('cat-file', '-e', `${commit}^{commit}`).then(
      () => true,
      () => false,
    );
    if (!known) await this.run('fetch', '--no-tags', '--depth=1', 'origin', commit);
    const parent = await mkdtemp(path.join(temporary, 'depcheck-'));
    const directory = path.join(parent, 'base');
    try {
      await this.run('worktree', 'add', '--detach', directory, commit);
      return await use(directory);
    } finally {
      await this.run('worktree', 'remove', '--force', directory).catch(() => {});
      await rm(parent, { recursive: true, force: true });
    }
  }
}
