import { existsSync, readFileSync, statSync } from 'node:fs';
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import {
  type Config,
  DepCheckError,
  errorMessage,
  listEcosystems,
  parseConfig,
  type ScanReport,
  ScanReportSchema,
} from '@depcheck/core';
import {
  type ContextOptions,
  type Environment,
  loadConfig,
  openDatabase,
  type ProgressEvent,
  scanPath,
  VERSION,
} from '@depcheck/engine';
import { type Format, render, renderMarkdown, renderTerminal } from '@depcheck/reporters';
import { ApiError, DepCheckClient } from '@depcheck/sdk/client';
import { Command, CommanderError, InvalidArgumentError, Option } from 'commander';
import pc from 'picocolors';
import { explain } from './explain.js';
import { CONFIG_TEMPLATE } from './template.js';

/** Exit codes: a failed policy must be distinguishable from a broken run. */
export const EXIT = { ok: 0, policy: 1, error: 2 } as const;

export interface Io {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  environment: Environment;
  cwd: string;
  interactive: boolean;
  color: boolean;
  /** Replaces network access in tests. */
  context?: ContextOptions;
  fetch?: typeof fetch;
}

const defaultIo = (): Io => ({
  stdout: (text) => process.stdout.write(text),
  stderr: (text) => process.stderr.write(text),
  environment: process.env,
  cwd: process.cwd(),
  interactive: process.stderr.isTTY === true && !process.env.CI,
  color: pc.isColorSupported,
});

const EXTENSIONS: Record<string, Format> = {
  '.json': 'json',
  '.html': 'html',
  '.htm': 'html',
  '.md': 'markdown',
  '.sarif': 'sarif',
  '.txt': 'terminal',
};
const FAIL_LEVELS = ['error', 'warn', 'never'] as const;

interface ScanFlags {
  config?: string;
  format: Format;
  output: string[];
  baseline?: string;
  failOn: (typeof FAIL_LEVELS)[number];
  offline?: boolean;
  dev: boolean;
  verbose?: boolean;
  quiet?: boolean;
  push?: string | true;
  project?: string;
  branch?: string;
  commit?: string;
}

function formatOf(file: string): Format {
  const format = EXTENSIONS[path.extname(file).toLowerCase()];
  if (!format) {
    throw new InvalidArgumentError(`use one of ${Object.keys(EXTENSIONS).join(', ')}`);
  }
  return format;
}

export function readReport(file: string): ScanReport {
  let value: unknown;
  try {
    value = JSON.parse(readFileSync(file, 'utf8'));
  } catch (error) {
    throw new DepCheckError('INVALID_INPUT', `Could not read ${file}: ${errorMessage(error)}`);
  }
  const result = ScanReportSchema.safeParse(value);
  if (!result.success) {
    throw new DepCheckError('INVALID_INPUT', `${file} is not a DepCheck JSON report`);
  }
  return result.data;
}

/** One line that updates in place. Only shown to people. */
function progress(io: Io, quiet: boolean) {
  if (!io.interactive || quiet) return { update: () => {}, clear: () => {} };
  const labels: Record<ProgressEvent['stage'], string> = {
    discover: 'Reading manifests',
    resolve: 'Resolving versions',
    registry: 'Reading registries',
    repositories: 'Checking repositories',
    advisories: 'Checking advisories',
    analysis: 'Analysing',
    recommendations: 'Working out recommendations',
  };
  let last = 0;
  return {
    update: ({ stage, completed, total }: ProgressEvent) => {
      if (Date.now() - last < 80) return;
      last = Date.now();
      io.stderr(`\r\u001b[2K${labels[stage]}${total > 1 ? ` ${completed}/${total}` : ''}`);
    },
    clear: () => io.stderr('\r\u001b[2K'),
  };
}

async function runScan(target: string, flags: ScanFlags, io: Io): Promise<number> {
  const absolute = path.resolve(io.cwd, target);
  if (!existsSync(absolute)) {
    throw new DepCheckError('INVALID_INPUT', `${target} does not exist`);
  }
  // Refuse unusable output names before spending a minute on the scan.
  const outputs = flags.output.map((file) => ({
    file: path.resolve(io.cwd, file),
    format: formatOf(file),
  }));
  const baseline = flags.baseline ? readReport(path.resolve(io.cwd, flags.baseline)) : undefined;
  const root = statSync(absolute).isFile() ? path.dirname(absolute) : absolute;
  const { config: loaded } = await loadConfig(
    root,
    flags.config ? path.resolve(io.cwd, flags.config) : undefined,
  );
  const config: Config = {
    ...loaded,
    scan: { ...loaded.scan, includeDevelopment: loaded.scan.includeDevelopment && flags.dev },
    http: { ...loaded.http, offline: loaded.http.offline || flags.offline === true },
  };

  const line = progress(io, flags.quiet === true);
  let report: ScanReport;
  try {
    report = await scanPath(absolute, {
      environment: io.environment,
      ...io.context,
      config,
      onProgress: line.update,
    });
  } finally {
    line.clear();
  }

  const draw = (format: Format) =>
    format === 'markdown'
      ? renderMarkdown(report, baseline ? { baseline } : {})
      : format === 'terminal'
        ? renderTerminal(report, { color: io.color, verbose: flags.verbose === true })
        : render(report, format);
  for (const { file, format } of outputs) {
    await mkdir(path.dirname(file), { recursive: true });
    await writeFile(file, draw(format));
    if (!flags.quiet) io.stderr(`Wrote ${path.relative(io.cwd, file) || file}\n`);
  }
  if (!flags.quiet || flags.format !== 'terminal') io.stdout(draw(flags.format));
  if (flags.push) await push(report, flags, io);

  if (flags.failOn === 'never') return EXIT.ok;
  const { status } = report.policy;
  return status === 'fail' || (status === 'warn' && flags.failOn === 'warn')
    ? EXIT.policy
    : EXIT.ok;
}

async function push(report: ScanReport, flags: ScanFlags, io: Io): Promise<void> {
  const baseUrl = typeof flags.push === 'string' ? flags.push : io.environment.DEPCHECK_SERVER_URL;
  const token = io.environment.DEPCHECK_TOKEN;
  if (!baseUrl) {
    throw new DepCheckError('INVALID_INPUT', 'Pass --push <url> or set DEPCHECK_SERVER_URL');
  }
  if (!token) throw new DepCheckError('INVALID_INPUT', 'Set DEPCHECK_TOKEN to push a report');
  const client = new DepCheckClient({ baseUrl, token, ...(io.fetch ? { fetch: io.fetch } : {}) });
  const scan = await client.uploadReport({
    project: flags.project ?? report.project.name,
    report,
    ...(flags.branch ? { branch: flags.branch } : {}),
    ...(flags.commit ? { commit: flags.commit } : {}),
  });
  if (!flags.quiet) io.stderr(`Uploaded as scan ${scan.id}\n`);
}

const collect = (value: string, previous: string[]): string[] => {
  formatOf(value);
  return [...previous, value];
};

export function createProgram(io: Io, finish: (code: number) => void): Command {
  const program = new Command('depcheck')
    .description('Find out how healthy, safe and maintainable your dependencies are.')
    .version(VERSION)
    .showHelpAfterError()
    .configureOutput({ writeOut: io.stdout, writeErr: io.stderr })
    .exitOverride();

  program
    .command('scan', { isDefault: true })
    .description('analyse a directory, or the project a manifest or lockfile belongs to')
    .argument('[path]', 'directory or file', '.')
    .option(
      '-c, --config <file>',
      'configuration file (default: depcheck.config.* next to the project)',
    )
    .addOption(
      new Option('-f, --format <format>', 'what to print')
        .choices(['terminal', 'json', 'html', 'markdown', 'sarif'])
        .default('terminal'),
    )
    .option(
      '-o, --output <file>',
      'also write a report; the extension picks the format; repeatable',
      collect,
      [],
    )
    .option(
      '--baseline <report.json>',
      'earlier JSON report; Markdown then shows only what changed',
    )
    .addOption(
      new Option('--fail-on <level>', 'policy level that makes the command exit with 1')
        .choices(FAIL_LEVELS)
        .default('error'),
    )
    .option('--offline', 'use only cached data and the offline advisory database')
    .option('--no-dev', 'leave out development dependencies')
    .option('-v, --verbose', 'show everything, including the evidence behind scores')
    .option(
      '-q, --quiet',
      'print nothing but errors (and the report, for formats other than terminal)',
    )
    .option('--push [url]', 'upload the report to a DepCheck server (token from DEPCHECK_TOKEN)')
    .option('--project <name>', 'project name on the server')
    .option('--branch <name>', 'branch recorded with the upload')
    .option('--commit <sha>', 'commit recorded with the upload')
    .action(async (target: string, flags: ScanFlags) => finish(await runScan(target, flags, io)));

  program
    .command('explain')
    .description('show the evidence behind the score of one dependency')
    .argument('<package>', 'name, optionally with @version')
    .argument('[path]', 'directory, manifest or JSON report', '.')
    .option('-c, --config <file>', 'configuration file')
    .option('--offline', 'use only cached data')
    .action(async (name: string, target: string, flags: { config?: string; offline?: boolean }) => {
      const file = path.resolve(io.cwd, target);
      let report: ScanReport | null = null;
      if (target.endsWith('.json') && existsSync(file)) {
        const parsed = ScanReportSchema.safeParse(JSON.parse(readFileSync(file, 'utf8')));
        if (parsed.success) report = parsed.data;
      }
      if (!report) {
        const root = existsSync(file) && statSync(file).isFile() ? path.dirname(file) : file;
        const { config } = await loadConfig(
          root,
          flags.config ? path.resolve(io.cwd, flags.config) : undefined,
        );
        const line = progress(io, false);
        try {
          report = await scanPath(file, {
            environment: io.environment,
            ...io.context,
            config: {
              ...config,
              http: { ...config.http, offline: config.http.offline || flags.offline === true },
            },
            onProgress: line.update,
          });
        } finally {
          line.clear();
        }
      }
      io.stdout(explain(report, name, io.color));
      finish(EXIT.ok);
    });

  program
    .command('init')
    .description('write a depcheck.config.ts with the default policy')
    .argument('[directory]', 'where to put it', '.')
    .action(async (directory: string) => {
      const file = path.resolve(io.cwd, directory, 'depcheck.config.ts');
      // `wx` never overwrites.
      await writeFile(file, CONFIG_TEMPLATE, { flag: 'wx' }).catch(
        (error: NodeJS.ErrnoException) => {
          if (error.code === 'EEXIST')
            throw new DepCheckError('INVALID_INPUT', `${file} exists already`);
          throw error;
        },
      );
      io.stderr(`Wrote ${path.relative(io.cwd, file)}\n`);
      finish(EXIT.ok);
    });

  const db = program.command('db').description('manage the offline advisory database');
  const ecosystems = () => listEcosystems().map((e) => e.id);
  const databaseConfig = () => parseConfig({});
  db.command('update')
    .description('download the OSV export for the given ecosystems')
    .argument('[ecosystems...]', `any of ${ecosystems().join(', ')} (default: all)`)
    .action(async (wanted: string[]) => {
      const unknown = wanted.filter((e) => !ecosystems().includes(e));
      if (unknown.length > 0) {
        throw new DepCheckError('INVALID_INPUT', `Unknown ecosystem: ${unknown.join(', ')}`);
      }
      const database = openDatabase(databaseConfig(), io.environment);
      for (const ecosystem of wanted.length > 0 ? wanted : ecosystems()) {
        io.stderr(`${ecosystem}: downloading\n`);
        const info = await database.update(ecosystem);
        io.stderr(`${ecosystem}: ${info ? `${info.records} advisories` : 'already current'}\n`);
      }
      finish(EXIT.ok);
    });
  db.command('status')
    .description('show what is available offline')
    .action(async () => {
      const database = openDatabase(databaseConfig(), io.environment);
      io.stdout(`${database.directory}\n`);
      for (const ecosystem of ecosystems()) {
        const info = await database.info(ecosystem);
        io.stdout(
          `  ${ecosystem.padEnd(8)}${info ? `${info.records} advisories, updated ${info.updatedAt.slice(0, 16)}` : 'not downloaded'}\n`,
        );
      }
      finish(EXIT.ok);
    });
  return program;
}

/** Runs the command line and returns the exit code. Never throws. */
export async function run(args: string[], overrides: Partial<Io> = {}): Promise<number> {
  const io = { ...defaultIo(), ...overrides };
  let code: number = EXIT.ok;
  try {
    await createProgram(io, (c) => {
      code = c;
    }).parseAsync(args, { from: 'user' });
    return code;
  } catch (error) {
    // Commander has printed its own message; help and version are successes.
    if (error instanceof CommanderError) return error.exitCode === 0 ? EXIT.ok : EXIT.error;
    const known = error instanceof DepCheckError || error instanceof ApiError;
    const detail = known || !io.environment.DEBUG ? errorMessage(error) : (error as Error).stack;
    io.stderr(`depcheck: ${detail}\n`);
    return EXIT.error;
  }
}
