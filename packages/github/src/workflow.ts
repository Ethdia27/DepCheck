import { randomUUID } from 'node:crypto';
import { appendFileSync } from 'node:fs';
import { DepCheckError } from '@depcheck/core';

export type Environment = Record<string, string | undefined>;

const data = (text: string): string =>
  text.replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
const property = (text: string): string => data(text).replace(/:/g, '%3A').replace(/,/g, '%2C');

/** The parts of the runner's protocol that the action needs. */
export class Workflow {
  constructor(
    readonly environment: Environment,
    private readonly write: (text: string) => void,
  ) {}

  input(name: string): string {
    return (this.environment[`INPUT_${name.replace(/ /g, '_').toUpperCase()}`] ?? '').trim();
  }

  flag(name: string, fallback: boolean): boolean {
    const value = this.input(name).toLowerCase();
    if (value === '') return fallback;
    if (value === 'true' || value === 'false') return value === 'true';
    throw new DepCheckError('INVALID_INPUT', `Input ${name} must be true or false`);
  }

  choice<const T extends string>(name: string, allowed: readonly T[], fallback: T): T {
    const value = this.input(name) || fallback;
    if ((allowed as readonly string[]).includes(value)) return value as T;
    throw new DepCheckError('INVALID_INPUT', `Input ${name} must be one of ${allowed.join(', ')}`);
  }

  output(name: string, value: string | number): void {
    const file = this.environment.GITHUB_OUTPUT;
    if (!file) return;
    // An unguessable delimiter keeps values from adding outputs of their own.
    const end = `depcheck_${randomUUID()}`;
    appendFileSync(file, `${name}<<${end}\n${value}\n${end}\n`);
  }

  summary(markdown: string): void {
    const file = this.environment.GITHUB_STEP_SUMMARY;
    if (file) appendFileSync(file, `${markdown}\n`);
  }

  annotate(
    level: 'error' | 'warning' | 'notice',
    message: string,
    where: { title?: string; file?: string } = {},
  ): void {
    const properties = Object.entries(where)
      .map(([key, value]) => `${key}=${property(value)}`)
      .join(',');
    this.write(`::${level}${properties ? ` ${properties}` : ''}::${data(message)}\n`);
  }

  /** Prints text that may hold anything, without it being read as commands. */
  print(text: string): void {
    const token = randomUUID();
    this.write(`::stop-commands::${token}\n${text}\n::${token}::\n`);
  }
}
