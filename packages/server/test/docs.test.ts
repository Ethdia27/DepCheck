import { existsSync, readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { run } from '@depcheck/cli';
import { ConfigSchema, parseConfig } from '@depcheck/core';
import { loadConfig } from '@depcheck/engine';
import { listSignals } from '@depcheck/health';
import { DirectoryFiles, scanFiles } from '@depcheck/scanner';
import * as sdk from '@depcheck/sdk';
import { readSettings } from '@depcheck/server';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';

const root = fileURLToPath(new URL('../../..', import.meta.url));
const read = (file: string) => readFileSync(path.join(root, file), 'utf8');

/** Cells of all table rows by their first cell, without code marks. */
function rows(markdown: string): Map<string, string[]> {
  return new Map(
    [...markdown.matchAll(/^\| `([^|]+)` *\|(.*)\|$/gm)].flatMap(([, name, rest]) => {
      const cells = rest!.split('|').map((c) => c.trim());
      return name!.split('`, `').map((n) => [n.trim(), cells] as const);
    }),
  );
}

interface JsonSchema {
  properties?: Record<string, JsonSchema>;
}
function leaves(schema: JsonSchema, prefix = ''): string[] {
  return Object.entries(schema.properties ?? {}).flatMap(([name, child]) =>
    child.properties ? leaves(child, `${prefix}${name}.`) : [`${prefix}${name}`],
  );
}

describe('documentation', () => {
  it('describes every option with its real default', () => {
    const documented = rows(read('docs/configuration.md'));
    const defaults = parseConfig({});
    const schema = z.toJSONSchema(ConfigSchema, { io: 'input' }) as JsonSchema;
    const options = leaves(schema).filter((o) => o !== 'exceptions');
    const wrong = options.flatMap((option) => {
      if (/^registries\./.test(option)) return [];
      const shown = documented.get(option)?.[0];
      const value = option
        .split('.')
        .reduce<unknown>((o, key) => (o as Record<string, unknown> | undefined)?.[key], defaults);
      const expected =
        option === 'rules.licenses.restrictedCategories'
          ? 'see below'
          : value === undefined
            ? 'not set'
            : `\`${typeof value === 'string' ? value : JSON.stringify(value)}\``;
      return shown === expected ? [] : [`${option}: ${shown} instead of ${expected}`];
    });
    expect(options.length).toBeGreaterThan(50);
    expect(wrong).toEqual([]);
    const known = new Set([...options, 'registries.<ecosystem>.url']);
    const obsolete = [...documented.keys()].filter(
      (k) => /^(rules|health|scan|sources|http)\./.test(k) && !known.has(k),
    );
    expect(obsolete).toEqual([]);
  });

  it('lists every health signal and release pattern', () => {
    const text = read('docs/health-scoring.md');
    const documented = rows(text);
    for (const signal of listSignals()) {
      expect(documented.get(signal.id)?.[0], signal.id).toBe(String(signal.weight));
    }
    const patterns = read('packages/health/src/suspicious.ts').matchAll(/\bid: '([\w-]+)'/g);
    for (const [, id] of patterns) expect(documented.has(id!), id).toBe(true);
  });

  it('lists the settings of the server', () => {
    const documented = rows(read('docs/server.md'));
    const settings = readSettings({ DATABASE_URL: 'x', REDIS_URL: 'x' });
    const names = read('packages/server/src/settings.ts').matchAll(/^ {2}([A-Z_]+): /gm);
    for (const [, name] of names) expect(documented.has(name!), name).toBe(true);
    for (const [name, value] of Object.entries(settings)) {
      if (!name.startsWith('DEPCHECK_')) continue;
      expect(documented.get(name)?.[0], name).toBe(`\`${value}\``);
    }
  });

  it('lists the inputs and outputs of the action', () => {
    const [inputs, outputs] = read('action.yml').split(/^outputs:$/m) as [string, string];
    const documented = rows(read('docs/github-action.md'));
    const names = (text: string) => [...text.matchAll(/^ {2}([\w-]+):$/gm)].map((m) => m[1]!);
    expect(names(inputs)).toContain('fail-on');
    expect(names(outputs)).toContain('sarif');
    for (const name of [...names(inputs), ...names(outputs)]) {
      expect(documented.has(name), name).toBe(true);
    }
  });

  it('lists the options of the command line', async () => {
    let help = '';
    await run(['scan', '--help'], { stdout: (t) => (help += t), stderr: () => {} });
    const text = read('docs/cli.md');
    const options = [...help.matchAll(/^ {2}(?:-\w, )?(--[\w-]+)/gm)].map((m) => m[1]!);
    expect(options.length).toBeGreaterThan(10);
    for (const option of options.filter((o) => o !== '--help')) expect(text).toContain(option);
  });

  it('only imports what the SDK exports', () => {
    const text = `${read('docs/sdk.md')}${read('examples/sdk/scan.ts')}${read('examples/sdk/webhooks.ts')}`;
    for (const [, names] of text.matchAll(/import \{([^}]+)\} from '@depcheck\/sdk'/g)) {
      for (const name of names!.split(',')) expect(sdk).toHaveProperty(name.trim());
    }
  });

  it('has no dead links', () => {
    const files = [
      ...readdirSync(root).filter((f) => f.endsWith('.md')),
      ...['docs', 'docs/reference', 'examples', '.changeset'].flatMap((d) =>
        readdirSync(path.join(root, d))
          .filter((f) => f.endsWith('.md'))
          .map((f) => `${d}/${f}`),
      ),
    ];
    // The way GitHub derives anchors from headings.
    const anchors = (file: string) =>
      new Set(
        [...read(file).matchAll(/^#+ (.+)$/gm)].map(([, title]) =>
          title!
            .toLowerCase()
            .replace(/[^\p{L}\p{N}\s_-]/gu, '')
            .replace(/\s/g, '-'),
        ),
      );
    const dead = files.flatMap((file) =>
      [...read(file).matchAll(/\]\(([^)\s]+)\)|(?:src|srcset)="([^"]+)"/g)].flatMap((m) => {
        const link = m[1] ?? m[2]!;
        if (/^[a-z]+:/.test(link)) return [];
        const [target, anchor] = link.split('#') as [string, string?];
        const resolved = target ? path.posix.join(path.posix.dirname(file), target) : file;
        const found =
          existsSync(path.join(root, resolved)) && (!anchor || anchors(resolved).has(anchor));
        return found ? [] : [`${file}: ${link}`];
      }),
    );
    expect(dead).toEqual([]);
  });
});

describe('examples', () => {
  it.each([
    ['npm-app', ['npm']],
    ['python-service', ['pypi']],
    ['monorepo', ['npm', 'cargo']],
  ])('%s can be analysed', async (name, ecosystems) => {
    const directory = path.join(root, 'examples', name);
    const { projects, warnings } = scanFiles(new DirectoryFiles(directory));
    expect(warnings).toEqual([]);
    expect(projects.map((p) => p.ecosystem).sort()).toEqual([...ecosystems].sort());
    const { file } = await loadConfig(directory);
    expect(file !== null).toBe(name !== 'monorepo');
  });
});
