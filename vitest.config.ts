import { readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

// Tests run against source, so no build is needed between edits.
const alias = readdirSync(new URL('./packages', import.meta.url)).map((name) => ({
  find: new RegExp(`^@depcheck/${name}$`),
  replacement: fileURLToPath(new URL(`./packages/${name}/src/index.ts`, import.meta.url)),
}));

alias.push({
  find: /^@depcheck\/sdk\/client$/,
  replacement: fileURLToPath(new URL('./packages/sdk/src/client.ts', import.meta.url)),
});

export default defineConfig({
  resolve: { alias },
  test: {
    projects: [
      {
        extends: true,
        test: {
          name: 'unit',
          include: ['packages/*/test/**/*.test.ts'],
          exclude: ['**/*.{live,perf,integration}.test.ts', '**/node_modules/**'],
        },
      },
      {
        // Needs PostgreSQL and Redis; see CONTRIBUTING.md.
        extends: true,
        test: {
          name: 'integration',
          include: ['packages/*/test/**/*.integration.test.ts'],
          testTimeout: 30_000,
        },
      },
      {
        extends: true,
        test: { name: 'perf', include: ['packages/*/test/**/*.perf.test.ts'], testTimeout: 60_000 },
      },
      {
        extends: true,
        test: {
          name: 'live',
          include: ['packages/*/test/**/*.live.test.ts'],
          testTimeout: 120_000,
        },
      },
    ],
  },
});
