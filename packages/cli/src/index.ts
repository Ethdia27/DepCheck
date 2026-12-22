/** Lets `depcheck.config.ts` import from the package that people install. */
export { type Config, defineConfig, type UserConfig } from '@depcheck/core';
export { run } from './program.js';
