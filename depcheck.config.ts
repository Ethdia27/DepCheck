import { defineConfig } from '@depcheck/core';

// DepCheck checks itself with this configuration.
export default defineConfig({
  scan: {
    // Old and vulnerable on purpose.
    exclude: ['packages/scanner/test/fixtures', 'examples'],
  },
});
