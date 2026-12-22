export const CONFIG_TEMPLATE = `import { defineConfig } from '@depcheck/core';

// Every setting is optional; these are the defaults most teams adjust.
// Reference: https://github.com/Ethdia27/DepCheck/blob/main/docs/configuration.md
export default defineConfig({
  rules: {
    // Fail on advisories of this severity or worse.
    vulnerabilities: { level: 'error', minSeverity: 'high' },
    // Mention direct dependencies without a release in two years.
    staleRelease: { level: 'info', maxAgeDays: 730 },
    // Warn about licences that restrict how you can ship.
    licenses: {
      level: 'warn',
      restrictedCategories: ['strong-copyleft', 'network-copyleft', 'source-available', 'proprietary'],
    },
    // Warn when a direct dependency scores below 40 on solid evidence.
    minimumHealth: { level: 'warn', overall: 40, minConfidence: 0.5 },
  },
  health: {
    weights: { security: 30, maintenance: 25, reliability: 15, compatibility: 10, license: 10, ecosystem: 10 },
  },
  // Accepted risks need a reason and should have an end date.
  exceptions: [
    // { package: 'npm:example@<2', advisory: 'GHSA-xxxx-xxxx-xxxx', reason: 'Not reachable', expires: '2030-01-31' },
  ],
});
`;
