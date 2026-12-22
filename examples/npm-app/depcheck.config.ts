import { defineConfig } from '@depcheck/core';

export default defineConfig({
  rules: {
    vulnerabilities: { level: 'error', minSeverity: 'high', ignoreDevelopment: true },
    // Direct dependencies that upstream has given up on should not reach main.
    deprecated: { level: 'error', directOnly: true },
  },
  exceptions: [
    {
      package: 'npm:request',
      rules: ['deprecated'],
      reason: 'Being replaced by fetch',
      approvedBy: 'platform team',
      // The exception ends by itself, and the check fails again.
      expires: '2027-12-31',
    },
  ],
});
