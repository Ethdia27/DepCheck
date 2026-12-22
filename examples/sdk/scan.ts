// Scans a project and prints the direct dependencies that need attention.
// Usage: node scan.ts ../npm-app
import { scanPath } from '@depcheck/sdk';

const report = await scanPath(process.argv[2] ?? '.', {
  onProgress: ({ stage, completed, total }) => {
    if (completed === total) console.error(`finished: ${stage}`);
  },
});

const weak = report.dependencies
  .filter((d) => d.direct && d.health.overall !== null && d.health.overall < 60)
  .sort((a, b) => a.health.overall! - b.health.overall!);

for (const dependency of weak) {
  const { overall, confidenceLevel, adjustments, categories } = dependency.health;
  console.log(
    `${dependency.name}@${dependency.version}: ${overall}/100 (${confidenceLevel} confidence)`,
  );
  for (const { reason, cap } of adjustments) console.log(`  capped at ${cap}: ${reason}`);
  // Every signal says why it scored what it did, and where the facts came from.
  const worst = categories
    .flatMap((c) => c.signals)
    .filter((s) => s.score !== null && s.score < 50);
  for (const signal of worst) console.log(`  ${signal.label}: ${signal.explanation}`);
}

for (const recommendation of report.recommendations.filter((r) => r.priority === 'urgent')) {
  console.log(`\n${recommendation.title}`);
}
process.exitCode = report.policy.status === 'fail' ? 1 : 0;
