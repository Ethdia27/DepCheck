# TypeScript SDK

`@depcheck/sdk` scans projects from your own code and talks to a
[server](server.md). It is not on npm yet; [examples/sdk](../examples/sdk) shows
how to use it inside this repository.

## Scan

```ts
import { scanPath } from '@depcheck/sdk';

const report = await scanPath('.');

console.log(report.summary.healthScore, report.policy.status);
for (const v of report.vulnerabilities) {
  console.log(v.id, v.severity, v.dependency, v.recommendedVersion);
}
```

`scanPath` reads the [configuration](configuration.md) next to the project.
Options replace it and everything that a scan needs from outside:

| Option                 | Purpose                                            |
| ---------------------- | -------------------------------------------------- |
| `config`, `configFile` | Use this configuration instead                     |
| `environment`          | Where tokens are read from. Default: `process.env` |
| `onProgress`           | Called with `{ stage, completed, total }`          |
| `cache`, `rateLimiter` | Share them between processes                       |
| `fetch`, `now`         | Control the outside world in tests                 |

To scan files that are not on disk:

```ts
import { createContext, MemoryFiles, parseConfig, scan } from '@depcheck/sdk';

const files = new MemoryFiles({ 'requirements.txt': 'flask==2.2.2' });
const report = await scan(files, createContext(parseConfig({})));
```

## Reports

The result is plain data that matches `ScanReportSchema`, a
[Zod](https://zod.dev) schema. Its `schemaVersion` changes when the format does.
Validate reports that come from elsewhere:

```ts
import { diffReports, render, ScanReportSchema } from '@depcheck/sdk';

const before = ScanReportSchema.parse(JSON.parse(text));
const { newVulnerabilities, healthDelta } = diffReports(before, report);
const html = render(report, 'html');
```

`render` also writes `json`, `markdown`, `sarif` and `terminal`.

## Server

```ts
import { DepCheckClient } from '@depcheck/sdk';

const client = new DepCheckClient({
  baseUrl: 'https://depcheck.example.com',
  token: process.env.DEPCHECK_TOKEN,
});

await client.uploadReport({ project: 'shop', report, branch: 'main' });
const { items } = await client.projects.list({ search: 'shop' });
```

The client covers the whole [REST API](reference/api.md) and throws an
`ApiError` with `status` and `code`. `@depcheck/sdk/client` contains only the
client and works in browsers.

## Webhooks

```ts
import { SIGNATURE_HEADER, verifyWebhook } from '@depcheck/sdk';

// `body` must be the raw text, before parsing.
if (!verifyWebhook(body, request.headers[SIGNATURE_HEADER], secret)) return reject();
```

[examples/sdk/webhooks.ts](../examples/sdk/webhooks.ts) is a complete receiver.
