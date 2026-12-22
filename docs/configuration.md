# Configuration

DepCheck works without configuration. To change it, run `depcheck init` or
create one of these files next to the project:

`depcheck.config.ts`, `.mts`, `.js`, `.mjs`, `.cjs` or `.json`

```ts
import { defineConfig } from '@depcheck/core';

export default defineConfig({
  rules: {
    vulnerabilities: { minSeverity: 'medium' },
    licenses: { level: 'error', allow: ['MIT', 'Apache-2.0', 'BSD-3-Clause', 'ISC'] },
  },
  exceptions: [
    {
      package: 'npm:example@<2',
      advisory: 'GHSA-xxxx-xxxx-xxxx',
      reason: 'The affected function is not used',
      approvedBy: 'security team',
      expires: '2027-06-30',
    },
  ],
});
```

The import works without installing anything. Unknown options are errors, so
typing mistakes do not pass silently.

> [!WARNING]
> Every format except JSON is executed as code. The
> [GitHub Action](github-action.md#trust) therefore takes the configuration
> from the base branch, and the [server](server.md) accepts JSON only.

## Rules

A rule has a `level`: `error` fails the check, `warn` and `info` only report,
and `off` disables it. Options in the tables are paths, so
`rules.outdated.minChange` means `{ rules: { outdated: { minChange: … } } }`.

| Option                                    | Default   | Meaning                                                          |
| ----------------------------------------- | --------- | ---------------------------------------------------------------- |
| `rules.vulnerabilities.level`             | `error`   | Published advisories of at least `minSeverity`                   |
| `rules.vulnerabilities.minSeverity`       | `high`    | `critical`, `high`, `medium`, `low` or `unknown`                 |
| `rules.vulnerabilities.belowThreshold`    | `warn`    | Level for all other advisories                                   |
| `rules.vulnerabilities.onlyFixable`       | `false`   | Enforce only advisories that a newer version fixes               |
| `rules.vulnerabilities.ignoreDevelopment` | `false`   | Skip packages that are only used in development                  |
| `rules.malicious.level`                   | `error`   | Packages that an advisory database lists as malware              |
| `rules.deprecated.level`                  | `warn`    | Deprecated by their maintainers                                  |
| `rules.deprecated.directOnly`             | `false`   | Only look at direct dependencies                                 |
| `rules.yanked.level`                      | `warn`    | Versions withdrawn from the registry                             |
| `rules.unmaintained.level`                | `warn`    | Reported as unmaintained, or the repository is archived          |
| `rules.staleRelease.level`                | `info`    | No release within `maxAgeDays`                                   |
| `rules.staleRelease.maxAgeDays`           | `730`     |                                                                  |
| `rules.staleRelease.directOnly`           | `true`    |                                                                  |
| `rules.outdated.level`                    | `info`    | Behind the latest version                                        |
| `rules.outdated.minChange`                | `major`   | Smallest difference that counts: `patch`, `minor` or `major`     |
| `rules.outdated.directOnly`               | `true`    |                                                                  |
| `rules.endOfLife.level`                   | `warn`    | Support has ended or ends within 180 days                        |
| `rules.licenses.level`                    | `warn`    | Licences that the options below do not permit                    |
| `rules.licenses.allow`                    | not set   | SPDX identifiers. When set, everything else violates the rule    |
| `rules.licenses.deny`                     | `[]`      | SPDX identifiers that always violate the rule                    |
| `rules.licenses.restrictedCategories`     | see below | Categories that violate the rule when `allow` is not set         |
| `rules.licenses.unknown`                  | `info`    | Level for missing or unrecognised licences                       |
| `rules.licenses.ignoreDevelopment`        | `true`    | Development tools are rarely distributed                         |
| `rules.conflicts.level`                   | `warn`    | Requirements that contradict each other                          |
| `rules.suspiciousReleases.level`          | `warn`    | [Release patterns to review](health-scoring.md#unusual-releases) |
| `rules.installScripts.level`              | `off`     | Packages that run code during installation                       |
| `rules.nonRegistrySources.level`          | `info`    | Installed from Git or a URL                                      |
| `rules.minimumHealth.level`               | `warn`    | Health score below a minimum                                     |
| `rules.minimumHealth.overall`             | `40`      | Minimum for the overall score                                    |
| `rules.minimumHealth.categories`          | `{}`      | Minimum per category, for example `{ security: 60 }`             |
| `rules.minimumHealth.minConfidence`       | `0.5`     | Scores with less evidence are reported, not enforced             |
| `rules.minimumHealth.directOnly`          | `true`    |                                                                  |

Licence categories are `public-domain`, `permissive`, `weak-copyleft`,
`strong-copyleft`, `network-copyleft`, `source-available`, `proprietary` and
`unknown`. By default `strong-copyleft`, `network-copyleft`, `source-available`
and `proprietary` are restricted. An expression such as `MIT OR GPL-3.0-only`
passes if one choice is acceptable. This is a sorting aid and not legal advice.

## Exceptions

An exception accepts a known problem. It needs a `reason` and should have an end
date, after which the problem counts again. Reports show how many problems
exceptions cover.

| Field        | Meaning                                             |
| ------------ | --------------------------------------------------- |
| `package`    | Which packages; see the patterns below              |
| `advisory`   | An advisory ID or one of its aliases, such as a CVE |
| `rules`      | Names of the rules it applies to. Default: all      |
| `reason`     | Required                                            |
| `approvedBy` | Who accepted the risk                               |
| `expires`    | Last day as `YYYY-MM-DD`                            |

`package` or `advisory` is required. Patterns look like this:

| Pattern           | Matches                                 |
| ----------------- | --------------------------------------- |
| `lodash`          | Any version in any ecosystem            |
| `npm:@acme/*`     | A whole npm scope                       |
| `lodash@4.17.20`  | Exactly this version                    |
| `pypi:urllib3@<2` | A range, in the syntax of the ecosystem |

Malware is never covered by accident: name the advisory, or list `malicious` in
`rules`.

## Health scores

[Health scores](health-scoring.md) explains what these options change.

| Option                               | Default | Meaning                                          |
| ------------------------------------ | ------- | ------------------------------------------------ |
| `health.weights.security`            | `30`    | Relative weight of the category                  |
| `health.weights.maintenance`         | `25`    |                                                  |
| `health.weights.reliability`         | `15`    |                                                  |
| `health.weights.compatibility`       | `10`    |                                                  |
| `health.weights.license`             | `10`    |                                                  |
| `health.weights.ecosystem`           | `10`    |                                                  |
| `health.signalWeights`               | `{}`    | Weight of single signals by ID; `0` disables one |
| `health.caps.malicious`              | `0`     | Highest possible score with such an advisory     |
| `health.caps.critical`               | `30`    |                                                  |
| `health.caps.high`                   | `55`    |                                                  |
| `health.thresholds.freshReleaseDays` | `180`   | A release this recent gets full marks            |
| `health.thresholds.staleReleaseDays` | `1095`  | From this age on, the signal is at its lowest    |

## Scanning

| Option                        | Default | Meaning                                                                              |
| ----------------------------- | ------- | ------------------------------------------------------------------------------------ |
| `projectName`                 | not set | Name in reports. Default: from the manifest                                          |
| `scan.exclude`                | `[]`    | Paths or globs to skip, such as `examples` or `**/fixtures/**`                       |
| `scan.includeDevelopment`     | `true`  | Include development dependencies                                                     |
| `scan.resolveWithoutLockfile` | `true`  | [Estimate](ecosystems.md#without-a-lockfile) nested versions if there is no lockfile |
| `scan.detectUnused`           | `true`  | Look for direct npm dependencies that no file imports                                |

Directories with installed packages and build output, such as `node_modules`,
`target` and `dist`, are always skipped.

## Data sources

[Data sources](data-sources.md) describes what each one sees.

| Option                         | Default  | Meaning                                                            |
| ------------------------------ | -------- | ------------------------------------------------------------------ |
| `sources.advisories.osv`       | `auto`   | `auto` prefers the offline database; or `online`, `offline`, `off` |
| `sources.advisories.ecosystem` | `true`   | Advisories published by npm, PyPI and NuGet themselves             |
| `sources.advisories.github`    | `false`  | Ask the GitHub Advisory Database directly. OSV already contains it |
| `sources.advisories.nvd`       | `false`  | Ask NVD for severities that no other source provides               |
| `sources.endOfLife`            | `true`   | Support dates from endoflife.date                                  |
| `sources.downloads`            | `true`   | Download statistics of direct dependencies                         |
| `sources.registry`             | `all`    | Registry metadata for `all` packages, `direct` ones, or `off`      |
| `sources.repository`           | `direct` | Repository activity for `all` packages, `direct` ones, or `off`    |
| `sources.maxRepositories`      | `100`    | Most repositories to look at per scan                              |

## Private registries

| Option                            | Meaning                                                    |
| --------------------------------- | ---------------------------------------------------------- |
| `registries.<ecosystem>.url`      | Base URL that replaces the public registry                 |
| `registries.<ecosystem>.tokenEnv` | Name of the environment variable that holds a bearer token |

`<ecosystem>` is `npm`, `pypi`, `cargo`, `maven` or `nuget`:

```ts
export default defineConfig({
  registries: { npm: { url: 'https://npm.example.com', tokenEnv: 'NPM_TOKEN' } },
});
```

Tokens are sent only to that registry. Never write the token itself into the
file. Packages in the project's own workspace are not looked up anywhere, but
other private names are sent to the advisory sources; use the
[offline database](cli.md#db) to avoid that.

## Network

| Option               | Default | Meaning                                                            |
| -------------------- | ------- | ------------------------------------------------------------------ |
| `http.offline`       | `false` | Never use the network                                              |
| `http.timeoutMs`     | `20000` | Per request                                                        |
| `http.retries`       | `3`     | After failures that may pass                                       |
| `http.userAgent`     | not set | Identifies you; [some services ask for it](data-sources.md#limits) |
| `http.cacheDir`      | not set | Default: `DEPCHECK_CACHE_DIR`, then `~/.cache/depcheck`            |
| `http.cacheTtlHours` | `24`    | How long answers are reused                                        |
