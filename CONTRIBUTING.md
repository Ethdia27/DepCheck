# Contributing

Thank you for helping. Everybody who takes part is expected to follow the
[code of conduct](CODE_OF_CONDUCT.md).

- **Wrong or missing result?** That is the most useful report. Use the
  [issue form](https://github.com/Ethdia27/DepCheck/issues/new/choose) and
  include the package, its version and what is right.
- **Security problem in DepCheck?** Follow [SECURITY.md](SECURITY.md) instead.
- **Larger change?** Open an issue first, so that nobody works in vain.

## Setup

You need Node.js 22 or newer and [pnpm](https://pnpm.io) 10.

```bash
pnpm install
```

```bash
pnpm build
```

| Command                 | Purpose                                                     |
| ----------------------- | ----------------------------------------------------------- |
| `pnpm test`             | Unit tests. They run on the source, so no build is needed   |
| `pnpm test:integration` | Server tests with PostgreSQL and Redis, see below           |
| `pnpm test:perf`        | Large graphs and a scan of 10,000 packages                  |
| `pnpm test:live`        | Asks the real registries. Not part of CI                    |
| `pnpm typecheck`        | TypeScript                                                  |
| `pnpm lint`             | Formatting and lint rules; `pnpm format` fixes most of them |
| `pnpm docs:reference`   | Writes the API reference from the routes. Needs a build     |

The integration tests expect PostgreSQL with a database `depcheck_test` and
Redis on their usual ports. **They delete everything in that database.** Set
`TEST_DATABASE_URL` and `TEST_REDIS_URL` for other addresses.

```bash
docker run -d -p 5432:5432 -e POSTGRES_PASSWORD=postgres -e POSTGRES_DB=depcheck_test postgres:17-alpine
```

```bash
docker run -d -p 6379:6379 valkey/valkey:8-alpine
```

To work on the dashboard, start a server on port 3000 and run
`pnpm --filter @depcheck/dashboard dev`.

## Where things go

[Architecture](docs/architecture.md) explains the packages. The main rule is
that collecting data, analysing it, judging it and presenting it stay separate:
reporters compute nothing, health scores do not decide what passes, and only
`ingestion` talks to the network.

Common changes are described where they matter:
[another ecosystem](docs/ecosystems.md#adding-an-ecosystem),
[another health signal](docs/health-scoring.md#signals).

## Principles

These decide most reviews:

1. **No claim without evidence.** Every fact carries its source. A vulnerability
   or malware verdict only comes from a published advisory.
2. **Missing data is not bad data.** Record a gap; it lowers confidence and
   leaves the score alone.
3. **Suggest, never change.** DepCheck does not edit manifests or lockfiles.
4. **Respect the services.** All requests go through `HttpClient`, which applies
   the [limits](docs/data-sources.md#limits). Check the terms and the licence of
   a new source and add both to the documentation.
5. **Input is hostile.** Lockfiles, registry answers and reports may be crafted.

## Pull requests

- Add tests. Fixtures are real lockfiles or small synthetic projects, and tests
  do not use the network.
- `packages/github/dist-action` is the generated action. After a change to code
  that it contains, run `pnpm build` and commit the result.
- Run `pnpm changeset` if users should read about the change, and choose the
  kind of version it needs.
- Keep unrelated changes apart.

Contributions are published under the [MIT licence](LICENSE).

## Releasing

All packages share one version and follow
[semantic versioning](https://semver.org). Public are the command line options
and exit codes, the configuration, the report format, the REST API, the inputs
and outputs of the action, and what the packages export. Before 1.0, a minor
version may break them. Changed scores, better matching or new default sources
are minor changes and are mentioned in the changelog.

Releases come from [release.yml](.github/workflows/release.yml), which does
nothing until it is enabled:

1. Allow GitHub Actions to create pull requests under **Settings → Actions →
   General**, and set the repository variable `RELEASE` to `true`.
2. To publish to npm, set the variable `NPM_PUBLISH` to `true` and the secret
   `NPM_TOKEN`. The packages need a scope that belongs to the project first.
3. Changesets on `main` open a pull request named _Release_. Merging it creates
   the tag, moves the major tag of the action, publishes the container images
   and, if enabled, the packages.

If no changesets are pending and the current version has no tag, that version is
released with the next push to `main`, or with **Actions → Release → Run
workflow**.
