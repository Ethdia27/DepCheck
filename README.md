# DepCheck

DepCheck helps you understand the health, reliability, security and long-term
risks of the dependencies in your software. It answers more than "is this
outdated?":

- Which dependencies have published **advisories**, how do they get into the
  project, and which upgrade removes them?
- Which ones are **deprecated, unmaintained or near the end of support**?
- Which **licences** restrict how you can ship?
- Which releases look **unusual enough to review**?
- What should be done **first**, and is it likely to break something?

Every number comes with its evidence. When a source cannot be reached, DepCheck
says so and lowers its confidence instead of guessing. It suggests changes and
never makes them.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/organisation-dark.webp">
  <img alt="Dashboard with four projects: advisories by severity, licences by category, and health and policy status per project" src="docs/images/organisation-light.webp">
</picture>

It reads projects that use **npm, pnpm, Yarn, PyPI, Cargo, Maven and NuGet**.
See [supported ecosystems](docs/ecosystems.md) for the exact files.

> [!NOTE]
> Until the first [release](https://github.com/Ethdia27/DepCheck/releases) is
> out, use the action from `main` and build the images or the command line from
> source, as shown below. The npm package named `depcheck` is an unrelated
> project.

## Check pull requests

```yaml
# .github/workflows/depcheck.yml
name: Dependencies
on: pull_request
permissions:
  contents: read
  pull-requests: write
jobs:
  depcheck:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: Ethdia27/DepCheck@main
```

The action comments on pull requests that change dependencies, and fails those
that introduce a problem. Problems that existed before are counted, not blamed
on the change. More in the [action guide](docs/github-action.md).

## Scan a project

With Docker:

```bash
docker build --target cli --tag depcheck-cli https://github.com/Ethdia27/DepCheck.git
```

```bash
docker run --rm -v "$PWD:/project:ro" depcheck-cli
```

Or with Node.js 22 or newer and pnpm:

```bash
git clone https://github.com/Ethdia27/DepCheck.git && cd DepCheck && pnpm install && pnpm build
```

```bash
node packages/cli/dist/bin.js scan path/to/project
```

Shortened output for [one of the examples](examples/npm-app):

```text
example-npm-app 1.0.0  npm (lockfile)
173 dependencies: 4 direct, 169 transitive
Health of direct dependencies: 75/100 (91% of evidence available)

Advisories: 1 critical, 18 high, 16 medium, 8 low
  CRITICAL  form-data@2.3.3 GHSA-fjxv-7rqg-78g4 form-data uses unsafe random function in form-data for choosing boundary
            fixed in 2.5.4 · example-npm-app › request@2.88.2 › form-data@2.3.3

Recommendations
  Upgrade express 4.17.1 → 4.22.3 high priority, breaking change unlikely, high confidence
    - Change the requirement for express to 4.22.3
    - Then refresh body-parser 1.19.0 → 1.20.9

Policy failed: 9 errors (1 covered by exceptions)
```

`explain <package>` shows why a dependency scored what it did. The
[command line guide](docs/cli.md) covers reports, baselines and offline use.

## Run the server

The server keeps history, checks projects again as new advisories appear, and
comes with a dashboard, a REST API and webhooks.

```bash
cp .env.example .env
```

Set `POSTGRES_PASSWORD` in `.env`, then:

```bash
docker compose up --build
```

Open <http://localhost:3000>. The first login needs the admin token that the
server prints once to its log, unless you set one. The
[server guide](docs/server.md) explains production use.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/graph-dark.webp">
  <img alt="Dependency graph of a project; packages with advisories are filled by severity" src="docs/images/graph-light.webp">
</picture>

## Documentation

| Guide                                   | Content                                                  |
| --------------------------------------- | -------------------------------------------------------- |
| [Command line](docs/cli.md)             | Commands, report formats, baselines, offline use         |
| [Configuration](docs/configuration.md)  | Every option, policy rules and approved exceptions       |
| [Health scores](docs/health-scoring.md) | What is measured, how it is weighted, and what it is not |
| [GitHub Action](docs/github-action.md)  | Inputs, outputs, forks and other CI systems              |
| [Server](docs/server.md)                | Deployment, access, REST API, webhooks                   |
| [SDK](docs/sdk.md)                      | Scanning and talking to a server from TypeScript         |
| [REST API](docs/reference/api.md)       | Every endpoint                                           |
| [Ecosystems](docs/ecosystems.md)        | Supported files, known limits, adding another ecosystem  |
| [Data sources](docs/data-sources.md)    | Where facts come from, what is sent, licences and limits |
| [Architecture](docs/architecture.md)    | Packages, data flow and design decisions                 |

[Examples](examples) has small projects to try DepCheck on.

## What DepCheck does not claim

- **No finding is not proof of safety.** Advisories cover what somebody found
  and published.
- **A low score is not an accusation.** Few downloads or a quiet repository are
  weak signals, and small finished packages often have both.
- **Unusual releases are observations.** DepCheck calls a package malicious only
  if an advisory database does.
- **It does not read your code** to decide whether a vulnerability is reachable.

## Contributing

Bug reports, wrong results and pull requests are welcome; start with
[CONTRIBUTING.md](CONTRIBUTING.md). Report security problems as described in
[SECURITY.md](SECURITY.md), not in public issues.

[MIT](LICENSE). Data that DepCheck displays has its own licences, see
[data sources](docs/data-sources.md#licences).
