# Command line

`depcheck` stands for whichever way you run it: `docker run --rm -v
"$PWD:/project:ro" ghcr.io/ethdia27/depcheck-cli`, or `node packages/cli/dist/bin.js` after a
build. See the [README](../README.md#scan-a-project).

## scan

```bash
depcheck scan [path]
```

Finds every [supported manifest and lockfile](ecosystems.md) below the path and
analyses them together. Given a file, it analyses the project that the file
belongs to.

| Option                     | Meaning                                                                        |
| -------------------------- | ------------------------------------------------------------------------------ |
| `-c, --config <file>`      | Configuration file. Default: `depcheck.config.*` next to the project           |
| `-f, --format <format>`    | What to print: `terminal` (default), `json`, `html`, `markdown` or `sarif`     |
| `-o, --output <file>`      | Also write a report; the extension picks the format. Repeatable                |
| `--baseline <report.json>` | Earlier JSON report. Markdown then shows only what changed                     |
| `--fail-on <level>`        | Policy level that makes the command fail: `error` (default), `warn` or `never` |
| `--offline`                | Use only cached data and the offline advisory database                         |
| `--no-dev`                 | Leave out development dependencies                                             |
| `-v, --verbose`            | Show everything, including the evidence behind scores                          |
| `-q, --quiet`              | Print nothing but errors, and the report for formats other than `terminal`     |
| `--push [url]`             | Upload the report to a [server](server.md)                                     |
| `--project <name>`         | Project name on the server                                                     |
| `--branch`, `--commit`     | Recorded with the upload                                                       |

| Exit code | Meaning                                                |
| --------- | ------------------------------------------------------ |
| 0         | The policy passed, or `--fail-on` tolerates the result |
| 1         | The policy failed                                      |
| 2         | The scan could not run, for example a wrong option     |

Write several reports at once:

```bash
depcheck scan -o report.html -o report.json -o report.sarif
```

Show what a branch changes, compared with a report from `main`:

```bash
depcheck scan --baseline main.json -f markdown
```

## explain

```bash
depcheck explain lodash
```

Prints every signal behind the score of one dependency with its weight, its
evidence and where that came from, as well as why the package is installed. The
second argument can be a JSON report, which saves scanning again:

```bash
depcheck explain lodash@4.17.20 report.json
```

## init

```bash
depcheck init
```

Writes a commented `depcheck.config.ts` with the default policy. See
[configuration](configuration.md).

## db

```bash
depcheck db update npm pypi
```

Downloads OSV's public export for the given ecosystems, or for all of them.
Scans use a downloaded database instead of the OSV service by default, so no
package names are sent there. Run it again to refresh; unchanged exports are
skipped. `depcheck db status` shows what is available and how old it is.

`depcheck scan --offline` never uses the network. It needs a lockfile, because
versions cannot be looked up. Data that is missing from the
cache is reported as missing and lowers confidence.

## Environment variables

| Variable              | Purpose                                                                                          |
| --------------------- | ------------------------------------------------------------------------------------------------ |
| `GITHUB_TOKEN`        | Raises GitHub's limit from 60 to 5,000 requests an hour. Needs no scopes for public repositories |
| `GITLAB_TOKEN`        | The same for gitlab.com                                                                          |
| `NVD_API_KEY`         | Raises the limit of the National Vulnerability Database                                          |
| `DEPCHECK_CACHE_DIR`  | Cache and offline database. Default: `~/.cache/depcheck`                                         |
| `DEPCHECK_SERVER_URL` | Server for `--push`                                                                              |
| `DEPCHECK_TOKEN`      | API token for `--push`                                                                           |

## Trust

A `depcheck.config.ts` or `.js` file is code and runs with your permissions,
like the scripts of `npm install`. To scan a project you do not trust, pass your
own configuration with `--config`, or run DepCheck in a container.
