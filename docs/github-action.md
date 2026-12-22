# GitHub Action

```yaml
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
      - uses: Ethdia27/DepCheck@v0
```

`v0` follows the latest 0.x [release](https://github.com/Ethdia27/DepCheck/releases).
Pin a full version or a commit if you want to update by hand. [examples/workflows](../examples/workflows) has complete files.

## Pull requests

The action scans the pull request and the commit it is based on, and compares
the two. By default:

- Only problems that the pull request introduces make the step fail. Existing
  ones are counted in the comment.
- It comments when dependencies change, and keeps that one comment up to date.
- Manifests are annotated, and the full result is in the job summary.

A pull request that touches no dependency gets no comment.

## Other events

On `push`, `schedule` and all other events the whole project is checked. A
nightly run is worthwhile, because advisories appear without any commit.

## Inputs

| Input          | Default              | Meaning                                                                                     |
| -------------- | -------------------- | ------------------------------------------------------------------------------------------- |
| `path`         | `.`                  | Directory, manifest or lockfile to check                                                    |
| `config`       | `depcheck.config.*`  | Configuration file                                                                          |
| `scope`        | `changes`            | What counts in pull requests: `changes`, or `all` to include existing problems              |
| `fail-on`      | `error`              | Policy level that fails the step: `error`, `warn` or `never`                                |
| `comment`      | `changes`            | Comment when dependencies changed (`changes`), `always` or `never`                          |
| `annotations`  | `true`               | Annotate manifests with policy violations                                                   |
| `github-token` | the workflow's token | Reads repository activity and writes the comment                                            |
| `server-url`   | not set              | [Server](server.md) that receives the report. Pull requests are not uploaded                |
| `server-token` | not set              | Token of that server with the `writer` role                                                 |
| `project`      | not set              | Name on the server and in the comment. Set it when a workflow uses the action several times |

## Outputs

| Output                              | Meaning                                                       |
| ----------------------------------- | ------------------------------------------------------------- |
| `status`                            | `pass`, `warn` or `fail`, before `fail-on` is applied         |
| `violations`                        | Number of policy errors and warnings that count               |
| `advisories`                        | Number of known advisories in all dependencies                |
| `health-score`                      | Mean health of direct dependencies, empty without enough data |
| `report-directory`                  | Directory with all report files                               |
| `json`, `html`, `sarif`, `markdown` | Paths of the single reports                                   |

To show findings under **Security → Code scanning**, upload the SARIF file with
`github/codeql-action/upload-sarif`, as in
[nightly.yml](../examples/workflows/nightly.yml).

## Trust

A configuration in TypeScript or JavaScript is code, and a pull request may
come from anybody. For pull requests, the action therefore:

- **uses the configuration of the base branch.** A pull request cannot relax the
  policy it is judged by; changes to the policy apply once merged.
- **uses a new configuration as proposed only on `pull_request`**, where GitHub
  gives code from forks no secrets. On `pull_request_target` it is ignored, and
  the default policy applies.
- **never installs packages** and runs no other code of the project.

### Forks

GitHub gives `pull_request` workflows from forks a read-only token. The check
still passes or fails, and the result is in the job summary, but there is no
comment. `pull_request_target` allows comments; the default checkout then has
the base branch, so the pull request has to be checked out explicitly:

```yaml
on: pull_request_target
# …
steps:
  - uses: actions/checkout@v7
    with:
      ref: refs/pull/${{ github.event.pull_request.number }}/merge
      persist-credentials: false
  - uses: Ethdia27/DepCheck@v0
```

Only do this in a workflow that does nothing else. Any later step that runs code
from the checkout would hand your secrets to the author of the pull request.

## Rate limits

Data from package registries is cached in the runner's temporary directory and
lost after the job. To reuse it, set `DEPCHECK_CACHE_DIR` for the step and keep
that directory with `actions/cache`.

## Other CI systems

The [command line](cli.md) does the same work. Keep a JSON report of the main
branch as an artifact and compare with it:

```bash
depcheck scan --baseline main.json -f markdown -o report.sarif
```

The exit code covers the whole project, including problems that the change did
not introduce.
