# Security policy

## Reporting a vulnerability

Please do not open a public issue. Use a
[private report](https://github.com/Ethdia27/DepCheck/security/advisories/new)
(**Security → Report a vulnerability**). Only maintainers can read it.

If GitHub does not offer that button, open an issue that asks for a private
contact and says nothing about the problem itself.

Helpful details are the affected version or commit, how to reproduce the
problem, and what an attacker gains. You will get an answer as soon as a
maintainer has looked at it, credit in the advisory if you like, and notice
before details are published.

This is the place for problems **in DepCheck**. Vulnerabilities in packages that
DepCheck reports belong to the maintainers of those packages. A wrong or missing
result is a [normal issue](https://github.com/Ethdia27/DepCheck/issues/new/choose).

## Supported versions

Fixes go into the latest release. Until the first release, that is `main`.

## What DepCheck protects against

DepCheck reads files and data that may come from an attacker. These are bugs:

- Manifests, lockfiles, registry answers or advisories that make DepCheck run
  code, read files outside the project, or use unlimited time or memory.
- Package data that injects scripts into HTML reports or the dashboard, commands
  into workflow logs, or misleading content into comments.
- A pull request that changes the policy it is judged by in the
  [GitHub Action](docs/github-action.md#trust), or runs code there.
- Access to data of another organisation on a server, or beyond a token's role.
- Webhooks that reach private networks with the default settings.
- Registry tokens that are sent to any other host.

These are not:

- A `depcheck.config.ts` that runs code. It is code by design, see
  [trust](docs/cli.md#trust).
- Advisories that no database has published yet.

## For users

- Give `GITHUB_TOKEN` no scopes beyond what a workflow needs. Public data needs
  none.
- Run the server behind HTTPS, and see [production](docs/server.md#production).
- Pin the action to a commit.
