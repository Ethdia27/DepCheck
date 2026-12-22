# Examples

The projects use old versions on purpose, so that there is something to find.
**Do not copy their dependencies.** Results change as new advisories appear.

| Example                            | Shows                                                                                          |
| ---------------------------------- | ---------------------------------------------------------------------------------------------- |
| [npm-app](npm-app)                 | A TypeScript configuration, a stricter rule and an exception that expires                      |
| [python-service](python-service)   | A JSON configuration with a list of allowed licences, and a uv lockfile                        |
| [monorepo](monorepo)               | npm workspaces and a Rust tool in one report, without any configuration                        |
| [sdk](sdk)                         | Scanning from TypeScript, and receiving webhooks                                               |
| [workflows](workflows)             | GitHub workflows for pull requests and for a nightly check                                     |

Run DepCheck from the root of the repository after `pnpm install` and
`pnpm build`:

```bash
node packages/cli/dist/bin.js scan examples/npm-app
```

```bash
node packages/cli/dist/bin.js explain request examples/npm-app
```

The SDK example needs Node.js 22.18 or newer, which runs TypeScript directly:

```bash
pnpm --filter depcheck-example-sdk run scan ../npm-app
```
