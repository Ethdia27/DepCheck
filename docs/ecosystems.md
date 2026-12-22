# Supported ecosystems

| Ecosystem | Lockfiles                                                      | Manifests                                          |
| --------- | -------------------------------------------------------------- | -------------------------------------------------- |
| npm       | `package-lock.json` and `npm-shrinkwrap.json`, versions 1 to 3 | `package.json`                                     |
| pnpm      | `pnpm-lock.yaml`                                               | `package.json`                                     |
| Yarn      | `yarn.lock`, classic and Berry                                 | `package.json`                                     |
| PyPI      | `uv.lock`, `poetry.lock`, `Pipfile.lock`                       | `pyproject.toml`, `requirements*.txt`              |
| Cargo     | `Cargo.lock`                                                   | `Cargo.toml`                                       |
| Maven     | `dependency-tree.txt`, see [below](#maven)                     | `pom.xml`                                          |
| NuGet     | `packages.lock.json`                                           | `.csproj`, `.fsproj`, `.vbproj`, `packages.config` |

Workspaces and projects with several ecosystems are analysed as one.

What is available differs, because registries publish different things:

| Data                  | npm | PyPI | Cargo | Maven | NuGet |
| --------------------- | --- | ---- | ----- | ----- | ----- |
| Advisories            | yes | yes  | yes   | yes   | yes   |
| Release dates         | yes | yes  | yes   | yes   | yes   |
| Withdrawn versions    | –   | yes  | yes   | –     | yes   |
| Deprecation           | yes | yes  | [^1]  | [^2]  | yes   |
| Accounts that publish | yes | yes  | yes   | –     | yes   |
| Recent downloads      | yes | yes  | yes   | –     | –     |
| Build provenance      | yes | –    | yes   | –     | –     |
| Install scripts       | yes | –    | –     | –     | –     |
| Unused packages       | yes | –    | –     | –     | –     |

[^1]: Unmaintained crates are known from RustSec, through OSV.
[^2]: Artifacts that moved to other coordinates.

Signals without data by nature are left out of the
[score](health-scoring.md#calculation) and do not lower confidence.

## Without a lockfile

A lockfile says exactly what is installed, so commit one. Without it, DepCheck
estimates the versions a fresh installation would get from registry metadata.
It is not a package manager: it does not backtrack, and it does not evaluate
every platform condition. Reports say when versions are estimated.

## Notes

### Maven

Maven has no lockfile. DepCheck resolves `pom.xml` itself, including parents,
managed versions and imported BOMs. For exact results, for example with build
profiles or private repositories, let Maven write the tree next to the
`pom.xml`:

```bash
mvn dependency:tree -DoutputFile=dependency-tree.txt
```

### Python

A `requirements.txt` that `pip-compile` or `uv pip compile` wrote is as good as a
lockfile, because its comments say where each package comes from. Any other one
is a list of requirements, even if all versions are pinned: DepCheck then looks
up what they need.

### Cargo

Without a `Cargo.lock`, optional crates that only features enable are missing
from the estimate.

### NuGet

Lockfiles are optional in NuGet. Turn them on with
`<RestorePackagesWithLockFile>true</RestorePackagesWithLockFile>`.
`Directory.Packages.props` and `Directory.Build.props` are taken into account.

## Adding an ecosystem

An ecosystem has three parts, each registered with one function. None of the
analysis has to change.

1. **Definition** (`packages/core/src/ecosystem.ts`): identity, name rules,
   version semantics and the names that OSV and package URLs use.

   ```ts
   registerEcosystem({ id: 'hex', displayName: 'Hex', osvEcosystem: 'Hex', versioning, … });
   ```

2. **Parsers** (`packages/scanner/src/parsers`): one `FileParser` per file
   format. Parsers are pure functions from file contents to packages and edges.
   They never use the network and throw `PARSE_FAILED` for malformed input.

   ```ts
   registerParser(mixLockParser);
   ```

3. **Registry adapter** (`packages/registries/src/adapters`): a
   `RegistryAdapter` that turns the registry's API into a `PackageProfile`. Use
   the `HttpClient` you are given, never `fetch`: it applies the limits. State
   what the registry does not provide as a gap with the reason `not-supported`.

   ```ts
   registerRegistry('hex', (http, options) => new HexRegistry(http, options));
   ```

Add the host to `DEFAULT_HOST_POLICIES` in
`packages/ingestion/src/rate-limit.ts` with a limit that respects its terms, a
real lockfile to `packages/scanner/test/fixtures`, and a row to the tables on
this page.
