# Architecture

DepCheck turns manifests and lockfiles into an evidence-backed picture of
dependency risk. This document is both the original implementation plan and the
reference for how the system fits together.

## Principles

1. **Evidence before opinion.** Every metric carries provenance (source, URL,
   fetch time, cache state). Every score, finding and recommendation lists the
   evidence that produced it.
2. **Missing data is data.** When a source is unavailable we record a _gap_. A
   gap lowers confidence; it never silently lowers (or raises) a score.
3. **Facts and heuristics are different things.** A vulnerability or malware
   verdict only ever comes from a published advisory. Our own detectors emit
   _signals_, worded as observations to review.
4. **Layers do not leak.** Collection, analysis, policy and presentation are
   separate packages with one-way dependencies.
5. **Developers stay in control.** Recommendations are advice. Nothing in this
   codebase edits a manifest or lockfile.

## Package map

```
                          ┌────────────┐
                          │    core    │  types, report schema, config schema,
                          └─────┬──────┘  version schemes, licences, purl
        ┌───────────────┬───────┴───────┬───────────────┐
  ┌─────▼─────┐   ┌─────▼─────┐   ┌─────▼─────┐   ┌─────▼─────┐
  │  scanner  │   │ ingestion │   │   graph   │   │  policy   │
  │ lockfiles │   │ http/cache│   │ algorithms│   │   rules   │
  └─────┬─────┘   └──┬─────┬──┘   └─────┬─────┘   └─────┬─────┘
        │   ┌────────▼┐  ┌─▼────────┐   │               │
        │   │registry │  │ security │   │               │     COLLECTION
        │   └────┬────┘  └────┬─────┘   │               │  ─────────────────
        │        │   ┌────────▼┐  ┌─────▼──────────┐    │     ANALYSIS
        │        │   │ health  │  │recommendations │    │
        │        │   └────┬────┘  └─────┬──────────┘    │
        └────────┴────────┴──────┬──────┴───────────────┘
                          ┌──────▼─────┐
                          │   engine   │  the pipeline: files → ScanReport
                          └──────┬─────┘
          ┌──────────────┬───────┴──────┬──────────────┐
     ┌────▼────┐    ┌────▼────┐    ┌────▼────┐    ┌────▼────┐
     │reporters│    │   cli   │    │ github  │    │ server  │  PRESENTATION
     └─────────┘    └─────────┘    └─────────┘    └────┬────┘
                                                  ┌────▼─────┐   ┌─────┐
                                                  │dashboard │   │ sdk │
                                                  └──────────┘   └─────┘
```

| Package                                       | Responsibility                                                                                                                   | Must not               |
| --------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------- | ---------------------- |
| `core`                                        | Domain types, the versioned `ScanReport` Zod schema, config schema, per-ecosystem version semantics, SPDX licence classification | perform I/O            |
| `ingestion`                                   | HTTP client: caching, revalidation, rate limits, retries, circuit breaking, provenance                                           | know about packages    |
| `scanner`                                     | Parse manifests and lockfiles into a `DependencySnapshot`                                                                        | touch the network      |
| `registries`                                  | Registry adapters, repository-activity collectors, resolution of manifests that have no lockfile                                 | judge anything         |
| `security`                                    | Advisory sources, affected-version matching, alias merging, end-of-life data, offline database                                   | invent advisories      |
| `graph`                                       | Compact property graph, paths, dominators, multi-project queries                                                                 | perform I/O            |
| `health`                                      | Turn profiles into signals, category scores and findings                                                                         | decide pass/fail       |
| `policy`                                      | Evaluate a finished analysis against organisation rules                                                                          | change scores          |
| `recommendations`                             | Propose upgrades, replacements and removals with evidence                                                                        | modify files           |
| `engine`                                      | Orchestrate the above into a `ScanReport`                                                                                        | render output          |
| `reporters`                                   | JSON, HTML, Markdown, SARIF and terminal output                                                                                  | compute results        |
| `cli`, `github`, `server`, `sdk`, `dashboard` | Entry points                                                                                                                     | contain analysis logic |

Packages beyond those in the original brief (`ingestion`, `policy`, `engine`,
`reporters`, `github`, `dashboard`) exist to keep the four concerns separate.

## Data flow

```
discover files ─► parse ─► (resolve if no lockfile) ─► DependencySnapshot
                                                            │
        ┌───────────────────────────────────────────────────┤
        ▼                         ▼                         ▼
 registry profiles         advisories (OSV, GHSA,     dependency graph
 + repository activity     npm, PyPI, NuGet, NVD)
        └──────────────┬──────────┴─────────────────────────┘
                       ▼
        signals ─► health scores ─► findings ─► recommendations
                       │
                       ▼
                policy evaluation ─► ScanReport ─► reporters / server
```

`ScanReport` is the contract between analysis and presentation. It is defined
once, as a Zod schema in `core`, versioned with `schemaVersion`, and validated
whenever it crosses a trust boundary (for example when CI uploads to a server).

## Key decisions

**One HTTP client for everything.** Rate limits, retries, ETags, stale-if-error
and circuit breaking live in `ingestion`. An adapter that calls `fetch`
directly is a bug: it would bypass provider limits.

**Advisory matching happens locally.** Sources return candidates; DepCheck
re-evaluates the affected ranges with the ecosystem's own version semantics.
The same matcher serves the online API and the offline database.

**The graph uses typed arrays.** Nodes are interned to integers and adjacency
is stored in CSR form, so whole-graph algorithms (dominators, reachability)
are linear and allocation-light on inventories of 100k+ nodes.

**Nodes are keyed by `ecosystem:name@version`.** npm can install one version at
several paths with different children. We merge those, which keeps graphs small
at the cost of occasionally reporting a path that a specific install would not
contain.

**Lockfile-less resolution is an estimate.** DepCheck will resolve ranges from
registry metadata, but it is not a package manager: it does not backtrack or
evaluate every platform marker. Such reports are marked `resolution: resolved`
and carry a warning.

**Configuration is code only where the repository is trusted.** `depcheck.config.ts` is executed, so
it is as trusted as the repository containing it. For pull requests, the GitHub
Action takes it from the base branch, so that a proposal cannot change the
policy it is judged by. The server accepts JSON policy only and never evaluates
uploaded configuration.

## Persistence (server)

PostgreSQL holds organisations, hashed API tokens, projects, scans, policies,
webhooks and deliveries. The full report is stored compressed; what queries
across projects need is extracted into rows. Redis holds the shared HTTP cache,
distributed rate limits and the BullMQ queues for scans, scheduled refreshes and
webhooks.

## Extending

A new ecosystem needs an `EcosystemDefinition` (`core`), one or more
`FileParser`s (`scanner`) and a `RegistryAdapter` (`registries`). See
[ecosystems.md](ecosystems.md#adding-an-ecosystem). New advisory databases
implement `AdvisorySource`; new forges implement `RepositoryCollector`.

## Implementation stages

1. Repository architecture
2. Manifest and lockfile parsers
3. Dependency resolution
4. Registry adapters
5. Vulnerability intelligence
6. Health scoring
7. Dependency graph
8. Recommendations
9. CLI and SDK
10. REST API
11. Dashboard
12. GitHub and CI integrations
13. Performance
14. Documentation and release preparation
