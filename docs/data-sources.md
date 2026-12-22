# Data sources

Every fact in a report names its source, address and time. This page lists the
services, what they learn about you, and the terms that apply.

## Services

| Source                   | Used for                                        | Receives                                   | Turn off with                  |
| ------------------------ | ----------------------------------------------- | ------------------------------------------ | ------------------------------ |
| [OSV](https://osv.dev)   | Advisories and malware reports, all ecosystems  | Package names and versions                 | `sources.advisories.osv`       |
| npm audit                | Advisories for npm                              | Package names and versions                 | `sources.advisories.ecosystem` |
| PyPI                     | Advisories for PyPI                             | Package names and versions                 | `sources.advisories.ecosystem` |
| NuGet                    | Advisories for NuGet                            | Nothing; the list is downloaded as a whole | `sources.advisories.ecosystem` |
| GitHub Advisory Database | Advisories, optional                            | Package names and versions                 | off by default                 |
| NVD                      | Severities that others do not provide, optional | CVE IDs                                    | off by default                 |
| Package registries       | Versions, licences, maintainers, deprecation    | Package names                              | `sources.registry`             |
| npm downloads, pypistats | Download statistics of direct dependencies      | Package names                              | `sources.downloads`            |
| GitHub, GitLab           | Activity of public repositories                 | Repository names                           | `sources.repository`           |
| endoflife.date           | Support dates                                   | Names of a few well-known products         | `sources.endOfLife`            |
| e18e module-replacements | Alternatives to npm packages                    | Nothing; part of DepCheck                  |                                |

DepCheck never sends source code, project names or file contents, and has no
telemetry.

**Private packages.** Workspace members are not looked up. Other private names
in a lockfile are treated like public ones. If those names are confidential,

- use the [offline database](cli.md#db), so that OSV is not asked,
- set your [private registry](configuration.md#private-registries). DepCheck
  asks it instead of the public one, and no longer asks the public one for
  advisories,
- turn off `sources.downloads`, since the statistics are public services.

## How advisories are matched

DepCheck does not rely on a service to decide whether a version is affected. It
checks the published ranges again, using the version rules of the ecosystem.
Records of one vulnerability from several databases are merged by their
aliases, and all sources are kept.

NVD describes affected products in terms that do not map reliably to packages.
DepCheck uses it only to fill in missing severities.

## Limits

Requests are limited per service, cached for a day (repository activity for
three days), and repeated only with growing pauses. When a service asks to slow
down, all requests to it wait. When it keeps refusing, the scan goes on without
it and the report lists it as incomplete.

| Service       | Limit in DepCheck        | Reason                                                         |
| ------------- | ------------------------ | -------------------------------------------------------------- |
| crates.io API | 1 request a second       | Its crawler policy                                             |
| NVD           | 5 requests in 30 seconds | Documented limit; 50 with `NVD_API_KEY`                        |
| npm downloads | 2 requests a second      | Undocumented; measured                                         |
| pypistats     | 1 request in 2 seconds   | Small community service                                        |
| GitHub        | 6 at the same time       | GitHub itself allows 60 an hour without and 5,000 with a token |

Download statistics are skipped when they would hold up a scan for more than 30
seconds; the next scan continues where this one stopped.

crates.io asks automated clients for a way to contact them. DepCheck
cannot know yours, so please set it if you scan Rust projects regularly:

```ts
export default defineConfig({
  http: { userAgent: 'example-corp-depcheck (security@example.com)' },
});
```

This is sent to every service, so use an address meant for that.

## Licences

Reports name the sources they used and their licences. Keep these credits when
you pass on data.

| Data                     | Licence                                                                                  |
| ------------------------ | ---------------------------------------------------------------------------------------- |
| OSV                      | [Differs by database](https://google.github.io/osv.dev/data/), often CC-BY-4.0           |
| GitHub Advisory Database | CC-BY-4.0                                                                                |
| PyPI Advisory Database   | CC-BY-4.0                                                                                |
| NVD                      | Public domain. This product uses the NVD API but is not endorsed or certified by the NVD |
| endoflife.date           | MIT                                                                                      |
| e18e module-replacements | MIT                                                                                      |

Registries and forges have terms of service of their own. DepCheck reads
metadata for the packages you use; it is not meant for copying whole registries.
