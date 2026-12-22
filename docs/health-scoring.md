# Health scores

A health score sums up evidence about one dependency, from 0 to 100. It is a
reason to look closer, never a verdict on its own. `depcheck explain <package>`
shows the full calculation.

## Calculation

1. **Signals.** Each signal turns facts into a score from 0 to 100, with an
   explanation and links to the facts. A signal that does not apply to a
   package, such as install scripts outside npm, is left out.
2. **Categories.** The score of a category is the weighted mean of its signals.
3. **Overall.** The overall score is the weighted mean of the categories.
   Categories with incomplete evidence count for less.
4. **Caps.** A serious advisory limits the overall score, so that good marks
   elsewhere cannot hide it: 0 for malware, 30 for a critical and 55 for a high
   severity.

The [weights and caps](configuration.md#health-scores) are configurable.

## Confidence

Data that should exist but could not be collected neither lowers nor raises a
score. It lowers the confidence, which is the share of the expected evidence
that was available:

| Evidence      | Confidence   |
| ------------- | ------------ |
| 75% or more   | high         |
| 50% to 75%    | medium       |
| 25% to 50%    | low          |
| less than 25% | insufficient |

Below 20% there is no overall score at all. Policies enforce a minimum score
only from 50% on, unless [configured otherwise](configuration.md#rules).

## Signals

The weight is relative to the other signals of the category.

### Security (weight 30)

| Signal                  | Weight | What it looks at                                                                   |
| ----------------------- | ------ | ---------------------------------------------------------------------------------- |
| `known-vulnerabilities` | 80     | Published advisories that affect the installed version; the worst one counts most  |
| `install-script`        | 10     | npm: whether code runs during installation. Many good packages do that             |
| `build-provenance`      | 10     | npm and Cargo: whether the release verifiably comes from CI. Its absence is common |

### Maintenance (weight 25)

| Signal                | Weight | What it looks at                                                                         |
| --------------------- | ------ | ---------------------------------------------------------------------------------------- |
| `deprecation`         | 30     | Deprecated by its maintainers, or reported as unmaintained                               |
| `support-window`      | 30     | Products on endoflife.date: time until support ends                                      |
| `release-recency`     | 25     | Age of the latest release. An active repository makes up for an old one                  |
| `repository-activity` | 20     | Commits in 90 days. An idle repository keeps a third of the points; an archived one none |
| `maintainers`         | 15     | Accounts that can publish. One is common, but a risk to continuity                       |
| `issue-handling`      | 10     | Issues and pull requests completed compared with opened, from five on                    |

### Reliability (weight 15)

| Signal                | Weight | What it looks at                                                     |
| --------------------- | ------ | -------------------------------------------------------------------- |
| `release-consistency` | 25     | Regularity of the last 20 releases                                   |
| `version-maturity`    | 25     | Prerelease, before 1.0 or stable                                     |
| `withdrawn-release`   | 25     | Whether the installed version was withdrawn                          |
| `track-record`        | 25     | How long the package has been published and how many releases it has |

### Compatibility (weight 10)

| Signal      | Weight | What it looks at                                        |
| ----------- | ------ | ------------------------------------------------------- |
| `freshness` | 50     | Distance between the installed and the latest version   |
| `conflicts` | 30     | Contradicting requirements and duplicate major versions |
| `footprint` | 20     | How many further packages it brings along               |

### Licence (weight 10)

| Signal          | Weight | What it looks at                                       |
| --------------- | ------ | ------------------------------------------------------ |
| `license-terms` | 100    | How much the declared licence asks of those who use it |

### Ecosystem (weight 10)

| Signal              | Weight | What it looks at                                           |
| ------------------- | ------ | ---------------------------------------------------------- |
| `adoption`          | 35     | Recent downloads. Unknown packages are not unsafe packages |
| `source-repository` | 30     | Whether the source is public                               |
| `community`         | 20     | Stars of the repository                                    |
| `download-trend`    | 15     | Change between two equal periods                           |

## Unusual releases

Separately from the score, DepCheck points out patterns known from attacks on
package registries. All of them have harmless explanations too, so they are
worded as something to review. Most only apply to releases from the last 180
days.

| Pattern               | Meaning                                                                              |
| --------------------- | ------------------------------------------------------------------------------------ |
| `new-install-script`  | A release runs an install script and the ones before did not                         |
| `new-publisher`       | Published by an account that never published the package before                      |
| `lost-provenance`     | Earlier releases had provenance and this one does not                                |
| `revived-package`     | First release after more than two years                                              |
| `release-burst`       | 15 or more releases within a day                                                     |
| `very-recent-release` | Less than three days old, so others had little time to find problems                 |
| `version-jump`        | The major version jumped far ahead, as in dependency confusion                       |
| `similar-name`        | The name nearly equals that of a popular package, and the package is not established |

DepCheck states that a package is malicious only if an advisory database lists
it as such.
