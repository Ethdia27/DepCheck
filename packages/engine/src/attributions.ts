/** Credits required by, or owed to, the data sources that a report used. */
const ATTRIBUTIONS: Record<string, { source: string; license: string; url: string }> = {
  osv: { source: 'OSV', license: 'CC-BY-4.0 and others, per record', url: 'https://osv.dev' },
  'osv-offline': {
    source: 'OSV',
    license: 'CC-BY-4.0 and others, per record',
    url: 'https://osv.dev',
  },
  'github-advisories': {
    source: 'GitHub Advisory Database',
    license: 'CC-BY-4.0',
    url: 'https://github.com/advisories',
  },
  'npm-audit': {
    source: 'GitHub Advisory Database, via the npm registry',
    license: 'CC-BY-4.0',
    url: 'https://github.com/advisories',
  },
  'nuget-vulnerabilities': {
    source: 'GitHub Advisory Database, via NuGet',
    license: 'CC-BY-4.0',
    url: 'https://github.com/advisories',
  },
  'pypi-advisories': {
    source: 'PyPI Advisory Database',
    license: 'CC-BY-4.0',
    url: 'https://github.com/pypa/advisory-database',
  },
  nvd: {
    source: 'NVD. This product uses the NVD API but is not endorsed or certified by the NVD.',
    license: 'Public domain',
    url: 'https://nvd.nist.gov',
  },
  'endoflife.date': { source: 'endoflife.date', license: 'MIT', url: 'https://endoflife.date' },
  'module-replacements': {
    source: 'e18e module-replacements',
    license: 'MIT',
    url: 'https://github.com/e18e/module-replacements',
  },
};

export function attributionsFor(sources: Iterable<string>) {
  const credits = new Map(
    [...sources].flatMap((s) => {
      const credit = ATTRIBUTIONS[s];
      return credit ? [[credit.source, credit] as const] : [];
    }),
  );
  return [...credits.values()];
}
