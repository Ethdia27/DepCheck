import { type PackageRef, type Provenance, packageKey } from '@depcheck/core';
import type { HttpClient } from '@depcheck/ingestion';

/**
 * Packages whose release lines have published support windows, mapped to
 * endoflife.date products. Only packages versioned in step with the product
 * belong here.
 */
export const EOL_PRODUCTS: Readonly<Record<string, string>> = {
  'npm:@angular/core': 'angular',
  'npm:angular': 'angularjs',
  'npm:bootstrap': 'bootstrap',
  'npm:electron': 'electron',
  'npm:ember-source': 'emberjs',
  'npm:eslint': 'eslint',
  'npm:jquery': 'jquery',
  'npm:next': 'nextjs',
  'npm:nuxt': 'nuxt',
  'npm:react': 'react',
  'npm:vue': 'vue',
  'pypi:ansible-core': 'ansible-core',
  'pypi:django': 'django',
  'pypi:numpy': 'numpy',
  'pypi:wagtail': 'wagtail',
  'maven:org.apache.logging.log4j:log4j-core': 'log4j',
  'maven:org.apache.tomcat.embed:tomcat-embed-core': 'tomcat',
  'maven:org.springframework.boot:spring-boot': 'spring-boot',
  'maven:org.springframework:spring-core': 'spring-framework',
  'nuget:microsoft.entityframeworkcore': 'efcore',
};

export interface EndOfLifeStatus {
  product: string;
  cycle: string;
  /** ISO date, or null when the source only says that support ended. */
  endsAt: string | null;
  ended: boolean;
  latestInCycle?: string;
  provenance: Provenance;
}

interface Cycle {
  cycle: string;
  eol: string | boolean;
  latest?: string;
}

/** Finds the release line a version belongs to: `4.2.7` → `4.2`, else `4`. */
export function findCycle(version: string, cycles: readonly Cycle[]): Cycle | null {
  const segments = version.split(/[.+-]/);
  for (let length = Math.min(3, segments.length); length > 0; length--) {
    const prefix = segments.slice(0, length).join('.');
    const match = cycles.find((c) => String(c.cycle) === prefix);
    if (match) return match;
  }
  return null;
}

/** Support windows from endoflife.date. */
export class EndOfLifeSource {
  readonly source = 'endoflife.date';
  constructor(private readonly http: HttpClient) {}

  productFor(ref: PackageRef): string | undefined {
    return EOL_PRODUCTS[packageKey(ref)];
  }

  /** Null when the package is not tracked or its line is still open-ended. */
  async lookup(
    ref: PackageRef & { version: string },
    now = new Date(),
  ): Promise<EndOfLifeStatus | null> {
    const product = this.productFor(ref);
    if (!product) return null;
    const { value, provenance } = await this.http.getJson<Cycle[]>(
      `https://endoflife.date/api/${product}.json`,
      { source: this.source },
    );
    const cycle = findCycle(ref.version, value);
    if (!cycle || cycle.eol === false) return null;
    const endsAt = typeof cycle.eol === 'string' ? cycle.eol : null;
    return {
      product,
      cycle: String(cycle.cycle),
      endsAt,
      ended: endsAt === null || Date.parse(endsAt) <= now.getTime(),
      ...(cycle.latest ? { latestInCycle: cycle.latest } : {}),
      provenance,
    };
  }
}
