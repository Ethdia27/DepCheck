import type { Provenance, Vulnerability } from '@depcheck/core';
import { errorMessage } from '@depcheck/core';
import type { HttpClient } from '@depcheck/ingestion';
import { scoreVector, severityFromScore } from '../severity.js';

interface NvdResponse {
  vulnerabilities?: {
    cve: {
      vulnStatus?: string;
      metrics?: Record<
        string,
        { type?: string; cvssData: { baseScore: number; vectorString: string; version: string } }[]
      >;
      weaknesses?: { description: { value: string }[] }[];
    };
  }[];
}

/**
 * NVD describes CVEs in terms of CPE products, which do not map reliably to
 * packages. DepCheck therefore uses it to fill in missing severities and never
 * to decide whether a package is affected.
 */
export class NvdEnricher {
  readonly source = 'nvd';
  constructor(
    private readonly http: HttpClient,
    private readonly apiKey?: string,
    /** Without a key NVD allows five requests per 30 seconds. */
    private readonly limit = apiKey ? 200 : 15,
  ) {
    if (apiKey) {
      http.setHostPolicy('services.nvd.nist.gov', {
        requestsPerSecond: 50 / 30,
        burst: 20,
        concurrency: 5,
      });
    }
  }

  /** Returns enriched copies and the errors met on the way. */
  async enrich(
    vulnerabilities: Vulnerability[],
  ): Promise<{ vulnerabilities: Vulnerability[]; errors: string[] }> {
    const cveOf = (v: Vulnerability) => [v.id, ...v.aliases].find((id) => id.startsWith('CVE-'));
    const wanted = [
      ...new Set(
        vulnerabilities.filter((v) => !v.cvss && !v.malicious).flatMap((v) => cveOf(v) ?? []),
      ),
    ].slice(0, this.limit);
    const errors: string[] = [];
    const found = new Map<
      string,
      { cvss: NonNullable<Vulnerability['cvss']>; cwes: string[]; provenance: Provenance }
    >();
    for (const cve of wanted) {
      try {
        const { value, provenance } = await this.http.getJson<NvdResponse>(
          `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${cve}`,
          {
            source: this.source,
            ttlSeconds: 7 * 86_400,
            ...(this.apiKey ? { headers: { apiKey: this.apiKey } } : {}),
          },
        );
        const entry = value.vulnerabilities?.[0]?.cve;
        const metrics = ['cvssMetricV31', 'cvssMetricV30', 'cvssMetricV40', 'cvssMetricV2']
          .flatMap((k) => entry?.metrics?.[k] ?? [])
          .map((m) => scoreVector(m.cvssData.vectorString))
          .find((m) => m !== null);
        if (!metrics || entry?.vulnStatus === 'Rejected') continue;
        const cwes = (entry?.weaknesses ?? [])
          .flatMap((w) => w.description.map((d) => d.value))
          .filter((c) => /^CWE-\d+$/.test(c));
        found.set(cve, { cvss: metrics, cwes, provenance });
      } catch (error) {
        errors.push(errorMessage(error));
      }
    }
    return {
      errors,
      vulnerabilities: vulnerabilities.map((v) => {
        const extra = v.cvss ? undefined : found.get(cveOf(v) ?? '');
        if (!extra) return v;
        return {
          ...v,
          cvss: extra.cvss,
          severity: v.severity === 'unknown' ? severityFromScore(extra.cvss.score) : v.severity,
          cwes: v.cwes.length > 0 ? v.cwes : [...new Set(extra.cwes)],
          sources: [...v.sources, extra.provenance],
        };
      }),
    };
  }
}
