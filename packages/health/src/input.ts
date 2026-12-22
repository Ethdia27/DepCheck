import type {
  DependencySource,
  Evidence,
  LicenseAssessment,
  PackageProfile,
  Provenance,
  Vulnerability,
} from '@depcheck/core';

/** Everything the analysers may look at for one dependency. */
export interface HealthInput {
  key: string;
  ecosystem: string;
  name: string;
  version: string;
  source: DependencySource;
  profile?: PackageProfile;
  license: LicenseAssessment;
  /** Install script flag recorded in the lockfile. */
  hasInstallScript?: boolean;
  vulnerabilities: readonly Vulnerability[];
  /** At least one advisory source answered for this version. */
  securityChecked: boolean;
  /** Maintenance notices published in advisory databases. */
  notices: readonly { kind: string; summary: string; id: string; provenance: Provenance }[];
  endOfLife?: {
    product: string;
    cycle: string;
    endsAt: string | null;
    ended: boolean;
    provenance: Provenance;
  };
  conflicts: readonly { message: string; type: string }[];
  dependencyCount: number;
  now: Date;
}

export function evidence(
  statement: string,
  value?: Evidence['value'],
  provenance?: Provenance,
): Evidence {
  return {
    statement,
    ...(value === undefined ? {} : { value }),
    ...(provenance ? { provenance } : {}),
  };
}
