import type {
  DependencyReport,
  FindingType,
  HealthCategory,
  RecommendationType,
} from '@depcheck/core';

export const FINDING_LABELS: Record<FindingType, string> = {
  vulnerability: 'Advisory',
  malicious: 'Malicious package',
  deprecated: 'Deprecated',
  yanked: 'Withdrawn release',
  unmaintained: 'Unmaintained',
  inactive: 'Inactive',
  outdated: 'Outdated',
  'end-of-life': 'End of life',
  license: 'Licence',
  conflict: 'Version conflict',
  'suspicious-release': 'Unusual release',
  'install-script': 'Install script',
  'non-registry-source': 'Not from a registry',
};
export const LICENSE_LABELS: Record<DependencyReport['license']['category'], string> = {
  'public-domain': 'Public domain',
  permissive: 'Permissive',
  'weak-copyleft': 'Weak copyleft',
  'strong-copyleft': 'Strong copyleft',
  'network-copyleft': 'Network copyleft',
  'source-available': 'Source available',
  proprietary: 'Proprietary',
  unknown: 'Unknown',
};
export const CATEGORY_LABELS: Record<HealthCategory, string> = {
  security: 'Security',
  maintenance: 'Maintenance',
  reliability: 'Reliability',
  compatibility: 'Compatibility',
  license: 'Licence',
  ecosystem: 'Ecosystem',
};
export const RECOMMENDATION_LABELS: Record<RecommendationType, string> = {
  upgrade: 'Upgrade',
  'parent-upgrade': 'Upgrade a parent',
  'refresh-lockfile': 'Refresh the lockfile',
  override: 'Override',
  replace: 'Replace',
  remove: 'Remove',
  deduplicate: 'Deduplicate',
};
export const GAP_REASONS = {
  'not-supported': 'not offered by this ecosystem',
  'not-found': 'not found',
  'rate-limited': 'rate limited',
  unavailable: 'source was unavailable',
  disabled: 'switched off',
  offline: 'offline scan',
  'not-provided': 'not stated by the package',
  'limit-reached': 'over the configured limit',
};
