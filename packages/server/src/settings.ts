import { DepCheckError } from '@depcheck/core';
import { z } from 'zod';

const flag = z.stringbool().default(false);

const SettingsSchema = z.object({
  DATABASE_URL: z.string().min(1),
  REDIS_URL: z.string().min(1),
  HOST: z.string().default('0.0.0.0'),
  PORT: z.coerce.number().int().min(0).max(65_535).default(3000),
  /** `all` runs API and worker in one process. */
  DEPCHECK_ROLE: z.enum(['all', 'api', 'worker']).default('all'),
  /** Admin token of the first organisation. Generated and printed when absent. */
  DEPCHECK_ADMIN_TOKEN: z.string().min(24).optional(),
  DEPCHECK_ORGANIZATION: z.string().default('Default'),
  /** Sessions need HTTPS. Turn this on only for local use without TLS. */
  DEPCHECK_INSECURE_COOKIES: flag,
  /** Number of proxies in front of the server whose headers can be trusted. */
  DEPCHECK_TRUSTED_PROXIES: z.coerce.number().int().min(0).default(0),
  DEPCHECK_SCAN_CONCURRENCY: z.coerce.number().int().min(1).max(64).default(4),
  /** How often projects are checked again. 0 disables scheduled scans. */
  DEPCHECK_REFRESH_HOURS: z.coerce.number().min(0).default(24),
  /** Reports kept per project. */
  DEPCHECK_KEEP_REPORTS: z.coerce.number().int().min(1).default(100),
  /** Applies after decompression. 10,000 dependencies take about 80 MB. */
  DEPCHECK_MAX_BODY_MB: z.coerce.number().min(1).max(500).default(256),
  /** Lets webhooks reach private networks. */
  DEPCHECK_ALLOW_PRIVATE_WEBHOOKS: flag,
  DEPCHECK_CACHE_DIR: z.string().optional(),
  LOG_LEVEL: z.enum(['fatal', 'error', 'warn', 'info', 'debug', 'silent']).default('info'),
});
export type Settings = z.infer<typeof SettingsSchema>;

export function readSettings(environment: Record<string, string | undefined>): Settings {
  const result = SettingsSchema.safeParse(environment);
  if (!result.success) {
    throw new DepCheckError(
      'CONFIG_INVALID',
      `Invalid environment:\n${z.prettifyError(result.error)}`,
    );
  }
  return result.data;
}
