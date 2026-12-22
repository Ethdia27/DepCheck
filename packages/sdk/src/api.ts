import {
  FINDING_TYPES,
  LICENSE_CATEGORIES,
  PolicyDocumentSchema,
  ReportSummarySchema,
  ScanReportSchema,
  SEVERITIES,
} from '@depcheck/core';
import { z } from 'zod';

/**
 * The REST contract. The server validates against these schemas and generates
 * its OpenAPI document from them; the client gets its types from them.
 */

export const ROLES = ['reader', 'writer', 'admin'] as const;
export const RoleSchema = z.enum(ROLES).describe('reader < writer < admin');
export type Role = z.infer<typeof RoleSchema>;

const id = z.uuid();
const timestamp = z.string();
const count = z.number().int();

export const ErrorSchema = z.object({ error: z.object({ code: z.string(), message: z.string() }) });

export const PageQuerySchema = z.object({
  limit: z.coerce.number().int().min(1).max(200).default(50),
  cursor: z.string().optional(),
});
const page = <T extends z.ZodType>(item: T) =>
  z.object({ items: z.array(item), nextCursor: z.string().nullable() });

export const IdentitySchema = z.object({
  organization: z.object({ id, name: z.string() }),
  role: RoleSchema,
  token: z.object({ id, name: z.string() }),
});
export type Identity = z.infer<typeof IdentitySchema>;

export const SCAN_STATUSES = ['queued', 'running', 'completed', 'failed'] as const;
export const ScanSchema = z.object({
  id,
  projectId: id,
  status: z.enum(SCAN_STATUSES),
  trigger: z.enum(['upload', 'api', 'schedule']),
  createdAt: timestamp,
  completedAt: timestamp.nullable(),
  error: z.string().nullable(),
  policyStatus: z.enum(['pass', 'warn', 'fail']).nullable(),
  summary: ReportSummarySchema.nullable(),
  /** Free-form context from CI. */
  branch: z.string().nullable(),
  commit: z.string().nullable(),
});
export type Scan = z.infer<typeof ScanSchema>;
export const ScanPageSchema = page(ScanSchema);

export const ProjectSchema = z.object({
  id,
  name: z.string(),
  createdAt: timestamp,
  /** Files are kept so that the server can re-check them on a schedule. */
  scheduled: z.boolean(),
  /** Only scans of this branch count as current. Null accepts every scan. */
  defaultBranch: z.string().nullable(),
  hasPolicy: z.boolean(),
  latestScan: ScanSchema.nullable(),
});
export type Project = z.infer<typeof ProjectSchema>;
export const ProjectPageSchema = page(ProjectSchema);

export const ProjectNameSchema = z.string().trim().min(1).max(200);
export const CreateProjectSchema = z.object({ name: ProjectNameSchema });
export const UpdateProjectSchema = z.object({
  name: ProjectNameSchema.optional(),
  scheduled: z.boolean().optional(),
  defaultBranch: z.string().min(1).max(300).nullable().optional(),
});

const ref = z.string().max(300);
export const UploadReportSchema = z.object({
  /** Created on first use. */
  project: ProjectNameSchema,
  report: ScanReportSchema,
  branch: ref.optional(),
  commit: ref.optional(),
});
export type UploadReport = z.input<typeof UploadReportSchema>;

export const StartScanSchema = z.object({
  /** Manifests and lockfiles by relative path. */
  files: z
    .record(z.string().min(1).max(1000), z.string())
    .refine((f) => Object.keys(f).length > 0 && Object.keys(f).length <= 2000, {
      message: 'Send between 1 and 2000 files',
    }),
  branch: ref.optional(),
  commit: ref.optional(),
});
export type StartScan = z.input<typeof StartScanSchema>;

export const TrendPointSchema = z.object({
  scanId: id,
  at: timestamp,
  healthScore: z.number().nullable(),
  healthConfidence: z.number(),
  dependencies: count,
  outdated: count,
  vulnerabilities: ReportSummarySchema.shape.vulnerabilities,
  policyStatus: z.enum(['pass', 'warn', 'fail']),
});
export type TrendPoint = z.infer<typeof TrendPointSchema>;
export const TrendSchema = z.object({ points: z.array(TrendPointSchema) });

export const ComparisonSchema = z.object({
  projects: z.array(
    z.object({
      project: z.object({ id, name: z.string() }),
      scan: ScanSchema,
      categories: z.record(z.string(), z.number().nullable()),
      licenses: z.partialRecord(z.enum(LICENSE_CATEGORIES), count),
    }),
  ),
  /** Packages used by at least two of the projects. */
  shared: z.array(
    z.object({
      ecosystem: z.string(),
      name: z.string(),
      /** Installed versions by project id. */
      versions: z.record(z.string(), z.array(z.string())),
      aligned: z.boolean(),
    }),
  ),
});
export type Comparison = z.infer<typeof ComparisonSchema>;

export const InventoryQuerySchema = PageQuerySchema.extend({
  search: z.string().max(200).optional(),
  ecosystem: z.string().max(40).optional(),
  vulnerable: z.stringbool().optional(),
  sort: z.enum(['projects', 'health', 'name']).default('projects'),
});
export const InventoryItemSchema = z.object({
  key: z.string(),
  ecosystem: z.string(),
  name: z.string(),
  version: z.string(),
  projects: z.array(z.object({ id, name: z.string(), direct: z.boolean() })),
  health: z.number().nullable(),
  license: z.string().nullable(),
  vulnerabilities: count,
  worstSeverity: z.enum(SEVERITIES).nullable(),
});
export type InventoryItem = z.infer<typeof InventoryItemSchema>;
export const InventoryPageSchema = page(InventoryItemSchema);

export const OverviewSchema = z.object({
  projects: count,
  scannedProjects: count,
  dependencies: count,
  healthScore: z.number().nullable(),
  policy: z.object({ pass: count, warn: count, fail: count }),
  vulnerabilities: ReportSummarySchema.shape.vulnerabilities,
  licenses: z.partialRecord(z.enum(LICENSE_CATEGORIES), count),
  findings: z.partialRecord(z.enum(FINDING_TYPES), count),
  /** Advisories that affect the most projects. */
  sharedVulnerabilities: z.array(
    z.object({
      id: z.string(),
      summary: z.string(),
      severity: z.enum(SEVERITIES),
      dependencies: z.array(z.string()),
      projects: z.array(z.object({ id, name: z.string() })),
    }),
  ),
  /** Packages that many projects rely on. */
  sharedDependencies: z.array(
    z.object({
      ecosystem: z.string(),
      name: z.string(),
      versions: z.array(z.string()),
      projects: count,
      health: z.number().nullable(),
    }),
  ),
});
export type Overview = z.infer<typeof OverviewSchema>;

export const GraphQuerySchema = z.object({
  /** Node to centre on; omit for an overview of the most relevant nodes. */
  focus: z.string().max(1000).optional(),
  depth: z.coerce.number().int().min(1).max(5).default(2),
  limit: z.coerce.number().int().min(10).max(1000).default(200),
});
export const GraphSchema = z.object({
  nodes: z.array(
    z.object({
      id: z.string(),
      kind: z.string(),
      label: z.string(),
      health: z.number().nullable(),
      severity: z.enum(SEVERITIES).nullable(),
      direct: z.boolean(),
    }),
  ),
  links: z.array(z.object({ from: z.string(), to: z.string(), kind: z.string() })),
  truncated: z.boolean(),
  total: z.object({ nodes: count, edges: count }),
});
export type Graph = z.infer<typeof GraphSchema>;

export const GraphInsightsSchema = z.object({
  singlePointsOfFailure: z.array(
    z.object({ id: z.string(), exclusiveDependencies: count, dependents: count }),
  ),
  riskyPaths: z.array(
    z.object({ path: z.array(z.string()), risk: z.number(), reasons: z.array(z.string()) }),
  ),
  cycles: z.array(z.array(z.string())),
});
export type GraphInsights = z.infer<typeof GraphInsightsSchema>;

export const PolicyResponseSchema = z.object({
  policy: PolicyDocumentSchema,
  /** Where the policy that applies comes from. */
  origin: z.enum(['project', 'organization', 'default']),
  updatedAt: timestamp.nullable(),
});
export type PolicyResponse = z.infer<typeof PolicyResponseSchema>;

export const WEBHOOK_EVENTS = ['scan.completed', 'policy.failed', 'vulnerability.new'] as const;
export type WebhookEvent = (typeof WEBHOOK_EVENTS)[number];
export const CreateWebhookSchema = z.object({
  url: z.url({ protocol: /^https?$/ }).max(2000),
  events: z.array(z.enum(WEBHOOK_EVENTS)).min(1),
});
export const WebhookSchema = z.object({
  id,
  url: z.string(),
  events: z.array(z.enum(WEBHOOK_EVENTS)),
  active: z.boolean(),
  createdAt: timestamp,
});
export type Webhook = z.infer<typeof WebhookSchema>;
/** The signing secret is only shown once. */
export const CreatedWebhookSchema = WebhookSchema.extend({ secret: z.string() });
export const DeliverySchema = z.object({
  id,
  event: z.enum(WEBHOOK_EVENTS),
  status: z.enum(['pending', 'delivered', 'failed']),
  attempts: count,
  responseStatus: count.nullable(),
  error: z.string().nullable(),
  createdAt: timestamp,
});

export const CreateTokenSchema = z.object({
  name: z.string().trim().min(1).max(100),
  role: RoleSchema,
  expiresAt: z.iso.datetime().optional(),
});
export const TokenSchema = z.object({
  id,
  name: z.string(),
  role: RoleSchema,
  createdAt: timestamp,
  lastUsedAt: timestamp.nullable(),
  expiresAt: timestamp.nullable(),
});
export type Token = z.infer<typeof TokenSchema>;
export const CreatedTokenSchema = TokenSchema.extend({ token: z.string() });
