import type { DependencyReport, PolicyDocument, ReportSummary, Severity } from '@depcheck/core';
import type { Role, WebhookEvent } from '@depcheck/sdk/client';
import { sql } from 'drizzle-orm';
import {
  type AnyPgColumn,
  boolean,
  customType,
  index,
  integer,
  jsonb,
  pgTable,
  primaryKey,
  real,
  text,
  timestamp,
  uniqueIndex,
  uuid,
} from 'drizzle-orm/pg-core';

const bytea = customType<{ data: Buffer }>({ dataType: () => 'bytea' });
const id = () => uuid('id').primaryKey().default(sql`gen_random_uuid()`);
const at = (name: string) => timestamp(name, { withTimezone: true });
const created = () => at('created_at').notNull().defaultNow();

export const organizations = pgTable('organizations', {
  id: id(),
  name: text('name').notNull(),
  policy: jsonb('policy').$type<PolicyDocument>(),
  policyUpdatedAt: at('policy_updated_at'),
  createdAt: created(),
});
const organization = () =>
  uuid('organization_id')
    .notNull()
    .references(() => organizations.id, { onDelete: 'cascade' });

export const tokens = pgTable(
  'tokens',
  {
    id: id(),
    organizationId: organization(),
    name: text('name').notNull(),
    /** SHA-256 of the token. The token itself is never stored. */
    hash: text('hash').notNull(),
    role: text('role').$type<Role>().notNull(),
    createdAt: created(),
    lastUsedAt: at('last_used_at'),
    expiresAt: at('expires_at'),
  },
  (t) => [uniqueIndex('tokens_hash').on(t.hash), index('tokens_organization').on(t.organizationId)],
);

/** Browser sessions. Revoking a token ends the sessions it started. */
export const sessions = pgTable('sessions', {
  hash: text('hash').primaryKey(),
  tokenId: uuid('token_id')
    .notNull()
    .references(() => tokens.id, { onDelete: 'cascade' }),
  expiresAt: at('expires_at').notNull(),
});

export const projects = pgTable(
  'projects',
  {
    id: id(),
    organizationId: organization(),
    name: text('name').notNull(),
    scheduled: boolean('scheduled').notNull().default(true),
    defaultBranch: text('default_branch'),
    policy: jsonb('policy').$type<PolicyDocument>(),
    policyUpdatedAt: at('policy_updated_at'),
    /** Gzipped JSON of the manifests last submitted, for scheduled scans. */
    files: bytea('files'),
    latestScanId: uuid('latest_scan_id').references((): AnyPgColumn => scans.id, {
      onDelete: 'set null',
    }),
    createdAt: created(),
  },
  (t) => [uniqueIndex('projects_name').on(t.organizationId, t.name)],
);

export const scans = pgTable(
  'scans',
  {
    id: id(),
    organizationId: organization(),
    projectId: uuid('project_id')
      .notNull()
      .references((): AnyPgColumn => projects.id, { onDelete: 'cascade' }),
    status: text('status').$type<'queued' | 'running' | 'completed' | 'failed'>().notNull(),
    trigger: text('trigger').$type<'upload' | 'api' | 'schedule'>().notNull(),
    branch: text('branch'),
    commit: text('commit'),
    policyStatus: text('policy_status').$type<'pass' | 'warn' | 'fail'>(),
    summary: jsonb('summary').$type<ReportSummary>(),
    error: text('error'),
    /** Gzipped JSON input; cleared once the scan has finished. */
    files: bytea('files'),
    createdAt: created(),
    completedAt: at('completed_at'),
  },
  (t) => [index('scans_project').on(t.projectId, t.createdAt)],
);

/** Gzipped JSON. Kept apart so that listing scans never reads it. */
export const reports = pgTable('reports', {
  scanId: uuid('scan_id')
    .primaryKey()
    .references(() => scans.id, { onDelete: 'cascade' }),
  body: bytea('body').notNull(),
  /** The report as it was made, kept while a server policy changes it. */
  original: bytea('original'),
});

/** Dependencies of each project's current scan, for organisation-wide queries. */
export const inventory = pgTable(
  'inventory',
  {
    projectId: uuid('project_id')
      .notNull()
      .references(() => projects.id, { onDelete: 'cascade' }),
    organizationId: organization(),
    key: text('key').notNull(),
    ecosystem: text('ecosystem').notNull(),
    name: text('name').notNull(),
    version: text('version').notNull(),
    direct: boolean('direct').notNull(),
    health: real('health'),
    license: text('license'),
    licenseCategory: text('license_category')
      .$type<DependencyReport['license']['category']>()
      .notNull(),
    vulnerabilities: integer('vulnerabilities').notNull(),
    worstSeverity: text('worst_severity').$type<Severity>(),
  },
  (t) => [
    primaryKey({ columns: [t.projectId, t.key] }),
    index('inventory_organization').on(t.organizationId, t.key),
    index('inventory_name').on(t.organizationId, t.ecosystem, t.name),
  ],
);

/** Advisories and other findings of each project's current scan. */
export const issues = pgTable(
  'issues',
  {
    projectId: uuid('project_id')
      .notNull()
      .references(() => projects.id, { onDelete: 'cascade' }),
    organizationId: organization(),
    /** Finding type, e.g. `vulnerability` or `deprecated`. */
    type: text('type').notNull(),
    dependency: text('dependency').notNull(),
    /** Advisory id for vulnerabilities, empty for the rest. */
    advisory: text('advisory').notNull().default(''),
    severity: text('severity').$type<Severity>().notNull(),
    title: text('title').notNull(),
  },
  (t) => [
    primaryKey({ columns: [t.projectId, t.type, t.dependency, t.advisory] }),
    index('issues_organization').on(t.organizationId, t.type),
  ],
);

export const webhooks = pgTable(
  'webhooks',
  {
    id: id(),
    organizationId: organization(),
    url: text('url').notNull(),
    events: jsonb('events').$type<WebhookEvent[]>().notNull(),
    /** Needed in the clear to sign deliveries. */
    secret: text('secret').notNull(),
    active: boolean('active').notNull().default(true),
    createdAt: created(),
  },
  (t) => [index('webhooks_organization').on(t.organizationId)],
);

export const deliveries = pgTable(
  'deliveries',
  {
    id: id(),
    webhookId: uuid('webhook_id')
      .notNull()
      .references(() => webhooks.id, { onDelete: 'cascade' }),
    event: text('event').$type<WebhookEvent>().notNull(),
    payload: jsonb('payload').notNull(),
    status: text('status').$type<'pending' | 'delivered' | 'failed'>().notNull().default('pending'),
    attempts: integer('attempts').notNull().default(0),
    responseStatus: integer('response_status'),
    error: text('error'),
    createdAt: created(),
  },
  (t) => [index('deliveries_webhook').on(t.webhookId, t.createdAt)],
);
