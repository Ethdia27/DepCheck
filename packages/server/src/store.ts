import { promisify } from 'node:util';
import { gunzip, gzip } from 'node:zlib';
import {
  diffReports,
  type PolicyDocument,
  PolicyDocumentSchema,
  type ScanReport,
  severityRank,
} from '@depcheck/core';
import { summarize } from '@depcheck/engine';
import { reweightHealth } from '@depcheck/health';
import { evaluatePolicy } from '@depcheck/policy';
import type { Project, Scan, WebhookEvent } from '@depcheck/sdk/client';
import { and, desc, eq, inArray, isNull, lt, notInArray, or, sql } from 'drizzle-orm';
import type { Database } from './database.js';
import { badRequest, notFound } from './errors.js';
import {
  deliveries,
  inventory,
  issues,
  organizations,
  projects,
  reports,
  scans,
  webhooks,
} from './schema.js';

const zip = promisify(gzip);
const unzip = promisify(gunzip);

export async function pack(value: unknown): Promise<Buffer> {
  return zip(JSON.stringify(value));
}
export async function unpack<T>(body: Buffer): Promise<T> {
  return JSON.parse((await unzip(body)).toString('utf8')) as T;
}

type ProjectRow = typeof projects.$inferSelect;
type ScanRow = Omit<typeof scans.$inferSelect, 'files'>;

/** Every column except the potentially large input. */
export const scanColumns = {
  id: scans.id,
  organizationId: scans.organizationId,
  projectId: scans.projectId,
  status: scans.status,
  trigger: scans.trigger,
  branch: scans.branch,
  commit: scans.commit,
  policyStatus: scans.policyStatus,
  summary: scans.summary,
  error: scans.error,
  createdAt: scans.createdAt,
  completedAt: scans.completedAt,
};
const projectColumns = {
  id: projects.id,
  organizationId: projects.organizationId,
  name: projects.name,
  scheduled: projects.scheduled,
  defaultBranch: projects.defaultBranch,
  hasPolicy: sql<boolean>`${projects.policy} is not null`,
  latestScanId: projects.latestScanId,
  createdAt: projects.createdAt,
};

export const toScan = (row: ScanRow): Scan => ({
  id: row.id,
  projectId: row.projectId,
  status: row.status,
  trigger: row.trigger,
  createdAt: row.createdAt.toISOString(),
  completedAt: row.completedAt?.toISOString() ?? null,
  error: row.error,
  policyStatus: row.policyStatus,
  summary: row.summary,
  branch: row.branch,
  commit: row.commit,
});

/** `<ISO date>|<id>`, hidden from callers as an opaque string. */
export const encodeCursor = (createdAt: Date, id: string): string =>
  Buffer.from(`${createdAt.toISOString()}|${id}`).toString('base64url');
export function decodeCursor(cursor: string): { createdAt: Date; id: string } {
  const [date, id] = Buffer.from(cursor, 'base64url').toString('utf8').split('|');
  const createdAt = new Date(date ?? '');
  if (!id || !/^[0-9a-f-]{36}$/.test(id) || Number.isNaN(createdAt.getTime())) {
    throw badRequest('Invalid cursor');
  }
  return { createdAt, id };
}

export interface EffectivePolicy {
  policy: PolicyDocument;
  origin: 'project' | 'organization' | 'default';
  updatedAt: Date | null;
}

export interface QueuedDelivery {
  deliveryId: string;
}

/** Everything that touches the database on behalf of routes and workers. */
export class Store {
  constructor(
    readonly db: Database,
    private readonly keepReports = 100,
  ) {}

  // Projects

  async project(organizationId: string, id: string): Promise<ProjectRow> {
    const [row] = await this.db
      .select()
      .from(projects)
      .where(and(eq(projects.id, id), eq(projects.organizationId, organizationId)));
    if (!row) throw notFound('Project');
    return row;
  }

  async describeProjects(
    organizationId: string,
    options: { ids?: string[]; search?: string; limit?: number; after?: string } = {},
  ): Promise<Project[]> {
    const { ids, search, limit = 200, after } = options;
    const rows = await this.db
      .select({ project: projectColumns, scan: scanColumns })
      .from(projects)
      .leftJoin(scans, eq(scans.id, projects.latestScanId))
      .where(
        and(
          eq(projects.organizationId, organizationId),
          ids ? inArray(projects.id, ids) : undefined,
          search ? sql`position(lower(${search}) in lower(${projects.name})) > 0` : undefined,
          after === undefined ? undefined : sql`${projects.name} > ${after}`,
        ),
      )
      .orderBy(projects.name)
      .limit(limit);
    return rows.map(({ project, scan }) => ({
      id: project.id,
      name: project.name,
      createdAt: project.createdAt.toISOString(),
      scheduled: project.scheduled,
      defaultBranch: project.defaultBranch,
      hasPolicy: project.hasPolicy,
      latestScan: scan ? toScan(scan) : null,
    }));
  }

  /** Finds a project by name or creates it. Safe under concurrent uploads. */
  async ensureProject(organizationId: string, name: string): Promise<ProjectRow> {
    await this.db.insert(projects).values({ organizationId, name }).onConflictDoNothing();
    const [row] = await this.db
      .select()
      .from(projects)
      .where(and(eq(projects.organizationId, organizationId), eq(projects.name, name)));
    return row!;
  }

  // Policy

  async effectivePolicy(organizationId: string, projectId?: string): Promise<EffectivePolicy> {
    if (projectId) {
      const project = await this.project(organizationId, projectId);
      if (project.policy) {
        return {
          policy: PolicyDocumentSchema.parse(project.policy),
          origin: 'project',
          updatedAt: project.policyUpdatedAt,
        };
      }
    }
    const [organization] = await this.db
      .select({ policy: organizations.policy, updatedAt: organizations.policyUpdatedAt })
      .from(organizations)
      .where(eq(organizations.id, organizationId));
    return organization?.policy
      ? {
          policy: PolicyDocumentSchema.parse(organization.policy),
          origin: 'organization',
          updatedAt: organization.updatedAt,
        }
      : { policy: PolicyDocumentSchema.parse({}), origin: 'default', updatedAt: null };
  }

  /** Projects whose current result depends on the policy that changed. */
  async setPolicy(
    organizationId: string,
    projectId: string | undefined,
    policy: PolicyDocument | null,
  ): Promise<string[]> {
    const change = { policy, policyUpdatedAt: policy ? new Date() : null };
    if (projectId) {
      await this.project(organizationId, projectId);
      await this.db.update(projects).set(change).where(eq(projects.id, projectId));
      return [projectId];
    }
    await this.db.update(organizations).set(change).where(eq(organizations.id, organizationId));
    const affected = await this.db
      .select({ id: projects.id })
      .from(projects)
      .where(and(eq(projects.organizationId, organizationId), isNull(projects.policy)));
    return affected.map((p) => p.id);
  }

  // Scans

  async scan(organizationId: string, id: string): Promise<ScanRow> {
    const [row] = await this.db
      .select(scanColumns)
      .from(scans)
      .where(and(eq(scans.id, id), eq(scans.organizationId, organizationId)));
    if (!row) throw notFound('Scan');
    return row;
  }

  async listScans(projectId: string, limit: number, cursor?: string): Promise<ScanRow[]> {
    const before = cursor ? decodeCursor(cursor) : null;
    return this.db
      .select(scanColumns)
      .from(scans)
      .where(
        and(
          eq(scans.projectId, projectId),
          before
            ? or(
                lt(scans.createdAt, before.createdAt),
                and(eq(scans.createdAt, before.createdAt), lt(scans.id, before.id)),
              )
            : undefined,
        ),
      )
      .orderBy(desc(scans.createdAt), desc(scans.id))
      .limit(limit);
  }

  /** Gzipped JSON, ready to be sent as is. */
  async reportBody(organizationId: string, scanId: string): Promise<Buffer> {
    const [row] = await this.db
      .select({ body: reports.body })
      .from(reports)
      .innerJoin(scans, eq(scans.id, reports.scanId))
      .where(and(eq(reports.scanId, scanId), eq(scans.organizationId, organizationId)));
    if (!row) throw notFound('Report');
    return row.body;
  }

  async report(organizationId: string, scanId: string): Promise<ScanReport> {
    return unpack<ScanReport>(await this.reportBody(organizationId, scanId));
  }

  async createScan(
    project: ProjectRow,
    trigger: ScanRow['trigger'],
    input: { files?: Buffer | null; branch?: string | undefined; commit?: string | undefined } = {},
  ): Promise<ScanRow> {
    const [row] = await this.db
      .insert(scans)
      .values({
        organizationId: project.organizationId,
        projectId: project.id,
        status: 'queued',
        trigger,
        files: input.files ?? null,
        branch: input.branch ?? null,
        commit: input.commit ?? null,
        // Milliseconds, so that cursors round-trip exactly.
        createdAt: new Date(),
      })
      .returning(scanColumns);
    return row!;
  }

  /**
   * Stores a finished report, makes it current when appropriate, and returns
   * the webhook deliveries it causes. All or nothing.
   */
  async completeScan(
    scanId: string,
    input: ScanReport,
    options: { files?: Buffer | null } = {},
  ): Promise<{ scan: ScanRow; deliveries: QueuedDelivery[] }> {
    return this.db.transaction(async (tx) => {
      const [scan] = await tx.select(scanColumns).from(scans).where(eq(scans.id, scanId));
      if (!scan) throw notFound('Scan');
      // Serialises concurrent results of one project.
      const [project] = await tx
        .select()
        .from(projects)
        .where(eq(projects.id, scan.projectId))
        .for('update');
      if (!project) throw notFound('Project');

      const store = new Store(tx as unknown as Database, this.keepReports);
      const report = await store.applyPolicy(scan.organizationId, project.id, input);
      const [completed] = await tx
        .update(scans)
        .set({
          status: 'completed',
          completedAt: new Date(),
          summary: report.summary,
          policyStatus: report.policy.status,
          files: null,
          error: null,
        })
        .where(eq(scans.id, scanId))
        .returning(scanColumns);
      const stored = {
        body: await pack(report),
        original: report === input ? null : await pack(input),
      };
      await tx
        .insert(reports)
        .values({ scanId, ...stored })
        .onConflictDoUpdate({ target: reports.scanId, set: stored });

      const [previous] = project.latestScanId
        ? await tx.select(scanColumns).from(scans).where(eq(scans.id, project.latestScanId))
        : [];
      const onDefaultBranch =
        !project.defaultBranch || !scan.branch || scan.branch === project.defaultBranch;
      const current = onDefaultBranch && (!previous || previous.createdAt <= scan.createdAt);
      let before: ScanReport | null = null;
      if (current) {
        if (previous && previous.id !== scanId) {
          before = await store.report(scan.organizationId, previous.id).catch(() => null);
        }
        await tx
          .update(projects)
          .set({ latestScanId: scanId, ...(options.files ? { files: options.files } : {}) })
          .where(eq(projects.id, project.id));
        await store.#replaceInventory(scan.organizationId, project.id, report);
      }
      await store.#pruneReports(project.id);

      const events: [WebhookEvent, object][] = [['scan.completed', {}]];
      if (report.policy.status === 'fail') {
        events.push([
          'policy.failed',
          { violations: report.policy.violations.filter((v) => v.level === 'error').slice(0, 50) },
        ]);
      }
      if (before) {
        const found = diffReports(before, report).newVulnerabilities;
        if (found.length > 0) {
          events.push([
            'vulnerability.new',
            {
              vulnerabilities: found
                .slice(0, 50)
                .map(({ id, severity, summary, dependency, recommendedVersion }) => ({
                  id,
                  severity,
                  summary,
                  dependency,
                  recommendedVersion,
                })),
            },
          ]);
        }
      }
      const queued = await store.#recordDeliveries(scan.organizationId, events, {
        project: { id: project.id, name: project.name },
        scan: toScan(completed!),
      });
      return { scan: completed!, deliveries: queued };
    });
  }

  /** Applies rules and weights set on the server. Without any, the report stands. */
  async applyPolicy(
    organizationId: string,
    projectId: string,
    report: ScanReport,
  ): Promise<ScanReport> {
    const { policy, origin } = await this.effectivePolicy(organizationId, projectId);
    if (origin === 'default') return report;
    const affecting = Map.groupBy(report.vulnerabilities, (v) => v.dependency);
    const dependencies = report.dependencies.map((d) => ({
      ...d,
      health: reweightHealth(d.health, affecting.get(d.key) ?? [], policy.health),
    }));
    return {
      ...report,
      dependencies,
      summary: summarize(dependencies, report.vulnerabilities, report.findings),
      policy: evaluatePolicy(
        { ...report, dependencies, now: new Date(report.generatedAt) },
        policy,
      ),
    };
  }

  /** Re-evaluates the current report after a policy change. */
  async reevaluate(projectId: string): Promise<void> {
    await this.db.transaction(async (tx) => {
      const [project] = await tx
        .select()
        .from(projects)
        .where(eq(projects.id, projectId))
        .for('update');
      if (!project?.latestScanId) return;
      const store = new Store(tx as unknown as Database);
      const [stored] = await tx
        .select({ body: reports.body, original: reports.original })
        .from(reports)
        .where(eq(reports.scanId, project.latestScanId));
      if (!stored) return;
      const original = stored.original ?? stored.body;
      const report = await unpack<ScanReport>(original);
      const updated = await store.applyPolicy(project.organizationId, project.id, report);
      const changed = updated !== report;
      await tx
        .update(reports)
        .set({
          body: changed ? await pack(updated) : original,
          original: changed ? original : null,
        })
        .where(eq(reports.scanId, project.latestScanId));
      await tx
        .update(scans)
        .set({ policyStatus: updated.policy.status, summary: updated.summary })
        .where(eq(scans.id, project.latestScanId));
      await store.#replaceInventory(project.organizationId, project.id, updated);
    });
  }

  async failScan(scanId: string, message: string): Promise<void> {
    await this.db
      .update(scans)
      .set({
        status: 'failed',
        error: message.slice(0, 2000),
        completedAt: new Date(),
        files: null,
      })
      .where(eq(scans.id, scanId));
  }

  async #replaceInventory(
    organizationId: string,
    projectId: string,
    report: ScanReport,
  ): Promise<void> {
    await this.db.delete(inventory).where(eq(inventory.projectId, projectId));
    await this.db.delete(issues).where(eq(issues.projectId, projectId));
    const affected = Map.groupBy(report.vulnerabilities, (v) => v.dependency);
    const rows = report.dependencies
      .filter((d) => d.source.type !== 'workspace' && d.source.type !== 'path')
      .map((d) => {
        const found = affected.get(d.key) ?? [];
        const worst = found
          .map((v) => v.severity)
          .sort((a, b) => severityRank(b) - severityRank(a));
        return {
          projectId,
          organizationId,
          key: d.key,
          ecosystem: d.ecosystem,
          name: d.name,
          version: d.version,
          direct: d.direct,
          health: d.health.overall,
          license: (d.license.expression ?? d.license.declared)?.slice(0, 200) ?? null,
          licenseCategory: d.license.category,
          vulnerabilities: found.length,
          worstSeverity: worst[0] ?? null,
        };
      });
    const listed = new Map(
      report.findings.map((f) => {
        const advisory = f.type === 'vulnerability' || f.type === 'malicious' ? f.subject : '';
        const row = {
          projectId,
          organizationId,
          type: f.type,
          dependency: f.dependency,
          advisory: advisory ?? '',
          severity: f.severity,
          title: (advisory ? f.description : f.title).slice(0, 300),
        };
        return [`${row.type}|${row.dependency}|${row.advisory}`, row] as const;
      }),
    );
    // PostgreSQL accepts at most 65,535 parameters per statement.
    for (const chunk of chunks(rows, 1000)) await this.db.insert(inventory).values(chunk);
    for (const chunk of chunks([...listed.values()], 1000)) {
      await this.db.insert(issues).values(chunk);
    }
  }

  /** Drops old report bodies. Scans stay, so trends keep their history. */
  async #pruneReports(projectId: string): Promise<void> {
    const kept = this.db
      .select({ id: scans.id })
      .from(scans)
      .innerJoin(reports, eq(reports.scanId, scans.id))
      .where(eq(scans.projectId, projectId))
      .orderBy(desc(scans.createdAt))
      .limit(this.keepReports);
    const latest = this.db
      .select({ id: sql<string>`${projects.latestScanId}` })
      .from(projects)
      .where(and(eq(projects.id, projectId), sql`${projects.latestScanId} is not null`));
    const own = this.db.select({ id: scans.id }).from(scans).where(eq(scans.projectId, projectId));
    await this.db
      .delete(reports)
      .where(
        and(
          inArray(reports.scanId, own),
          notInArray(reports.scanId, kept),
          notInArray(reports.scanId, latest),
        ),
      );
  }

  async #recordDeliveries(
    organizationId: string,
    events: [WebhookEvent, object][],
    context: object,
  ): Promise<QueuedDelivery[]> {
    const targets = await this.db
      .select()
      .from(webhooks)
      .where(and(eq(webhooks.organizationId, organizationId), eq(webhooks.active, true)));
    const rows = targets.flatMap((w) =>
      events
        .filter(([event]) => w.events.includes(event))
        .map(([event, data]) => ({
          webhookId: w.id,
          event,
          payload: { event, createdAt: new Date().toISOString(), ...context, ...data },
        })),
    );
    if (rows.length === 0) return [];
    const created = await this.db.insert(deliveries).values(rows).returning({ id: deliveries.id });
    return created.map(({ id }) => ({ deliveryId: id }));
  }
}

function* chunks<T>(items: T[], size: number): Generator<T[]> {
  for (let i = 0; i < items.length; i += size) yield items.slice(i, i + size);
}
