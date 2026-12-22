import { type FindingType, SEVERITIES, type Severity, severityRank } from '@depcheck/core';
import {
  InventoryPageSchema,
  InventoryQuerySchema,
  type Overview,
  OverviewSchema,
} from '@depcheck/sdk/client';
import { and, eq, inArray, sql } from 'drizzle-orm';
import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import type { RouteContext } from '../app.js';
import { badRequest } from '../errors.js';
import { inventory, issues, projects, scans } from '../schema.js';
import { countBy, lowerContains } from './projects.js';

export function registerOrganizationRoutes(app: FastifyInstance, { store }: RouteContext): void {
  const api = app.withTypeProvider<ZodTypeProvider>();
  const { db } = store;

  api.get(
    '/organization/overview',
    {
      schema: {
        tags: ['Organisation'],
        summary: 'State of all projects together',
        response: { 200: OverviewSchema },
      },
    },
    async (request): Promise<Overview> => {
      const { organizationId } = request.principal;
      const own = eq(inventory.organizationId, organizationId);
      const count = sql<number>`count(*)::int`;
      const projectList = sql<{ id: string; name: string }[]>`
        json_agg(distinct jsonb_build_object('id', ${projects.id}, 'name', ${projects.name}))`;
      const [all, dependencies, licenses, findings, shared, common] = await Promise.all([
        db
          .select({ summary: scans.summary, policyStatus: scans.policyStatus })
          .from(projects)
          .leftJoin(scans, eq(scans.id, projects.latestScanId))
          .where(eq(projects.organizationId, organizationId)),
        db
          .select({ count: sql<number>`count(distinct ${inventory.key})::int` })
          .from(inventory)
          .where(own),
        db
          .select({
            category: inventory.licenseCategory,
            count: sql<number>`count(distinct ${inventory.key})::int`,
          })
          .from(inventory)
          .where(own)
          .groupBy(inventory.licenseCategory),
        db
          .select({ type: issues.type, count })
          .from(issues)
          .where(eq(issues.organizationId, organizationId))
          .groupBy(issues.type),
        db
          .select({
            id: issues.advisory,
            summary: sql<string>`min(${issues.title})`,
            severities: sql<Severity[]>`json_agg(distinct ${issues.severity})`,
            dependencies: sql<string[]>`json_agg(distinct ${issues.dependency})`,
            projects: projectList,
          })
          .from(issues)
          .innerJoin(projects, eq(projects.id, issues.projectId))
          .where(
            and(
              eq(issues.organizationId, organizationId),
              inArray(issues.type, ['vulnerability', 'malicious']),
            ),
          )
          .groupBy(issues.advisory)
          .orderBy(
            sql`count(distinct ${issues.projectId}) desc`,
            sql`min(array_position(array[${sql.join(
              SEVERITIES.map((s) => sql`${s}`),
              sql`, `,
            )}]::text[], ${issues.severity}))`,
            issues.advisory,
          )
          .limit(20),
        db
          .select({
            ecosystem: inventory.ecosystem,
            name: inventory.name,
            versions: sql<string[]>`json_agg(distinct ${inventory.version})`,
            projects: sql<number>`count(distinct ${inventory.projectId})::int`,
            health: sql<number | null>`min(${inventory.health})`,
          })
          .from(inventory)
          .where(own)
          .groupBy(inventory.ecosystem, inventory.name)
          .having(sql`count(distinct ${inventory.projectId}) > 1`)
          .orderBy(
            sql`count(distinct ${inventory.projectId}) desc`,
            sql`min(${inventory.health})`,
            inventory.name,
          )
          .limit(20),
      ]);

      const scanned = all.flatMap((p) => (p.summary ? [p.summary] : []));
      const scores = scanned.flatMap((s) => s.healthScore ?? []);
      const vulnerabilities = { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 };
      for (const s of scanned) {
        for (const severity of SEVERITIES) vulnerabilities[severity] += s.vulnerabilities[severity];
      }
      return {
        projects: all.length,
        scannedProjects: scanned.length,
        dependencies: dependencies[0]?.count ?? 0,
        healthScore:
          scores.length === 0
            ? null
            : Math.round(scores.reduce((a, b) => a + b, 0) / scores.length),
        policy: {
          pass: 0,
          warn: 0,
          fail: 0,
          ...countBy(
            all.flatMap((p) => p.policyStatus ?? []),
            (s) => s,
          ),
        },
        vulnerabilities,
        licenses: Object.fromEntries(licenses.map((l) => [l.category, l.count])),
        findings: Object.fromEntries(findings.map((f) => [f.type as FindingType, f.count])),
        sharedVulnerabilities: shared.map(({ severities, projects, ...rest }) => ({
          ...rest,
          projects: projects.sort((a, b) => a.name.localeCompare(b.name)),
          severity: severities.sort((a, b) => severityRank(b) - severityRank(a))[0]!,
        })),
        sharedDependencies: common,
      };
    },
  );

  api.get(
    '/organization/inventory',
    {
      schema: {
        tags: ['Organisation'],
        summary: 'Every dependency in use, across projects',
        querystring: InventoryQuerySchema,
        response: { 200: InventoryPageSchema },
      },
    },
    async (request) => {
      const { limit, cursor, search, ecosystem, vulnerable, sort } = request.query;
      const offset = cursor ? Number(Buffer.from(cursor, 'base64url').toString('utf8')) : 0;
      if (!Number.isSafeInteger(offset) || offset < 0) throw badRequest('Invalid cursor');
      const order = {
        projects: sql`count(distinct ${inventory.projectId}) desc`,
        health: sql`min(${inventory.health}) asc nulls last`,
        name: sql`min(${inventory.name}) asc`,
      }[sort];
      const rows = await db
        .select({
          key: inventory.key,
          ecosystem: sql<string>`min(${inventory.ecosystem})`,
          name: sql<string>`min(${inventory.name})`,
          version: sql<string>`min(${inventory.version})`,
          projects: sql<{ id: string; name: string; direct: boolean }[]>`
            json_agg(json_build_object('id', ${projects.id}, 'name', ${projects.name}, 'direct', ${inventory.direct}) order by ${projects.name})`,
          health: sql<number | null>`min(${inventory.health})`,
          license: sql<string | null>`min(${inventory.license})`,
          vulnerabilities: sql<number>`max(${inventory.vulnerabilities})::int`,
          severities: sql<(Severity | null)[]>`json_agg(distinct ${inventory.worstSeverity})`,
        })
        .from(inventory)
        .innerJoin(projects, eq(projects.id, inventory.projectId))
        .where(
          and(
            eq(inventory.organizationId, request.principal.organizationId),
            search ? lowerContains(inventory.name, search) : undefined,
            ecosystem ? eq(inventory.ecosystem, ecosystem) : undefined,
            vulnerable ? sql`${inventory.vulnerabilities} > 0` : undefined,
          ),
        )
        .groupBy(inventory.key)
        .orderBy(order, inventory.key)
        .limit(limit + 1)
        .offset(offset);
      return {
        items: rows.slice(0, limit).map(({ severities, ...rest }) => ({
          ...rest,
          worstSeverity:
            severities
              .filter((s) => s !== null)
              .sort((a, b) => severityRank(b) - severityRank(a))[0] ?? null,
        })),
        nextCursor:
          rows.length > limit ? Buffer.from(String(offset + limit)).toString('base64url') : null,
      };
    },
  );
}
