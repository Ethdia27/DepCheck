import { HEALTH_CATEGORIES, PolicyDocumentSchema, type ScanReport } from '@depcheck/core';
import {
  type Comparison,
  ComparisonSchema,
  CreateProjectSchema,
  GraphInsightsSchema,
  GraphQuerySchema,
  GraphSchema,
  PageQuerySchema,
  PolicyResponseSchema,
  ProjectPageSchema,
  ProjectSchema,
  TrendSchema,
  UpdateProjectSchema,
} from '@depcheck/sdk/client';
import { and, asc, eq, gte, inArray, isNull, or, sql } from 'drizzle-orm';
import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';
import type { RouteContext } from '../app.js';
import { requireRole } from '../auth.js';
import { badRequest, HttpError, notFound } from '../errors.js';
import { excerpt, insights } from '../graphs.js';
import { inventory, projects, scans } from '../schema.js';
import { scanColumns } from '../store.js';
import { IdParams } from './account.js';

const isUniqueViolation = (error: unknown): boolean => {
  const { code, cause } = error as { code?: string; cause?: { code?: string } };
  return code === '23505' || cause?.code === '23505';
};

export function registerProjectRoutes(app: FastifyInstance, context: RouteContext): void {
  const api = app.withTypeProvider<ZodTypeProvider>();
  const { store, graphs, jobs } = context;
  const { db } = store;
  const describe = async (organizationId: string, id: string) =>
    (await store.describeProjects(organizationId, { ids: [id] }))[0]!;

  api.get(
    '/projects',
    {
      schema: {
        tags: ['Projects'],
        summary: 'List projects by name',
        querystring: PageQuerySchema.extend({ search: z.string().max(200).optional() }),
        response: { 200: ProjectPageSchema },
      },
    },
    async (request) => {
      const { limit, cursor, search } = request.query;
      const items = await store.describeProjects(request.principal.organizationId, {
        limit: limit + 1,
        ...(search ? { search } : {}),
        ...(cursor ? { after: Buffer.from(cursor, 'base64url').toString('utf8') } : {}),
      });
      const more = items.length > limit;
      const visible = items.slice(0, limit);
      return {
        items: visible,
        nextCursor: more ? Buffer.from(visible.at(-1)!.name).toString('base64url') : null,
      };
    },
  );
  api.post(
    '/projects',
    {
      schema: {
        tags: ['Projects'],
        summary: 'Create a project',
        body: CreateProjectSchema,
        response: { 201: ProjectSchema },
      },
    },
    async (request, reply) => {
      requireRole(request.principal, 'writer');
      const { organizationId } = request.principal;
      const [row] = await db
        .insert(projects)
        .values({ organizationId, name: request.body.name })
        .onConflictDoNothing()
        .returning({ id: projects.id });
      if (!row) throw new HttpError(409, 'CONFLICT', 'A project with this name exists already');
      return reply.status(201).send(await describe(organizationId, row.id));
    },
  );

  api.get(
    '/projects/compare',
    {
      schema: {
        tags: ['Projects'],
        summary: 'Compare the current state of two to six projects',
        querystring: z.object({ ids: z.string().max(400) }),
        response: { 200: ComparisonSchema },
      },
    },
    async (request) => {
      const { organizationId } = request.principal;
      const parsed = z
        .array(z.uuid())
        .min(2)
        .max(6)
        .safeParse([...new Set(request.query.ids.split(','))]);
      if (!parsed.success) throw badRequest('Pass two to six different project ids');
      const found = await store.describeProjects(organizationId, { ids: parsed.data });
      if (found.length !== parsed.data.length) throw notFound('Project');
      const scanned = found.filter((p) => p.latestScan !== null);
      const compared = await Promise.all(
        scanned.map(async (p): Promise<Comparison['projects'][number]> => {
          const report = await store.report(organizationId, p.latestScan!.id);
          return {
            project: { id: p.id, name: p.name },
            scan: p.latestScan!,
            categories: categoryMeans(report),
            licenses: countBy(report.dependencies, (d) => d.license.category),
          };
        }),
      );
      const rows = await db
        .select({
          projectId: inventory.projectId,
          ecosystem: inventory.ecosystem,
          name: inventory.name,
          version: inventory.version,
        })
        .from(inventory)
        .where(
          inArray(
            inventory.projectId,
            scanned.map((p) => p.id),
          ),
        );
      const shared = [...Map.groupBy(rows, (r) => `${r.ecosystem}:${r.name}`).values()].flatMap(
        (list) => {
          const byProject = Map.groupBy(list, (r) => r.projectId);
          if (byProject.size < 2) return [];
          const { ecosystem, name } = list[0]!;
          return [
            {
              ecosystem,
              name,
              versions: Object.fromEntries(
                [...byProject].map(([id, l]) => [id, l.map((r) => r.version)]),
              ),
              aligned: new Set(list.map((r) => r.version)).size === 1,
            },
          ];
        },
      );
      shared.sort((a, b) => Number(a.aligned) - Number(b.aligned) || (a.name < b.name ? -1 : 1));
      return { projects: compared, shared: shared.slice(0, 500) };
    },
  );

  api.get(
    '/projects/:id',
    {
      schema: {
        tags: ['Projects'],
        summary: 'Get a project',
        params: IdParams,
        response: { 200: ProjectSchema },
      },
    },
    async (request) => {
      const { organizationId } = request.principal;
      await store.project(organizationId, request.params.id);
      return describe(organizationId, request.params.id);
    },
  );
  api.patch(
    '/projects/:id',
    {
      schema: {
        tags: ['Projects'],
        summary: 'Rename a project or change how it is tracked',
        params: IdParams,
        body: UpdateProjectSchema,
        response: { 200: ProjectSchema },
      },
    },
    async (request) => {
      requireRole(request.principal, 'writer');
      const { organizationId } = request.principal;
      const project = await store.project(organizationId, request.params.id);
      const { name, scheduled, defaultBranch } = request.body;
      const change = {
        ...(name === undefined ? {} : { name }),
        ...(scheduled === undefined ? {} : { scheduled }),
        ...(defaultBranch === undefined ? {} : { defaultBranch }),
      };
      if (Object.keys(change).length > 0) {
        try {
          await db.update(projects).set(change).where(eq(projects.id, project.id));
        } catch (error) {
          if (!isUniqueViolation(error)) throw error;
          throw new HttpError(409, 'CONFLICT', 'A project with this name exists already');
        }
      }
      return describe(organizationId, project.id);
    },
  );
  api.delete(
    '/projects/:id',
    {
      schema: {
        tags: ['Projects'],
        summary: 'Delete a project with all its scans',
        params: IdParams,
        response: { 204: z.null() },
      },
    },
    async (request, reply) => {
      requireRole(request.principal, 'admin');
      const project = await store.project(request.principal.organizationId, request.params.id);
      await db.delete(projects).where(eq(projects.id, project.id));
      return reply.status(204).send(null);
    },
  );

  api.get(
    '/projects/:id/trends',
    {
      schema: {
        tags: ['Projects'],
        summary: 'History of the default branch, oldest first',
        params: IdParams,
        querystring: z.object({ days: z.coerce.number().int().min(1).max(3650).default(90) }),
        response: { 200: TrendSchema },
      },
    },
    async (request) => {
      const project = await store.project(request.principal.organizationId, request.params.id);
      const since = new Date(Date.now() - request.query.days * 86_400_000);
      const rows = await db
        .select(scanColumns)
        .from(scans)
        .where(
          and(
            eq(scans.projectId, project.id),
            eq(scans.status, 'completed'),
            gte(scans.createdAt, since),
            project.defaultBranch
              ? or(isNull(scans.branch), eq(scans.branch, project.defaultBranch))
              : undefined,
          ),
        )
        .orderBy(asc(scans.createdAt))
        .limit(5000);
      return {
        points: rows.flatMap((r) =>
          r.summary && r.policyStatus
            ? [
                {
                  scanId: r.id,
                  at: r.createdAt.toISOString(),
                  healthScore: r.summary.healthScore,
                  healthConfidence: r.summary.healthConfidence,
                  dependencies: r.summary.dependencies,
                  outdated: r.summary.outdated,
                  vulnerabilities: r.summary.vulnerabilities,
                  policyStatus: r.policyStatus,
                },
              ]
            : [],
        ),
      };
    },
  );

  const loadGraph = async (organizationId: string, projectId: string) => {
    const project = await store.project(organizationId, projectId);
    if (!project.latestScanId) throw notFound('Completed scan');
    const { latestScanId } = project;
    return graphs.load(latestScanId, () => store.report(organizationId, latestScanId));
  };
  api.get(
    '/projects/:id/graph',
    {
      schema: {
        tags: ['Graph'],
        summary: 'The riskiest part of the dependency graph, or the surroundings of one node',
        params: IdParams,
        querystring: GraphQuerySchema,
        response: { 200: GraphSchema },
      },
    },
    async (request) => {
      const loaded = await loadGraph(request.principal.organizationId, request.params.id);
      const result = excerpt(loaded, request.query);
      if (!result) throw notFound('Node');
      return result;
    },
  );
  api.get(
    '/projects/:id/graph/insights',
    {
      schema: {
        tags: ['Graph'],
        summary: 'Single points of failure, risky paths and cycles',
        params: IdParams,
        response: { 200: GraphInsightsSchema },
      },
    },
    async (request) =>
      insights(await loadGraph(request.principal.organizationId, request.params.id)),
  );

  for (const scope of ['organization', 'project'] as const) {
    const url = scope === 'project' ? '/projects/:id/policy' : '/policy';
    const params = scope === 'project' ? IdParams : z.object({});
    const where = scope === 'project' ? 'of a project' : 'of the organisation';
    const idOf = (value: object) => (value as { id?: string }).id;
    const read = async (organizationId: string, id: string | undefined) => {
      const { policy, origin, updatedAt } = await store.effectivePolicy(organizationId, id);
      return { policy, origin, updatedAt: updatedAt?.toISOString() ?? null };
    };
    api.get(
      url,
      {
        schema: {
          tags: ['Policy'],
          summary: `Get the effective policy ${where}`,
          params,
          response: { 200: PolicyResponseSchema },
        },
      },
      async (request) => read(request.principal.organizationId, idOf(request.params)),
    );
    api.put(
      url,
      {
        schema: {
          tags: ['Policy'],
          summary: `Replace the policy ${where}`,
          description: 'Omitted settings use their defaults. Current results are re-evaluated.',
          params,
          body: PolicyDocumentSchema,
          response: { 200: PolicyResponseSchema },
        },
      },
      async (request) => {
        requireRole(request.principal, 'admin');
        const { organizationId } = request.principal;
        const id = idOf(request.params);
        await jobs.enqueueEvaluation(await store.setPolicy(organizationId, id, request.body));
        return read(organizationId, id);
      },
    );
    api.delete(
      url,
      {
        schema: {
          tags: ['Policy'],
          summary: `Remove the policy ${where}`,
          params,
          response: { 204: z.null() },
        },
      },
      async (request, reply) => {
        requireRole(request.principal, 'admin');
        const { organizationId } = request.principal;
        const id = idOf(request.params);
        await jobs.enqueueEvaluation(await store.setPolicy(organizationId, id, null));
        return reply.status(204).send(null);
      },
    );
  }
}

function categoryMeans(report: ScanReport): Record<string, number | null> {
  const direct = report.dependencies.filter((d) => d.direct);
  return Object.fromEntries(
    HEALTH_CATEGORIES.map((category) => {
      const scores = direct.flatMap(
        (d) => d.health.categories.find((c) => c.category === category)?.score ?? [],
      );
      const mean = scores.reduce((a, b) => a + b, 0) / scores.length;
      return [category, scores.length === 0 ? null : Math.round(mean)];
    }),
  );
}

export function countBy<T, K extends string>(items: readonly T[], of: (item: T) => K) {
  const counts: Partial<Record<K, number>> = {};
  for (const item of items) counts[of(item)] = (counts[of(item)] ?? 0) + 1;
  return counts;
}
export const lowerContains = (column: unknown, text: string) =>
  sql`position(lower(${text}) in lower(${column})) > 0`;
