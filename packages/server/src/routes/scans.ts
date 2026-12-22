import { promisify } from 'node:util';
import { gunzip } from 'node:zlib';
import { diffReports } from '@depcheck/core';
import { MemoryFiles } from '@depcheck/scanner';
import {
  PageQuerySchema,
  ScanPageSchema,
  ScanSchema,
  StartScanSchema,
  UploadReportSchema,
} from '@depcheck/sdk/client';
import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';
import type { RouteContext } from '../app.js';
import { requireRole } from '../auth.js';
import { encodeCursor, pack, toScan } from '../store.js';
import { IdParams } from './account.js';

const unzip = promisify(gunzip);

export function registerScanRoutes(app: FastifyInstance, { store, jobs }: RouteContext): void {
  const api = app.withTypeProvider<ZodTypeProvider>();

  api.post(
    '/reports',
    {
      schema: {
        tags: ['Scans'],
        summary: 'Upload a finished report, for example from CI',
        description:
          'Creates the project on first use. A policy that is set on the server replaces the verdict in the report.',
        body: UploadReportSchema,
        response: { 201: ScanSchema },
      },
    },
    async (request, reply) => {
      requireRole(request.principal, 'writer');
      const { project: name, report, branch, commit } = request.body;
      const project = await store.ensureProject(request.principal.organizationId, name);
      const created = await store.createScan(project, 'upload', { branch, commit });
      const { scan, deliveries } = await store
        .completeScan(created.id, report)
        .catch(async (error) => {
          await store.failScan(created.id, 'The report could not be stored');
          throw error;
        });
      await jobs.enqueueDeliveries(deliveries);
      return reply.status(201).send(toScan(scan));
    },
  );

  api.get(
    '/projects/:id/scans',
    {
      schema: {
        tags: ['Scans'],
        summary: 'List scans, newest first',
        params: IdParams,
        querystring: PageQuerySchema,
        response: { 200: ScanPageSchema },
      },
    },
    async (request) => {
      const { limit, cursor } = request.query;
      const project = await store.project(request.principal.organizationId, request.params.id);
      const rows = await store.listScans(project.id, limit + 1, cursor);
      const visible = rows.slice(0, limit);
      const last = visible.at(-1);
      return {
        items: visible.map(toScan),
        nextCursor: rows.length > limit && last ? encodeCursor(last.createdAt, last.id) : null,
      };
    },
  );
  api.post(
    '/projects/:id/scans',
    {
      schema: {
        tags: ['Scans'],
        summary: 'Scan manifests and lockfiles on the server',
        description:
          'Answers at once; poll the scan or use a webhook. The files are kept for scheduled scans.',
        params: IdParams,
        body: StartScanSchema,
        response: { 202: ScanSchema },
      },
    },
    async (request, reply) => {
      requireRole(request.principal, 'writer');
      const project = await store.project(request.principal.organizationId, request.params.id);
      // Rejects paths that leave the project before anything is stored.
      const files = new MemoryFiles(request.body.files);
      const scan = await store.createScan(project, 'api', {
        files: await pack(Object.fromEntries(files.list().map((f) => [f, files.read(f)]))),
        branch: request.body.branch,
        commit: request.body.commit,
      });
      await jobs.enqueueScan(scan.id);
      return reply.status(202).send(toScan(scan));
    },
  );

  api.get(
    '/scans/:id',
    {
      schema: {
        tags: ['Scans'],
        summary: 'Get the state of a scan',
        params: IdParams,
        response: { 200: ScanSchema },
      },
    },
    async (request) =>
      toScan(await store.scan(request.principal.organizationId, request.params.id)),
  );
  api.get(
    '/scans/:id/report',
    {
      schema: {
        tags: ['Scans'],
        summary: 'Get the full report',
        description: 'The body follows the ScanReport schema of @depcheck/core.',
        params: IdParams,
      },
    },
    async (request, reply) => {
      const body = await store.reportBody(request.principal.organizationId, request.params.id);
      reply.type('application/json').header('vary', 'accept-encoding');
      // Reports are stored compressed, so most callers get the bytes as they are.
      return /\bgzip\b/.test(request.headers['accept-encoding'] ?? '')
        ? reply.header('content-encoding', 'gzip').send(body)
        : reply.send(await unzip(body));
    },
  );
  api.get(
    '/scans/:id/diff/:before',
    {
      schema: {
        tags: ['Scans'],
        summary: 'What changed since an earlier scan',
        params: IdParams.extend({ before: z.uuid() }),
      },
    },
    async (request) => {
      const { organizationId } = request.principal;
      const [before, after] = await Promise.all([
        store.report(organizationId, request.params.before),
        store.report(organizationId, request.params.id),
      ]);
      return diffReports(before, after);
    },
  );
}
