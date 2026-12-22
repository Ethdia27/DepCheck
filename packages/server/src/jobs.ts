import {
  type Config,
  DepCheckError,
  errorMessage,
  parseConfig,
  type ScanReport,
} from '@depcheck/core';
import { type ContextOptions, createContext, scan } from '@depcheck/engine';
import { MemoryCache, RedisCache, RedisRateLimiter, TieredCache } from '@depcheck/ingestion';
import { MemoryFiles } from '@depcheck/scanner';
import { type ConnectionOptions, type Job, Queue, UnrecoverableError, Worker } from 'bullmq';
import { and, eq, inArray, isNotNull, lt, ne, notExists, sql } from 'drizzle-orm';
import type { FastifyBaseLogger } from 'fastify';
import type { Redis } from 'ioredis';
import { deliveries, projects, scans, webhooks } from './schema.js';
import { type QueuedDelivery, type Store, unpack } from './store.js';
import type { WebhookSender } from './webhooks.js';

const SCANS = 'depcheck-scans';
const DELIVERIES = 'depcheck-webhooks';
const MAINTENANCE = 'depcheck-maintenance';
const DELIVERY_ATTEMPTS = 6;

export type LogLike = Pick<FastifyBaseLogger, 'info' | 'warn' | 'error'>;
const cleanup = { removeOnComplete: { age: 3600, count: 1000 }, removeOnFail: { age: 86_400 } };

/** Producer side. Job ids equal row ids, so enqueuing twice is harmless. */
export class Jobs {
  readonly #scans: Queue;
  readonly #deliveries: Queue;
  readonly #maintenance: Queue;

  constructor(connection: ConnectionOptions, prefix = 'bull') {
    this.#scans = new Queue(SCANS, { connection, prefix });
    this.#deliveries = new Queue(DELIVERIES, { connection, prefix });
    this.#maintenance = new Queue(MAINTENANCE, { connection, prefix });
  }

  async enqueueScan(scanId: string): Promise<void> {
    await this.#scans.add(
      'scan',
      { scanId },
      { jobId: scanId, attempts: 2, backoff: { type: 'fixed', delay: 5000 }, ...cleanup },
    );
  }

  async enqueueDeliveries(items: QueuedDelivery[]): Promise<void> {
    await this.#deliveries.addBulk(
      items.map(({ deliveryId }) => ({
        name: 'deliver',
        data: { deliveryId },
        opts: {
          jobId: deliveryId,
          attempts: DELIVERY_ATTEMPTS,
          // 30 s, 1 min, 2 min, 4 min, 8 min.
          backoff: { type: 'exponential', delay: 30_000 },
          ...cleanup,
        },
      })),
    );
  }

  async enqueueEvaluation(projectIds: string[]): Promise<void> {
    await this.#maintenance.addBulk(
      projectIds.map((projectId) => ({ name: 'evaluate', data: { projectId }, opts: cleanup })),
    );
  }

  /** Looks for due projects and lost jobs every few minutes, on one worker. */
  async scheduleRefresh(): Promise<void> {
    await this.#maintenance.upsertJobScheduler(
      'refresh',
      { every: 5 * 60_000 },
      { name: 'refresh', data: {}, opts: cleanup },
    );
  }

  async close(): Promise<void> {
    await Promise.all([this.#scans.close(), this.#deliveries.close(), this.#maintenance.close()]);
  }
}

export interface WorkerOptions {
  store: Store;
  jobs: Jobs;
  sender: WebhookSender;
  redis: Redis;
  connection: ConnectionOptions;
  prefix?: string;
  concurrency?: number;
  refreshHours?: number;
  log: LogLike;
  /** Replaces network access in tests. */
  context?: ContextOptions;
}

/** Consumer side: runs scans, delivers webhooks and keeps projects fresh. */
export class Workers {
  readonly #options: WorkerOptions;
  readonly #workers: Worker[];
  readonly #hot = new MemoryCache();

  constructor(options: WorkerOptions) {
    this.#options = options;
    const { connection, prefix = 'bull', concurrency = 4, log } = options;
    const base = { connection, prefix };
    this.#workers = [
      new Worker(SCANS, (job) => this.runScan(job.data.scanId, isLastAttempt(job)), {
        ...base,
        concurrency,
      }),
      new Worker(DELIVERIES, (job) => this.deliver(job.data.deliveryId, isLastAttempt(job)), {
        ...base,
        concurrency: 8,
      }),
      new Worker(MAINTENANCE, (job) => this.#maintain(job), base),
    ];
    for (const worker of this.#workers) {
      worker.on('failed', (job, error) => {
        log.warn({ queue: worker.name, job: job?.id, reason: error.message }, 'Job failed');
      });
      worker.on('error', (error) => log.error({ queue: worker.name, error }, 'Worker error'));
    }
  }

  async #maintain(job: Job): Promise<void> {
    if (job.name === 'evaluate') await this.#options.store.reevaluate(job.data.projectId);
    else await this.refresh();
  }

  async #analyse(files: Record<string, string>, config: Config): Promise<ScanReport> {
    const { redis, context } = this.#options;
    return scan(
      new MemoryFiles(files),
      createContext(config, {
        // One cache and one request budget for all workers.
        cache: new TieredCache([this.#hot, new RedisCache(redis)]),
        rateLimiter: new RedisRateLimiter(redis),
        ...context,
      }),
    );
  }

  async runScan(scanId: string, lastAttempt = true): Promise<void> {
    const { store, jobs, log } = this.#options;
    const { db } = store;
    const [row] = await db
      .update(scans)
      .set({ status: 'running' })
      .where(and(eq(scans.id, scanId), inArray(scans.status, ['queued', 'running'])))
      .returning();
    // Deleted, or finished by an earlier attempt that lost its connection.
    if (!row) return;
    try {
      if (!row.files) throw new DepCheckError('INVALID_INPUT', 'The scan has no files');
      const { policy } = await store.effectivePolicy(row.organizationId, row.projectId);
      const [project] = await db
        .select({ name: projects.name })
        .from(projects)
        .where(eq(projects.id, row.projectId));
      // Thresholds need the raw data. Rules, exceptions and weights are applied
      // when the report is stored, so that changing them later works both ways.
      const config = parseConfig({
        projectName: project!.name,
        // Only manifests are submitted, so a search for imports proves nothing.
        scan: { detectUnused: false },
        health: { thresholds: policy.health.thresholds },
      });
      const report = await this.#analyse(await unpack(row.files), config);
      const { deliveries: queued } = await store.completeScan(scanId, report, { files: row.files });
      await jobs.enqueueDeliveries(queued);
      log.info({ scanId, dependencies: report.summary.dependencies }, 'Scan completed');
    } catch (error) {
      // Bad input will not get better by trying again.
      if (error instanceof DepCheckError || lastAttempt) {
        await store.failScan(scanId, publicMessage(error));
        if (error instanceof DepCheckError) throw new UnrecoverableError(error.message);
      }
      throw error;
    }
  }

  async deliver(deliveryId: string, lastAttempt = true): Promise<void> {
    const { store, sender } = this.#options;
    const [row] = await store.db
      .select({ delivery: deliveries, webhook: webhooks })
      .from(deliveries)
      .innerJoin(webhooks, eq(webhooks.id, deliveries.webhookId))
      .where(and(eq(deliveries.id, deliveryId), ne(deliveries.status, 'delivered')));
    if (!row?.webhook.active) return;
    const result = await sender.send(
      row.webhook.url,
      deliveryId,
      row.delivery.payload,
      row.webhook.secret,
    );
    await store.db
      .update(deliveries)
      .set({
        status: result.ok ? 'delivered' : lastAttempt ? 'failed' : 'pending',
        attempts: sql`${deliveries.attempts} + 1`,
        responseStatus: result.status,
        error: result.error,
      })
      .where(eq(deliveries.id, deliveryId));
    if (!result.ok) throw new Error(result.error ?? 'Delivery failed');
  }

  /** Queues scans that are due and picks up work whose job got lost. */
  async refresh(): Promise<void> {
    const { store, jobs, refreshHours = 24 } = this.#options;
    const { db } = store;
    if (refreshHours > 0) {
      const threshold = new Date(Date.now() - refreshHours * 3_600_000);
      const recent = db
        .select({ id: scans.id })
        .from(scans)
        .where(and(eq(scans.projectId, projects.id), sql`${scans.createdAt} >= ${threshold}`));
      const due = await db
        .select()
        .from(projects)
        .where(and(eq(projects.scheduled, true), isNotNull(projects.files), notExists(recent)))
        .limit(200);
      for (const project of due) {
        const created = await store.createScan(project, 'schedule', {
          files: project.files,
          branch: project.defaultBranch ?? undefined,
        });
        await jobs.enqueueScan(created.id);
      }
    }
    const lost = new Date(Date.now() - 10 * 60_000);
    const waiting = await db
      .select({ id: scans.id })
      .from(scans)
      .where(and(eq(scans.status, 'queued'), lt(scans.createdAt, lost)))
      .limit(500);
    for (const { id } of waiting) await jobs.enqueueScan(id);
    const unsent = await db
      .select({ deliveryId: deliveries.id })
      .from(deliveries)
      .where(and(eq(deliveries.status, 'pending'), lt(deliveries.createdAt, lost)))
      .limit(500);
    await jobs.enqueueDeliveries(unsent);
    await db
      .delete(deliveries)
      .where(lt(deliveries.createdAt, new Date(Date.now() - 30 * 86_400_000)));
  }

  async close(): Promise<void> {
    await Promise.all(this.#workers.map((w) => w.close()));
  }
}

const isLastAttempt = (job: Job): boolean => job.attemptsMade + 1 >= (job.opts.attempts ?? 1);

/** Internal details belong in the log, not in the API. */
const publicMessage = (error: unknown): string =>
  error instanceof DepCheckError
    ? errorMessage(error)
    : 'The scan failed because of an internal error';
