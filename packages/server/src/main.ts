#!/usr/bin/env node
import { DepCheckError, errorMessage } from '@depcheck/core';
import { Redis } from 'ioredis';
import { createApp } from './app.js';
import { bootstrap, createOrganization } from './auth.js';
import { createDatabase, migrateDatabase, openPool } from './database.js';
import { Jobs, Workers } from './jobs.js';
import { readSettings } from './settings.js';
import { Store } from './store.js';
import { WebhookSender } from './webhooks.js';

async function start(): Promise<void> {
  const settings = readSettings(process.env);
  const pool = openPool(settings.DATABASE_URL);
  const db = createDatabase(pool);
  await migrateDatabase(pool);

  const [command, name] = process.argv.slice(2);
  if (command === 'migrate') return pool.end();
  if (command === 'create-organization') {
    if (!name)
      throw new DepCheckError('INVALID_INPUT', 'Usage: depcheck-server create-organization <name>');
    const { token } = await createOrganization(db, name);
    console.log(`Created ${name}. Its admin token, shown only once:\n${token}`);
    return pool.end();
  }
  if (command) throw new DepCheckError('INVALID_INPUT', `Unknown command: ${command}`);

  const generated = await bootstrap(
    db,
    settings.DEPCHECK_ORGANIZATION,
    settings.DEPCHECK_ADMIN_TOKEN,
  );
  if (generated) console.log(`Admin token, shown only once:\n${generated}`);

  const redis = new Redis(settings.REDIS_URL);
  // Blocking commands need a connection that retries for ever.
  const queueRedis = new Redis(settings.REDIS_URL, { maxRetriesPerRequest: null });
  const jobs = new Jobs(queueRedis);
  const store = new Store(db, settings.DEPCHECK_KEEP_REPORTS);
  const app = await createApp({ store, jobs, redis, settings });
  const sender = new WebhookSender(settings.DEPCHECK_ALLOW_PRIVATE_WEBHOOKS);
  let workers: Workers | undefined;
  if (settings.DEPCHECK_ROLE !== 'api') {
    workers = new Workers({
      store,
      jobs,
      sender,
      redis,
      connection: queueRedis,
      concurrency: settings.DEPCHECK_SCAN_CONCURRENCY,
      refreshHours: settings.DEPCHECK_REFRESH_HOURS,
      log: app.log,
    });
    await jobs.scheduleRefresh();
  }
  // A worker listens as well, so that it can be probed.
  await app.listen({ host: settings.HOST, port: settings.PORT });

  let stopping = false;
  const stop = async () => {
    if (stopping) return;
    stopping = true;
    app.log.info('Shutting down');
    await app.close();
    await workers?.close();
    await jobs.close();
    await sender.close();
    redis.disconnect();
    queueRedis.disconnect();
    await pool.end();
  };
  process.on('SIGTERM', stop);
  process.on('SIGINT', stop);
}

start().catch((error) => {
  console.error(`depcheck-server: ${errorMessage(error)}`);
  process.exit(1);
});
